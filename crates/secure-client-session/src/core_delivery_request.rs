//! Exact original-operation request intake. No native receipt or successful output.
use super::{CoreDeliveryObservationBindingV1, CoreSessionErrorV1, Rc, Result};
use crate::{
    RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, State},
};
use contract::{
    command::{CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    time::Duration,
};
use zeroize::Zeroizing;

#[path = "core_delivery_output.rs"]
pub(in crate::core_session) mod output;
#[path = "core_delivery_source.rs"]
mod source;
pub use source::CoreDeliverySourceBackingV1;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Queued,
    Held,
    Refused,
    Retired,
}

struct Pending {
    original: RetainedBytesV1,
    number: u64,
    generation: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    status: Cell<Status>,
    held: Cell<bool>,
    collected: Cell<bool>,
    completed: Cell<bool>,
    source_slot: RefCell<std::rc::Weak<source::Slot>>,
}

pub(in crate::core_session) struct Shared {
    binding: CoreDeliveryObservationBindingV1,
    pending: RefCell<Option<Rc<Pending>>>,
    active: Cell<bool>,
    failed: Cell<bool>,
}
impl Shared {
    fn check(&self) -> Result<()> {
        if !self.active.get() || self.failed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.binding.remaining().map(|_| ())
    }
    fn remaining(&self, pending: &Rc<Pending>) -> Result<Duration> {
        let result = (|| {
            self.check()?;
            if !self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, pending))
                || !matches!(pending.status.get(), Status::Queued | Status::Held)
                || pending.collected.get()
            {
                return Err(CoreSessionErrorV1);
            }
            pending
                .original
                .check_current()
                .map_err(|_| CoreSessionErrorV1)?;
            let now = pending
                .clock
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .current_time()
                .map_err(|_| CoreSessionErrorV1)?;
            let remaining = pending
                .deadline
                .checked_sub(now)
                .filter(|n| *n > 0)
                .map(Duration::from_nanos)
                .ok_or(CoreSessionErrorV1)?;
            Ok(remaining.min(self.binding.remaining()?))
        })();
        if result.is_err() {
            pending.status.set(Status::Retired);
        }
        result
    }
}

/// Explicit intake for one original published send. Installation does not perform
/// a receipt read, create a subscription or publish success. Active drop closes use.
pub struct CoreDeliveryObservationHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreDeliveryObservationHandoffV1 {
    /// Take the exact retained request once, under its original deadline.
    /// # Errors
    /// Lost original operation, abandoned intake, reentrancy or expired request.
    pub fn take_request(&mut self) -> Result<Option<CoreDeliveryObservationWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending else {
            return Ok(None);
        };
        if pending.status.get() != Status::Queued {
            return Ok(None);
        }
        self.shared.remaining(&pending)?;
        pending.status.set(Status::Held);
        pending.held.set(true);
        Ok(Some(CoreDeliveryObservationWorkV1 {
            shared: Rc::clone(&self.shared),
            pending,
        }))
    }
}
impl Drop for CoreDeliveryObservationHandoffV1 {
    fn drop(&mut self) {
        if self.shared.active.get() {
            self.shared.failed.set(true);
        }
    }
}

/// One original `ObserveDelivery` request. It carries no native state or output
/// authority. The original operation and separately charged receipt read remain
/// mandatory for native observation; no new lifetime is granted here.
pub struct CoreDeliveryObservationWorkV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
}
impl CoreDeliveryObservationWorkV1 {
    /// Original minimum request/send allowance.
    /// # Errors
    /// Original loss, expiry, refusal, retirement or abandoned intake.
    pub fn remaining(&self) -> Result<Duration> {
        if self.pending.status.get() != Status::Held || !self.pending.held.get() {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending)
    }
    /// Exact request identity, checked before access.
    /// # Errors
    /// Original request or operation loss.
    pub fn request_number(&self) -> Result<u64> {
        self.remaining()?;
        Ok(self.pending.number)
    }
    /// Borrow only this request's exact operation command between fresh checks.
    /// # Errors
    /// Original loss before/during the callback; panic revokes the binding.
    pub fn with_command<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedCommandV1<'a>) -> R,
    ) -> Result<R> {
        self.remaining()?;
        let value = self.shared.binding.with_operation(|operation| {
            prepare(UntrustedCommandV1::ObserveDelivery { operation })
        })?;
        self.remaining()?;
        Ok(value)
    }
    /// Finish without publishing state. This cannot report a successful observation.
    /// # Errors
    /// Original request or operation loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.remaining()?;
        if self.pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.pending.status.set(Status::Refused);
        Ok(())
    }
}
impl Drop for CoreDeliveryObservationWorkV1 {
    fn drop(&mut self) {
        if self.shared.active.get() && self.pending.status.get() == Status::Held {
            self.shared.failed.set(true);
        }
        self.pending.held.set(false);
    }
}
macro_rules! redacted {
    ($($t:ty),+) => {$(impl fmt::Debug for $t {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(concat!(stringify!($t), "([redacted])"))
        }
    })+};
}
redacted!(
    CoreDeliveryObservationHandoffV1,
    CoreDeliveryObservationWorkV1
);

impl LinuxCoreSessionV1 {
    /// Install intake only on the core owning this exact published send binding.
    /// No successful completion or native consumer is installed.
    /// # Errors
    /// Foreign/duplicate binding, original loss, retirement or insufficient backing.
    pub fn install_delivery_observation_handoff(
        &mut self,
        binding: CoreDeliveryObservationBindingV1,
    ) -> Result<CoreDeliveryObservationHandoffV1> {
        self.run(|state| {
            binding.remaining()?;
            if state.unlock_retiring
                || state.delivery_handoff.is_some()
                || !Rc::ptr_eq(
                    state.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &binding.shared,
                )
                || mem::size_of::<Shared>()
                    + mem::size_of::<Pending>()
                    + mem::size_of::<CoreDeliveryObservationHandoffV1>()
                    + mem::size_of::<CoreDeliveryObservationWorkV1>()
                    + 1024
                    > binding.backing_limit()
            {
                return Err(CoreSessionErrorV1);
            }
            let shared = Rc::new(Shared {
                binding,
                pending: RefCell::new(None),
                active: Cell::new(true),
                failed: Cell::new(false),
            });
            shared.check()?;
            state.delivery_handoff = Some(Rc::clone(&shared));
            Ok(CoreDeliveryObservationHandoffV1 { shared })
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_delivery_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.delivery_handoff {
            shared.check()?;
        }
        self.check_delivery_completion()
    }
    fn delivery_operation(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Zeroizing<[u8; 16]>> {
        self.storage
            .with_bytes(original, |bytes| {
                let command = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|n| n != command.request_id()) {
                    return Err(StorageErrorV1::Unavailable);
                }
                let UntrustedCommandV1::ObserveDelivery { operation } = command.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                if operation.kind() != ReferenceKindV1::Operation {
                    return Err(StorageErrorV1::Unavailable);
                }
                Ok(Zeroizing::new(*operation.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn delivery_request_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let name = self.delivery_operation(original, None)?;
        let shared = self.delivery_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if !shared.binding.with_operation(|r| r.opaque() == &*name)? {
            return Ok(Some(RefusalV1::Stale));
        }
        if self.delivery_completion.is_some()
            || shared
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .is_some()
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::ObserveDelivery && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_delivery_request(&mut self, index: usize) -> Result<()> {
        if self.observation_count() >= crate::core_session::observations::OBSERVATIONS {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Limit);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ObserveDelivery || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() || request.generation != self.generation {
            request.refusal.get_or_insert(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let number = request.number;
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let name = self.delivery_operation(&original, Some(number))?;
        let shared = self.delivery_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if !shared.binding.with_operation(|r| r.opaque() == &*name)? {
            return Err(CoreSessionErrorV1);
        }
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(shared.binding.pending.deadline);
        *slot = Some(Rc::new(Pending {
            original,
            number,
            generation: request.generation,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            status: Cell::new(Status::Queued),
            held: Cell::new(false),
            collected: Cell::new(false),
            completed: Cell::new(false),
            source_slot: RefCell::new(std::rc::Weak::new()),
        }));
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(in crate::core_session) fn collect_delivery_request(&mut self) -> Result<bool> {
        let Some(shared) = &self.delivery_handoff else {
            return Ok(false);
        };
        shared.check()?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending else {
            return Ok(false);
        };
        if matches!(pending.status.get(), Status::Queued | Status::Held)
            && shared.remaining(&pending).is_ok()
        {
            return Ok(false);
        }
        if !matches!(pending.status.get(), Status::Refused | Status::Retired) {
            return Err(CoreSessionErrorV1);
        }
        let mut changed = false;
        if !pending.collected.get() {
            let i = self.index(pending.number)?;
            let request = self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::ObserveDelivery
                || request.phase != Phase::NativePending
            {
                return Err(CoreSessionErrorV1);
            }
            request.refusal = Some(RefusalV1::Unavailable);
            request.phase = Phase::Terminal;
            pending.collected.set(true);
            changed = true;
        }
        if !pending.held.get() {
            *shared
                .pending
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)? = None;
            changed = true;
        }
        Ok(changed)
    }
    pub(in crate::core_session) fn cancel_delivery_handoff(&mut self) {
        self.delivery_completion = None;
        if let Some(shared) = self.delivery_handoff.take() {
            shared.active.set(false);
            shared.binding.retire();
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::ObserveDelivery && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
