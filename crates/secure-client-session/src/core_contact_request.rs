//! Exact immutable comparison inputs, not native custody or contact trust.
use super::{CoreConversationListHandoffV1, Shared as Catalogue, history::Table};
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandDecodeLimitsV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::{Rc, Weak},
    time::Duration,
};
use zeroize::Zeroizing;

const INVITE: usize = 512;
const COMPARISON_BACKING: usize = 746 * 1024;
const RETAINED_BACKING: usize = 575 * 1024 + 512;

#[path = "core_contact_delivery.rs"]
pub(in crate::core_session) mod delivery;
pub use delivery::CoreContactComparisonOutputFenceV1;

#[path = "core_contact_confirmation.rs"]
pub(in crate::core_session) mod confirmation;
pub use confirmation::{
    CoreContactConfirmationHandoffV1, CoreContactConfirmationWorkV1,
    CoreContactOutcomeOutputFenceV1, CoreContactOutcomeResourcesV1, CoreContactPromptBackingV1,
    CoreConversationOutputFenceV1, CoreConversationResourcesV1, CoreConversationSelectionHandoffV1,
    CoreConversationSelectionWorkV1,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    Retired,
    Abandoned,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkStatus {
    Queued,
    Held,
    Refused,
    Retired,
    Collected,
    Abandoned,
}

struct Input {
    invite: Zeroizing<[u8; INVITE]>,
    length: usize,
    history: Zeroizing<[u8; 16]>,
}

struct Pending {
    input: Input,
    intent: Zeroizing<[u8; 16]>,
    completed: Cell<bool>,
    published: Cell<Option<bool>>,
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    status: Cell<WorkStatus>,
    borrowing: Cell<bool>,
    _memory: MetadataCharge,
}

pub(in crate::core_session) struct Shared {
    catalogue: Rc<Catalogue>,
    history: Weak<Table>,
    status: Cell<Status>,
    pending: RefCell<Option<Rc<Pending>>>,
    _memory: MetadataCharge,
}

impl Shared {
    fn current(&self) -> Result<bool> {
        match self.status.get() {
            Status::Retired => return Ok(false),
            Status::Abandoned => return Err(CoreSessionErrorV1),
            Status::Active => (),
        }
        let result = (|| {
            if !self.catalogue.is_current()? {
                return Ok(false);
            }
            self.history
                .upgrade()
                .ok_or(CoreSessionErrorV1)?
                .check_parent_after_parent_check(&self.catalogue)?;
            if self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| p.status.get() == WorkStatus::Abandoned)
            {
                return Err(CoreSessionErrorV1);
            }
            Ok(true)
        })();
        match result {
            Ok(false) => self.status.set(Status::Retired),
            Err(_) => self.status.set(Status::Abandoned),
            Ok(true) => (),
        }
        result
    }

    fn check(&self) -> Result<()> {
        self.current()?.then_some(()).ok_or(CoreSessionErrorV1)
    }

    fn remaining(&self, pending: &Pending) -> Result<Duration> {
        let result = (|| {
            self.check()?;
            if !matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held) {
                return Err(CoreSessionErrorV1);
            }
            pending
                .original
                .check_current()
                .map_err(|_| CoreSessionErrorV1)?;
            let history = self.history.upgrade().ok_or(CoreSessionErrorV1)?;
            let original = history
                .ready_deadline(&pending.input.history)?
                .ok_or(CoreSessionErrorV1)?;
            if pending.deadline > original {
                return Err(CoreSessionErrorV1);
            }
            let now = pending
                .clock
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .current_time()
                .map_err(|_| CoreSessionErrorV1)?;
            pending
                .deadline
                .checked_sub(now)
                .filter(|n| *n > 0)
                .map(Duration::from_nanos)
                .ok_or(CoreSessionErrorV1)
        })();
        if result.is_err() && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
        {
            pending.status.set(WorkStatus::Retired);
        }
        result
    }
}

/// Exclusive intake for one exact accepted contact-comparison request.
///
/// Installation requires this core's completed unlock and existing history input
/// table. It issues no native operation, successful comparison, intent or trust.
/// Active intake abandonment closes its core. A fixed native adapter must still
/// precharge its own concrete preparation/result backing and supervise actual
/// custody, selected child and trusted desktop before and after use.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactComparisonHandoffV1;
/// let forged = CoreContactComparisonHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreContactComparisonHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreContactComparisonHandoffV1 {
    /// Observe irreversible completed-unlock retirement, without driving I/O.
    /// # Errors
    /// Abandonment or original scope, storage, clock or history-table loss.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }

    /// Take one accepted request once, only after actual core capture.
    /// # Errors
    /// Retired/expired request, lost input, scope or storage, or reentrant access.
    pub fn take_request(&mut self) -> Result<Option<CoreContactComparisonWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending.filter(|p| p.status.get() == WorkStatus::Queued) else {
            return Ok(None);
        };
        self.shared.remaining(&pending)?;
        pending.status.set(WorkStatus::Held);
        Ok(Some(CoreContactComparisonWorkV1 {
            pending,
            shared: Rc::clone(&self.shared),
        }))
    }
}
impl Drop for CoreContactComparisonHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// Original invite and finished history under one accepted request's owner.
///
/// Uploaded bytes remain untrusted. This handle grants neither contact trust nor
/// native read/output authority. It keeps request metadata charged, but cannot
/// keep the core, uploaded history or a native lease alive. Native preparation
/// must independently precharge every copy and keep this owner through actual
/// drop. No success setter or substitute candidate can complete this request.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactComparisonWorkV1;
/// fn duplicate(value: &CoreContactComparisonWorkV1) -> CoreContactComparisonWorkV1 { value.clone() }
/// ```
pub struct CoreContactComparisonWorkV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl CoreContactComparisonWorkV1 {
    /// Precharge the fixed native comparison's retained data and parser scratch.
    ///
    /// This is memory accounting only, never native, output or contact authority.
    /// The original uploaded history remains separately charged. Consequently a
    /// size-valid upload may still be refused by the ordinary attachment budget.
    /// # Errors
    /// Lost original ownership or insufficient existing data budget.
    pub fn reserve_comparison(self) -> Result<CoreContactComparisonReservationV1> {
        self.check_current()?;
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(RETAINED_BACKING)
            .map_err(|_| CoreSessionErrorV1)?;
        let scratch = self
            .pending
            .original
            .charge_core_work_metadata(COMPARISON_BACKING - RETAINED_BACKING)
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        Ok(CoreContactComparisonReservationV1 {
            work: self,
            memory: Rc::new(ComparisonMemory {
                charge: RefCell::new(memory),
                limit: Cell::new(RETAINED_BACKING),
                reduced: Cell::new(false),
            }),
            scratch: Some(Rc::new(scratch)),
            data_issued: false,
            fences_issued: Cell::new(0),
        })
    }

    /// Check original request/input publication, scope, storage and clocks.
    /// # Errors
    /// Lost, cancelled, expired, refused or previously retired ownership.
    pub fn check_current(&self) -> Result<()> {
        if self.pending.status.get() != WorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending).map(|_| ())
    }

    /// Require the original actual completed unlock, never an equal description.
    /// # Errors
    /// Foreign/incomplete/retired unlock or request/input lifetime loss.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.catalogue.scope.check_intent(intent)?;
        self.check_current()
    }

    /// Borrow the exact accepted invite and finished published history together.
    ///
    /// Both references are callback-scoped. Checks before/after the callback reject
    /// owner loss; unwind or recursive borrowing permanently retires this request.
    /// Copies and external callback effects cannot be erased or rolled back here.
    /// Parsing/verification and native-copy accounting belong to the fixed adapter.
    ///
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreContactComparisonWorkV1;
    /// fn escape(work: &CoreContactComparisonWorkV1) -> &[u8] {
    ///     work.with_candidate_inputs(|_, history| history).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Noncurrent owner/input or original expiry before/after borrowed preparation.
    pub fn with_candidate_inputs<R>(
        &self,
        prepare: impl for<'a> FnOnce(&'a [u8], &'a [u8]) -> R,
    ) -> Result<R> {
        self.check_current()?;
        if self.pending.borrowing.replace(true) {
            self.pending.status.set(WorkStatus::Retired);
            return Err(CoreSessionErrorV1);
        }
        let mut guard = BorrowGuard {
            pending: &self.pending,
            armed: true,
        };
        let table = self.shared.history.upgrade().ok_or(CoreSessionErrorV1)?;
        let value = table.with_ready(&self.pending.input.history, |history| {
            prepare(
                &self.pending.input.invite[..self.pending.input.length],
                history,
            )
        })?;
        self.check_current()?;
        guard.armed = false;
        Ok(value)
    }

    /// Remaining earlier request/upload allowance; never a replacement clock.
    /// # Errors
    /// Expired, cancelled or lost original owners.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        self.shared.remaining(&self.pending)
    }

    /// Complete an Unavailable refusal without successful output or mutation.
    /// # Errors
    /// Noncurrent request/input or original lifetime loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        if self.pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.pending.status.set(WorkStatus::Refused);
        Ok(())
    }
}

struct ComparisonMemory {
    charge: RefCell<MetadataCharge>,
    limit: Cell<usize>,
    reduced: Cell<bool>,
}

/// Fixed backing for one original comparison request, with no success setter.
///
/// A separate non-cloneable data charge follows the actual queued candidate.
/// Dropping this reservation abandons unfinished work even when that charge
/// survives in a native queue. Neither handle can keep native custody alive.
pub struct CoreContactComparisonReservationV1 {
    work: CoreContactComparisonWorkV1,
    memory: Rc<ComparisonMemory>,
    scratch: Option<Rc<MetadataCharge>>,
    data_issued: bool,
    fences_issued: Cell<usize>,
}

impl CoreContactComparisonReservationV1 {
    /// Observe orderly retirement without granting data use or renewing ownership.
    /// # Errors
    /// Abandonment, original input/scope loss or expiry while work is still held.
    pub fn is_current(&self) -> Result<bool> {
        if !self.work.shared.current()? {
            return Ok(false);
        }
        match self.work.pending.status.get() {
            WorkStatus::Collected => Ok(false),
            WorkStatus::Held => self.check_current().map(|()| true),
            WorkStatus::Queued
            | WorkStatus::Refused
            | WorkStatus::Retired
            | WorkStatus::Abandoned => Err(CoreSessionErrorV1),
        }
    }

    /// Check the original request and uploaded history owners and deadlines.
    /// # Errors
    /// Cancelled, expired, abandoned or lost original ownership.
    pub fn check_current(&self) -> Result<()> {
        self.work.check_current()
    }

    /// Require the same actual completed unlock.
    /// # Errors
    /// Foreign or retired unlock, original request or input.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.work.check_completed_unlock(intent)
    }

    /// Borrow the exact immutable accepted inputs under before/after checks.
    /// # Errors
    /// Original ownership, clock or reentrant-borrow failure.
    pub fn with_candidate_inputs<R>(
        &self,
        prepare: impl for<'a> FnOnce(&'a [u8], &'a [u8]) -> R,
    ) -> Result<R> {
        self.work.with_candidate_inputs(prepare)
    }

    /// Original earlier request/upload allowance; does not reset either clock.
    /// # Errors
    /// Original ownership or deadline loss.
    pub fn remaining(&self) -> Result<Duration> {
        self.work.remaining()
    }

    /// Fixed accounting ceiling for the concrete adapter, never caller-selected.
    #[must_use]
    pub fn backing_limit(&self) -> usize {
        if self.scratch.is_some() {
            COMPARISON_BACKING
        } else {
            self.memory.limit.get()
        }
    }

    /// Fixed post-parser bound, before accounting retirement; no use authority.
    #[must_use]
    pub fn retained_backing_limit(&self) -> usize {
        self.memory.limit.get()
    }

    /// Retire parser scratch after the actual native result and future destruction.
    ///
    /// Memory accounting only. The fixed adapter must first prove that parsing,
    /// replay, decrypted scratch and the completed future have actually died and
    /// that all surviving objects fit the fixed retained bound. Requiring mutable
    /// access to the exact data lease prevents releasing queued candidate scratch
    /// from the reservation alone. Cancellation never invokes this transition.
    /// # Errors
    /// Wrong data lease, repeated retirement or original ownership/clock loss.
    pub fn finish_preparation(
        &mut self,
        data: &mut CoreContactComparisonDataChargeV1,
    ) -> Result<()> {
        self.check_current()?;
        if !self.data_issued
            || !Rc::ptr_eq(&self.memory, &data.memory)
            || !Rc::ptr_eq(
                self.scratch.as_ref().ok_or(CoreSessionErrorV1)?,
                data.scratch.as_ref().ok_or(CoreSessionErrorV1)?,
            )
        {
            return Err(CoreSessionErrorV1);
        }
        self.scratch = None;
        data.scratch = None;
        self.check_current()
    }

    /// Move one memory-only lease into the actual native candidate before enqueue.
    ///
    /// This lease grants no use, request completion or lifetime extension. Its
    /// sole purpose is keeping backing charged until actual data destruction.
    /// # Errors
    /// Already issued, original request/input loss or expiry.
    pub fn take_data_charge(&mut self) -> Result<CoreContactComparisonDataChargeV1> {
        self.check_current()?;
        if self.data_issued {
            return Err(CoreSessionErrorV1);
        }
        self.data_issued = true;
        Ok(CoreContactComparisonDataChargeV1 {
            memory: Rc::clone(&self.memory),
            scratch: Some(Rc::clone(self.scratch.as_ref().ok_or(CoreSessionErrorV1)?)),
        })
    }

    /// Request only an Unavailable refusal, never comparison success.
    /// # Errors
    /// Original request/input loss or expiry.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.work.refuse_unavailable()
    }
}

/// Non-cloneable memory accounting, deliberately without an authority check API.
///
/// Retain through actual queued/returned data destruction even after cancellation.
/// It cannot access inputs, prolong a request or native lease, or grant output.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactComparisonDataChargeV1;
/// fn duplicate(value: &CoreContactComparisonDataChargeV1) -> CoreContactComparisonDataChargeV1 { value.clone() }
/// ```
pub struct CoreContactComparisonDataChargeV1 {
    memory: Rc<ComparisonMemory>,
    scratch: Option<Rc<MetadataCharge>>,
}

impl fmt::Debug for CoreContactComparisonReservationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactComparisonReservationV1([redacted])")
    }
}
impl fmt::Debug for CoreContactComparisonDataChargeV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactComparisonDataChargeV1([redacted])")
    }
}
struct BorrowGuard<'a> {
    pending: &'a Pending,
    armed: bool,
}
impl Drop for BorrowGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pending.status.set(WorkStatus::Retired);
        }
        self.pending.borrowing.set(false);
    }
}
impl Drop for CoreContactComparisonWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl fmt::Debug for CoreContactComparisonHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactComparisonHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreContactComparisonWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactComparisonWorkV1([redacted])")
    }
}

impl LinuxCoreSessionV1 {
    /// Install exact comparison intake under this core's existing input/unlock scope.
    /// No ordinary native consumer, success output or confirmation is installed.
    /// # Errors
    /// Foreign, missing, duplicate or retired input/unlock scope; exhausted storage.
    pub fn install_contact_comparison_handoff(
        &mut self,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<CoreContactComparisonHandoffV1> {
        self.run(|state| {
            if state.unlock_retiring
                || state.contact_handoff.is_some()
                || !Rc::ptr_eq(
                    state.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &catalogue.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            let history = state.history_ingress.as_ref().ok_or(CoreSessionErrorV1)?;
            history.check_parent(&catalogue.shared)?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreContactComparisonHandoffV1>()
                        + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                catalogue: Rc::clone(&catalogue.shared),
                history: Rc::downgrade(history),
                status: Cell::new(Status::Active),
                pending: RefCell::new(None),
                _memory: memory,
            });
            shared.check()?;
            state.contact_handoff = Some(Rc::clone(&shared));
            Ok(CoreContactComparisonHandoffV1 { shared })
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_contact_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.contact_handoff {
            shared.check()?;
        }
        Ok(())
    }

    fn decode_contact_input(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Input> {
        self.storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|number| value.request_id() != number) {
                    return Err(StorageErrorV1::Unavailable);
                }
                let UntrustedCommandV1::VerifyContact { invite, history } = value.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                let mut input = Input {
                    invite: Zeroizing::new([0; INVITE]),
                    length: invite.len(),
                    history: Zeroizing::new(*history.opaque()),
                };
                input
                    .invite
                    .get_mut(..input.length)
                    .ok_or(StorageErrorV1::Unavailable)?
                    .copy_from_slice(invite);
                Ok(input)
            })
            .map_err(|_| CoreSessionErrorV1)
    }

    pub(in crate::core_session) fn contact_request_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let input = self.decode_contact_input(original, None)?;
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if shared
            .history
            .upgrade()
            .ok_or(CoreSessionErrorV1)?
            .ready_deadline(&input.history)?
            .is_none()
        {
            return Ok(Some(RefusalV1::Stale));
        }
        if shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .is_some()
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::VerifyContact && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }

    pub(in crate::core_session) fn begin_contact_request(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::VerifyContact || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() || request.generation != self.generation {
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let number = request.number;
        // Charge the actual retained input, request and work owners before copying.
        let memory = original
            .charge_core_work_metadata(
                mem::size_of::<Pending>() + mem::size_of::<CoreContactComparisonWorkV1>() + 1024,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let input = self.decode_contact_input(&original, Some(number))?;
        let intent = self.issuer.issue()?;
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        let Some(deadline) = shared
            .history
            .upgrade()
            .ok_or(CoreSessionErrorV1)?
            .ready_deadline(&input.history)?
        else {
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        };
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(deadline);
        *slot = Some(Rc::new(Pending {
            input,
            intent,
            completed: Cell::new(false),
            published: Cell::new(None),
            original,
            number: request.number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            status: Cell::new(WorkStatus::Queued),
            borrowing: Cell::new(false),
            _memory: memory,
        }));
        request.phase = Phase::NativePending;
        Ok(())
    }

    pub(in crate::core_session) fn collect_contact_request(&mut self) -> Result<bool> {
        let collected = self.collect_contact_completion()?;
        let Some(shared) = &self.contact_handoff else {
            return Ok(collected);
        };
        shared.check()?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending else {
            return Ok(collected);
        };
        if pending.completed.get() {
            return Ok(collected);
        }
        if matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
            && shared.remaining(&pending).is_ok()
        {
            return Ok(false);
        }
        if !matches!(
            pending.status.get(),
            WorkStatus::Refused | WorkStatus::Retired
        ) {
            return Err(CoreSessionErrorV1);
        }
        let index = self.index(pending.number)?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::VerifyContact || request.phase != Phase::NativePending
        {
            return Err(CoreSessionErrorV1);
        }
        request.refusal = Some(RefusalV1::Unavailable);
        request.phase = Phase::Terminal;
        *shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)? = None;
        Ok(true)
    }

    pub(in crate::core_session) fn invalidate_contact_request(&self) {
        if let Some(shared) = &self.contact_handoff {
            if let Ok(slot) = shared.pending.try_borrow() {
                if let Some(pending) = &*slot {
                    pending.status.set(WorkStatus::Retired);
                }
            } else {
                shared.status.set(Status::Abandoned);
            }
        }
    }

    pub(in crate::core_session) fn cancel_contact_handoff(&mut self) {
        self.cancel_contact_confirmation_handoff();
        self.invalidate_contact_request();
        self.contact_completion = None;
        if let Some(shared) = self.contact_handoff.take()
            && shared.status.get() != Status::Abandoned
        {
            shared.status.set(Status::Retired);
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::VerifyContact && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
