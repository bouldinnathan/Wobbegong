//! Exact one-use request ownership; no fresh authentication or mutation authority.
use super::super::{
    CoreContactAbandonmentPreviewHandoffV1, Pending as Preview, Shared as Previews, Status,
    WorkStatus,
};
use super::CoreContactAbandonmentResourcesV1;
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

const CONFIRMATION_BACKING: usize = 8 * 1024;

#[path = "core_contact_authentication_backing.rs"]
mod authentication_backing;
pub use authentication_backing::CoreContactAuthenticationBackingV1;
#[path = "core_contact_abandonment_outcome.rs"]
pub(in crate::core_session) mod outcome;
#[path = "core_contact_abandonment_retirement.rs"]
pub(in crate::core_session) mod retirement;
pub use outcome::{
    CoreContactAbandonmentOutcomeOutputFenceV1, CoreContactAbandonmentOutcomeResourcesV1,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputPhase {
    Active,
    Draining,
    Drained,
}

// Retained by both accepted request and native work, with its own actual charge.
// No reset or standalone success setter: only the exact guarded outcome join
// records completion. A possible dispatch alone proves no commit.
pub(in crate::core_session) struct DispatchEffect {
    attempted: Cell<bool>,
    committed: Cell<bool>,
    _memory: MetadataCharge,
}
impl DispatchEffect {
    pub(in crate::core_session) fn attempted(&self) -> bool {
        self.attempted.get()
    }
    pub(in crate::core_session) fn committed(&self) -> bool {
        self.attempted.get() && self.committed.get()
    }
}

struct Pending {
    source: Rc<Preview>,
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    status: Cell<WorkStatus>,
    authentication_reserved: Cell<bool>,
    output: Cell<OutputPhase>,
    effect: Rc<DispatchEffect>,
    outcome_name: Zeroizing<[u8; 16]>,
    outcome_reserved: Cell<bool>,
    outcome_completed: Cell<bool>,
    outcome_published: Cell<Option<bool>>,
    _memory: MetadataCharge,
}
pub(in crate::core_session) struct Shared {
    preview: Rc<Previews>,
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
            let transferred = self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| p.output.get() == OutputPhase::Drained);
            let current = if transferred {
                self.preview.journal.catalogue.is_current()?
            } else {
                self.preview.current()?
            };
            if !current {
                return Ok(false);
            }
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
            if !matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
                || !pending.source.completed.get()
                || pending.deadline > pending.source.deadline
            {
                return Err(CoreSessionErrorV1);
            }
            let source = if pending.output.get() == OutputPhase::Drained {
                self.retired_source_remaining(pending)?
            } else {
                if pending.source.published.get() != Some(false) {
                    return Err(CoreSessionErrorV1);
                }
                self.preview.remaining(&pending.source)?
            };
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
            Ok(remaining.min(source))
        })();
        if result.is_err() && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
        {
            pending.status.set(WorkStatus::Retired);
        }
        result
    }
}

/// Explicit intake under the exact original preview scope, disabled unless installed.
/// A published intent can be consumed once. This supplies no human/account receipt,
/// trusted prompt, mutation dispatch or successful output. Dropping active intake
/// abandons its core. No ordinary consumer is installed by this API.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentConfirmationHandoffV1;
/// let forged = CoreContactAbandonmentConfirmationHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreContactAbandonmentConfirmationHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreContactAbandonmentConfirmationHandoffV1 {
    /// Observe original preview/completed-unlock retirement, not authentication.
    /// # Errors
    /// Abandoned ownership or original scope/storage loss.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }
    /// Take the exact captured request once after its original intent was consumed.
    /// # Errors
    /// Lost original source/operation/request, expiry or reentrant access.
    pub fn take_request(&mut self) -> Result<Option<CoreContactAbandonmentConfirmationWorkV1>> {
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
        Ok(Some(CoreContactAbandonmentConfirmationWorkV1 {
            pending,
            shared: Rc::clone(&self.shared),
        }))
    }
}
impl Drop for CoreContactAbandonmentConfirmationHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// Original accepted request and consumed preview, retaining exact charged ownership.
/// The fixed native adapter must move the same retained check into its owner and
/// preserve actual child/desktop/native/source clocks. Refusals remain `NotApplied`
/// before the attempt marker and Indeterminate afterward. The marker grants no
/// permission; there is no prompt, native dispatch or success setter here.
/// Active drop abandons the core; refusal retains accounting until actual drop.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentConfirmationWorkV1;
/// fn duplicate(v: &CoreContactAbandonmentConfirmationWorkV1) -> CoreContactAbandonmentConfirmationWorkV1 { v.clone() }
/// ```
pub struct CoreContactAbandonmentConfirmationWorkV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl CoreContactAbandonmentConfirmationWorkV1 {
    /// Check original accepted bytes, consumed preview, source operation and clocks.
    /// # Errors
    /// Lost, refused, retired, expired or abandoned original ownership.
    pub fn check_current(&self) -> Result<()> {
        if self.pending.status.get() != WorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending).map(|_| ())
    }
    /// Require the original actual completed unlock; equal descriptions do not suffice.
    /// # Errors
    /// Foreign or lost unlock, source, request or lifetime.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared
            .preview
            .journal
            .catalogue
            .scope
            .check_intent(intent)?;
        self.check_current()
    }
    /// Match the exact original resources, not copied names or equal request numbers.
    /// # Errors
    /// Foreign, collected, released or expired original preview/request.
    pub fn matches_preview(&self, preview: &CoreContactAbandonmentResourcesV1) -> Result<()> {
        self.check_current()?;
        preview.check_current()?;
        if !Rc::ptr_eq(&self.shared.preview, &preview.work.shared)
            || !Rc::ptr_eq(&self.pending.source, &preview.work.pending)
        {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
    /// Earlier original request/preview/source allowance, never a renewed clock.
    /// # Errors
    /// Original ownership, input or deadline loss.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        self.shared.remaining(&self.pending)
    }
    /// Fixed precharged native wrapper bound; not prompt backing or authority.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        CONFIRMATION_BACKING
    }
    /// Record one possible dispatch before the fixed endpoint can enqueue a write.
    ///
    /// This only narrows effect reporting. Exact backing proves request ownership,
    /// never fresh authentication, consent, native authority or output retirement.
    /// The fixed endpoint must independently establish all of those prerequisites.
    /// Even an enqueue failure after this marker is Indeterminate; there is no
    /// rollback, retry, committed setter or successful view. The original clocks
    /// and charges remain in force. An active owner drop still closes its core.
    /// # Errors
    /// Foreign/lost backing, original request/source/clock loss or repeated attempt.
    /// Repetition refuses active work without clearing the original uncertainty.
    pub fn begin_dispatch_attempt(
        &mut self,
        backing: &CoreContactAuthenticationBackingV1,
    ) -> Result<()> {
        backing.check_work(self)?;
        if self.pending.effect.attempted.replace(true) {
            self.pending.status.set(WorkStatus::Refused);
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }

    /// Refuse without dropping original retained metadata or granting mutation.
    /// Before a dispatch attempt this is `NotApplied`; afterward it is Indeterminate.
    /// The native owner must retain preview data through checked output retirement.
    /// # Errors
    /// Previously refused/retired work, lost original source or expired clock.
    pub fn refuse_unavailable(&mut self) -> Result<()> {
        self.check_current()?;
        self.pending.status.set(WorkStatus::Refused);
        Ok(())
    }
}
impl Drop for CoreContactAbandonmentConfirmationWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl fmt::Debug for CoreContactAbandonmentConfirmationHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentConfirmationHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreContactAbandonmentConfirmationWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentConfirmationWorkV1([redacted])")
    }
}
impl LinuxCoreSessionV1 {
    /// Install one-use confirmation intake only under this core's exact preview scope.
    /// No native consumer, prompt, fresh authentication or mutation is installed.
    /// # Errors
    /// Foreign/missing/duplicate/retired scope or exhausted backing closes this core.
    pub fn install_contact_abandonment_confirmation_handoff(
        &mut self,
        preview: &CoreContactAbandonmentPreviewHandoffV1,
    ) -> Result<CoreContactAbandonmentConfirmationHandoffV1> {
        self.run(|state| {
            if state.unlock_retiring
                || state.abandonment_confirmation_handoff.is_some()
                || !Rc::ptr_eq(
                    state
                        .contact_abandonment_handoff
                        .as_ref()
                        .ok_or(CoreSessionErrorV1)?,
                    &preview.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            preview.shared.check()?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreContactAbandonmentConfirmationHandoffV1>()
                        + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                preview: Rc::clone(&preview.shared),
                status: Cell::new(Status::Active),
                pending: RefCell::new(None),
                _memory: memory,
            });
            shared.check()?;
            state.abandonment_confirmation_handoff = Some(Rc::clone(&shared));
            Ok(CoreContactAbandonmentConfirmationHandoffV1 { shared })
        })
    }
}
impl State {
    pub(in crate::core_session) fn check_abandonment_confirmation_handoff(&mut self) -> Result<()> {
        if let Some(shared) = &self.abandonment_confirmation_handoff
            && !shared.current()?
        {
            self.cancel_abandonment_confirmation_handoff();
        }
        Ok(())
    }
    fn decode_abandonment_confirmation(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Zeroizing<[u8; 16]>> {
        self.storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|n| value.request_id() != n) {
                    return Err(StorageErrorV1::Unavailable);
                }
                let UntrustedCommandV1::AbandonContactOperation { intent } = value.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                Ok(Zeroizing::new(*intent.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn abandonment_confirmation_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let name = self.decode_abandonment_confirmation(original, None)?;
        let shared = self
            .abandonment_confirmation_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if !self.abandonment_reference(ReferenceKindV1::Intent, &name) {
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
                .any(|r| r.command == CommandKindV1::AbandonContactOperation && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_abandonment_confirmation(
        &mut self,
        index: usize,
    ) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::AbandonContactOperation
            || request.phase != Phase::Capture
        {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() || request.generation != self.generation {
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let number = request.number;
        let name = self.decode_abandonment_confirmation(&original, Some(number))?;
        if !self.abandonment_reference(ReferenceKindV1::Intent, &name) {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let memory = original
            .charge_core_work_metadata(
                mem::size_of::<Pending>()
                    + mem::size_of::<CoreContactAbandonmentConfirmationWorkV1>()
                    + 1024
                    + CONFIRMATION_BACKING,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let effect = Rc::new(DispatchEffect {
            attempted: Cell::new(false),
            committed: Cell::new(false),
            _memory: original
                .charge_core_work_metadata(mem::size_of::<DispatchEffect>() + 512)
                .map_err(|_| CoreSessionErrorV1)?,
        });
        let shared = Rc::clone(
            self.abandonment_confirmation_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?,
        );
        shared.check()?;
        let source = shared
            .preview
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone()
            .ok_or(CoreSessionErrorV1)?;
        shared.preview.remaining(&source)?;
        if !source.completed.get() || source.published.get() != Some(true) || source.intent != name
        {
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
        self.release_abandonment_reference(ReferenceKindV1::Intent, &name)?;
        // Same issuer, fresh unpublished syntax. Consuming the old intent never
        // reuses the old journal operation name or grants an outcome.
        let outcome_name = self.issuer.issue()?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(source.deadline);
        *slot = Some(Rc::new(Pending {
            source,
            original,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            status: Cell::new(WorkStatus::Queued),
            authentication_reserved: Cell::new(false),
            output: Cell::new(OutputPhase::Active),
            effect: Rc::clone(&effect),
            outcome_name,
            outcome_reserved: Cell::new(false),
            outcome_completed: Cell::new(false),
            outcome_published: Cell::new(None),
            _memory: memory,
        }));
        request.abandonment_dispatch_effect = Some(effect);
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(in crate::core_session) fn abandonment_confirmation_retains_source(&self) -> Result<bool> {
        let Some(shared) = &self.abandonment_confirmation_handoff else {
            return Ok(false);
        };
        let slot = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let Some(pending) = slot.as_ref() else {
            return Ok(false);
        };
        if !matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held) {
            return Ok(false);
        }
        let source = shared
            .preview
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        if !source
            .as_ref()
            .is_some_and(|p| Rc::ptr_eq(p, &pending.source))
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(true)
    }
    pub(in crate::core_session) fn collect_abandonment_confirmation(&mut self) -> Result<bool> {
        let collected = self.collect_abandonment_outcome()?;
        let Some(shared) = &self.abandonment_confirmation_handoff else {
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
        if pending.outcome_completed.get() {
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
        if request.command != CommandKindV1::AbandonContactOperation
            || request.phase != Phase::NativePending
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
    pub(in crate::core_session) fn cancel_abandonment_confirmation_handoff(&mut self) {
        self.abandonment_outcome_completion = None;
        self.abandonment_output_retirement = None;
        if let Some(shared) = self.abandonment_confirmation_handoff.take() {
            if let Ok(slot) = shared.pending.try_borrow() {
                if let Some(pending) = &*slot {
                    pending.status.set(WorkStatus::Retired);
                }
            } else {
                shared.status.set(Status::Abandoned);
            }
            if shared.status.get() != Status::Abandoned {
                shared.status.set(Status::Retired);
            }
        }
        for request in
            self.requests.iter_mut().flatten().filter(|r| {
                r.command == CommandKindV1::AbandonContactOperation && r.phase.pending()
            })
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
