//! Exact preparation intake from a published historical record; no abandonment grant.
use super::{
    CoreContactJournalHandoffV1, CoreContactJournalReservationV1, Pending as Journal,
    Shared as Journals, Status, WorkStatus,
};
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

#[path = "core_contact_abandonment_resources.rs"]
mod resources;
pub use confirmation::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
    CoreContactAbandonmentOutcomeOutputFenceV1, CoreContactAbandonmentOutcomeResourcesV1,
    CoreContactAuthenticationBackingV1,
};
pub(in crate::core_session) use resources::confirmation;
pub(in crate::core_session) use resources::delivery::Completion;
pub use resources::delivery::CoreContactAbandonmentOutputFenceV1;
pub use resources::{CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentResourcesV1};

struct Pending {
    source: Rc<Journal>,
    operation: Zeroizing<[u8; 16]>,
    intent: Zeroizing<[u8; 16]>,
    completed: Cell<bool>,
    published: Cell<Option<bool>>,
    ordinal: usize,
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    status: Cell<WorkStatus>,
    _memory: MetadataCharge,
}
impl Pending {
    fn remaining_input(&self) -> Result<Duration> {
        self.original
            .check_current()
            .map_err(|_| CoreSessionErrorV1)?;
        let now = self
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        self.deadline
            .checked_sub(now)
            .filter(|v| *v > 0)
            .map(Duration::from_nanos)
            .ok_or(CoreSessionErrorV1)
    }
}
pub(in crate::core_session) struct Shared {
    journal: Rc<Journals>,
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
            if !self.journal.current()? {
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
                || pending.ordinal >= super::ITEMS
                || !pending.source.completed.get()
                || pending
                    .source
                    .published
                    .get()
                    .is_none_or(|mask| mask & (1_u64 << pending.ordinal) == 0)
                || pending.deadline > pending.source.deadline
            {
                return Err(CoreSessionErrorV1);
            }
            let source = self.journal.remaining(&pending.source)?;
            let own = pending.remaining_input()?;
            Ok(own.min(source))
        })();
        if result.is_err() && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
        {
            pending.status.set(WorkStatus::Retired);
        }
        result
    }
}

/// Explicit intake for one preparation request against a still-published Prepared operation.
/// No preview, intent reference, authentication, successful output or mutation is granted.
/// Dropping active intake fails its core closed; normal unlock retirement revokes it.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentPreviewHandoffV1;
/// let forged = CoreContactAbandonmentPreviewHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreContactAbandonmentPreviewHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreContactAbandonmentPreviewHandoffV1 {
    /// Observe original completed-unlock and journal-intake retirement.
    /// # Errors
    /// Abandoned ownership, storage loss or reentrant access.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }
    /// Take the exact original accepted preparation request once.
    /// # Errors
    /// Lost source/reference, original deadline, scope or storage.
    pub fn take_request(&mut self) -> Result<Option<CoreContactAbandonmentPreviewWorkV1>> {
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
        Ok(Some(CoreContactAbandonmentPreviewWorkV1 {
            shared: Rc::clone(&self.shared),
            pending,
        }))
    }
}
impl Drop for CoreContactAbandonmentPreviewHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// Non-cloneable original preparation request, not an immutable preview or native entry.
/// A fixed native adapter must independently resolve this exact source and preserve
/// its custody/child/desktop restrictions. Completion requires the exact retained
/// resources and the fixed endpoint's checked preview/output composition.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentPreviewWorkV1;
/// fn duplicate(value: &CoreContactAbandonmentPreviewWorkV1) { let _: CoreContactAbandonmentPreviewWorkV1 = value.clone(); }
/// ```
pub struct CoreContactAbandonmentPreviewWorkV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
}
impl CoreContactAbandonmentPreviewWorkV1 {
    /// Check the original request and the exact source operation's live publication.
    /// # Errors
    /// Released, retired, expired, cancelled or lost original ownership.
    pub fn check_current(&self) -> Result<()> {
        if self.pending.status.get() != WorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending).map(|_| ())
    }
    /// Require this request's actual original completed unlock.
    /// # Errors
    /// Foreign, incomplete or lost original unlock/request.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.journal.catalogue.scope.check_intent(intent)?;
        self.check_current()
    }
    /// Non-consuming routing to the exact original journal reservation.
    /// # Errors
    /// Lost original source, request, publication or deadline.
    pub fn matches_journal(&self, source: &CoreContactJournalReservationV1) -> Result<bool> {
        self.check_current()?;
        source.check_current()?;
        let same = Rc::ptr_eq(&self.shared.journal, &source.work.shared)
            && Rc::ptr_eq(&self.pending.source, &source.work.pending);
        source.check_current()?;
        self.check_current()?;
        Ok(same)
    }
    /// Borrow only the original operation's untrusted reference syntax.
    /// This neither extracts a native entry nor grants preview/output authority.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreContactAbandonmentPreviewWorkV1;
    /// fn escape(value: &CoreContactAbandonmentPreviewWorkV1) -> &[u8; 16] {
    ///     value.with_operation_reference(|reference| reference.opaque()).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Source/reference/request loss before or after the callback.
    pub fn with_operation_reference<R>(
        &self,
        use_reference: impl for<'a> FnOnce(UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        // A collected preview cannot expose names or poison a separately retained
        // operation whose old output has already drained. Active failures below
        // still abandon the original preview, including callback unwind.
        if self.pending.status.get() == WorkStatus::Collected {
            return Err(CoreSessionErrorV1);
        }
        let mut guard = BorrowGuard {
            work: self,
            armed: true,
        };
        self.check_current()?;
        let value = use_reference(
            UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &self.pending.operation)
                .map_err(|_| CoreSessionErrorV1)?,
        );
        self.check_current()?;
        guard.armed = false;
        Ok(value)
    }
    /// Remaining earlier source/request allowance; never a renewed lifetime.
    /// # Errors
    /// Original scope, source, input or clock loss.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        self.shared.remaining(&self.pending)
    }
    /// Finish only an Unavailable refusal, retaining no successful preview or intent.
    /// # Errors
    /// Original request/source/reference or completed-unlock loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        self.pending.status.set(WorkStatus::Refused);
        Ok(())
    }
}
struct BorrowGuard<'a> {
    work: &'a CoreContactAbandonmentPreviewWorkV1,
    armed: bool,
}
impl Drop for BorrowGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.work.pending.status.set(WorkStatus::Abandoned);
            self.work.shared.status.set(Status::Abandoned);
        }
    }
}
impl Drop for CoreContactAbandonmentPreviewWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl fmt::Debug for CoreContactAbandonmentPreviewHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentPreviewHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreContactAbandonmentPreviewWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentPreviewWorkV1([redacted])")
    }
}
impl LinuxCoreSessionV1 {
    /// Install preparation intake under this core's exact live journal handoff.
    /// No normal consumer, native preview, fresh authentication or abandonment is installed.
    /// # Errors
    /// Foreign/duplicate/retired journal ownership, scope loss or exhausted backing.
    pub fn install_contact_abandonment_preview_handoff(
        &mut self,
        journal: &CoreContactJournalHandoffV1,
    ) -> Result<CoreContactAbandonmentPreviewHandoffV1> {
        self.run(|state| {
            if state.unlock_retiring
                || state.contact_abandonment_handoff.is_some()
                || !Rc::ptr_eq(
                    state
                        .contact_journal_handoff
                        .as_ref()
                        .ok_or(CoreSessionErrorV1)?,
                    &journal.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            journal.shared.check()?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreContactAbandonmentPreviewHandoffV1>()
                        + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                journal: Rc::clone(&journal.shared),
                status: Cell::new(Status::Active),
                pending: RefCell::new(None),
                _memory: memory,
            });
            shared.check()?;
            state.contact_abandonment_handoff = Some(Rc::clone(&shared));
            Ok(CoreContactAbandonmentPreviewHandoffV1 { shared })
        })
    }
}
impl State {
    pub(in crate::core_session) fn check_contact_abandonment_handoff(&mut self) -> Result<()> {
        if let Some(shared) = &self.contact_abandonment_handoff
            && !shared.current()?
        {
            self.cancel_contact_abandonment_handoff();
        }
        Ok(())
    }
    fn decode_abandonment_preparation(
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
                let UntrustedCommandV1::PrepareContactAbandonment { operation } = value.command()
                else {
                    return Err(StorageErrorV1::Unavailable);
                };
                Ok(Zeroizing::new(*operation.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn contact_abandonment_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let operation = self.decode_abandonment_preparation(original, None)?;
        let shared = self
            .contact_abandonment_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if self.journal_prepared_operation(&operation)?.is_none() {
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
                .any(|r| r.command == CommandKindV1::PrepareContactAbandonment && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_contact_abandonment(
        &mut self,
        index: usize,
    ) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::PrepareContactAbandonment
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
        let operation = self.decode_abandonment_preparation(&original, Some(number))?;
        let Some((source, ordinal)) = self.journal_prepared_operation(&operation)? else {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        };
        let memory = original
            .charge_core_work_metadata(
                mem::size_of::<Pending>()
                    + mem::size_of::<CoreContactAbandonmentPreviewWorkV1>()
                    + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let intent = self.issuer.issue()?;
        let shared = Rc::clone(
            self.contact_abandonment_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?,
        );
        shared.check()?;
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
        request.work_deadline = request.work_deadline.min(source.deadline);
        *slot = Some(Rc::new(Pending {
            source,
            ordinal,
            operation,
            intent,
            completed: Cell::new(false),
            published: Cell::new(None),
            original,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            status: Cell::new(WorkStatus::Queued),
            _memory: memory,
        }));
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(in crate::core_session) fn collect_contact_abandonment(&mut self) -> Result<bool> {
        let collected = self.collect_abandonment_completion()?;
        let Some(shared) = &self.contact_abandonment_handoff else {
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
        if request.command != CommandKindV1::PrepareContactAbandonment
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
    pub(in crate::core_session) fn cancel_contact_abandonment_handoff(&mut self) {
        self.cancel_abandonment_confirmation_handoff();
        self.abandonment_completion = None;
        if let Some(shared) = self.contact_abandonment_handoff.take() {
            if let Ok(pending) = shared.pending.try_borrow() {
                if let Some(pending) = &*pending {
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
                r.command == CommandKindV1::PrepareContactAbandonment && r.phase.pending()
            })
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
