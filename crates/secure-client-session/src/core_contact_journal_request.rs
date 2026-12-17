//! Original journal intake and exact cursor transfer; no native or mutation grant.
use super::{CoreConversationListHandoffV1, Shared as Catalogue};
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::{Rc, Weak},
    time::Duration,
};

pub(in crate::core_session) const PAGES: usize = 2;
const ITEMS: usize = 32;
#[path = "core_contact_abandonment_request.rs"]
pub(in crate::core_session) mod abandonment;
pub use abandonment::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
    CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentOutcomeOutputFenceV1,
    CoreContactAbandonmentOutcomeResourcesV1, CoreContactAbandonmentOutputFenceV1,
    CoreContactAbandonmentPreviewHandoffV1, CoreContactAbandonmentPreviewWorkV1,
    CoreContactAbandonmentResourcesV1, CoreContactAuthenticationBackingV1,
};
#[path = "core_contact_journal_continuation.rs"]
mod continuation;

#[path = "core_contact_journal_reservation.rs"]
mod reservation;
pub use reservation::CoreContactJournalOutputFenceV1;
use reservation::Names;
pub(in crate::core_session) use reservation::delivery::Completion;
pub use reservation::{CoreContactJournalDataChargeV1, CoreContactJournalReservationV1};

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
    Abandoned,
    Collected,
}
struct Pending {
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    status: Cell<WorkStatus>,
    names: RefCell<Option<Names>>,
    completed: Cell<bool>,
    published: Cell<Option<u64>>,
    predecessor: Option<Weak<Pending>>,
    cursor_claimed: Cell<bool>,
    _memory: MetadataCharge,
}
impl Pending {
    fn remaining(&self) -> Result<Duration> {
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
            .filter(|n| *n > 0)
            .map(Duration::from_nanos)
            .ok_or(CoreSessionErrorV1)
    }
}

pub(in crate::core_session) struct Shared {
    catalogue: Rc<Catalogue>,
    status: Cell<Status>,
    pending: RefCell<[Option<Rc<Pending>>; PAGES]>,
    _memory: MetadataCharge,
}
impl Shared {
    fn request(&self, number: u64) -> Result<Rc<Pending>> {
        self.pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .find(|pending| pending.number == number)
            .cloned()
            .ok_or(CoreSessionErrorV1)
    }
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
            if self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .iter()
                .flatten()
                .any(|p| p.status.get() == WorkStatus::Abandoned)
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
            pending.remaining()
        })();
        if result.is_err() && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
        {
            pending.status.set(WorkStatus::Retired);
        }
        result
    }
}

/// Exclusive journal intake under this core's original completed unlock.
///
/// Installation neither starts native work nor grants successful completion,
/// references, fresh human authentication or abandonment. A concrete native
/// adapter must retain its own current owner/child/desktop checks and precharge
/// all data before dispatch. An active intake dropped without retirement fails
/// its core closed. There is no ordinary launcher installation.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactJournalHandoffV1;
/// let forged = CoreContactJournalHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreContactJournalHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreContactJournalHandoffV1 {
    /// Observe original scope retirement without renewing any owner.
    /// # Errors
    /// Abandoned intake, original unlock or storage loss, or reentrant access.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }
    /// Take the exact accepted first-page or continuation request after core capture.
    /// # Errors
    /// Original owner, request clock, storage or intake loss.
    pub fn take_request(&mut self) -> Result<Option<CoreContactJournalWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .find(|p| p.status.get() == WorkStatus::Queued)
            .cloned();
        let Some(pending) = pending else {
            return Ok(None);
        };
        self.shared.remaining(&pending)?;
        pending.status.set(WorkStatus::Held);
        Ok(Some(CoreContactJournalWorkV1 {
            pending,
            shared: Rc::clone(&self.shared),
        }))
    }
}
impl Drop for CoreContactJournalHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// One original accepted journal-list request, retaining its charged bytes/clock.
///
/// This is request ownership, not native read or private-output authority. No
/// page, cursor or successful result can be injected through this handle. It
/// cannot prolong native custody or repair a lost completed unlock. Copies of
/// native data require separate fixed accounting before native dispatch.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactJournalWorkV1;
/// fn duplicate(value: &CoreContactJournalWorkV1) -> CoreContactJournalWorkV1 { value.clone() }
/// ```
pub struct CoreContactJournalWorkV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl CoreContactJournalWorkV1 {
    /// Identify only whether this original request consumed a published cursor.
    /// # Errors
    /// Lost original work, scope, storage or deadline.
    pub fn is_continuation(&self) -> Result<bool> {
        self.check_current()?;
        Ok(self.pending.predecessor.is_some())
    }
    /// Observe normal completed-page disposal; false permits only dropping this owner.
    /// # Errors
    /// Abandonment, cancellation, expiry or loss while work remains active.
    pub fn is_core_current(&self) -> Result<bool> {
        if !self.shared.current()? {
            return Ok(false);
        }
        if self.pending.status.get() == WorkStatus::Collected {
            return Ok(false);
        }
        self.check_current()?;
        Ok(true)
    }
    /// Check original request, completed unlock, storage and deadline.
    /// # Errors
    /// Lost, cancelled, expired, refused or abandoned ownership.
    pub fn check_current(&self) -> Result<()> {
        if self.pending.status.get() != WorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending).map(|_| ())
    }
    /// Require the same actual completed unlock, never an equal description.
    /// # Errors
    /// Foreign/incomplete/retired unlock or original request loss.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.catalogue.scope.check_intent(intent)?;
        self.check_current()
    }
    /// Remaining original request allowance; never a replacement clock.
    /// # Errors
    /// Original owner, storage, request or clock loss.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        self.shared.remaining(&self.pending)
    }
    /// Complete only an Unavailable refusal, with no successful output or mutation.
    /// # Errors
    /// Original request or completed-unlock loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        if self.pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.pending.status.set(WorkStatus::Refused);
        Ok(())
    }
}
impl Drop for CoreContactJournalWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl fmt::Debug for CoreContactJournalHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactJournalHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreContactJournalWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactJournalWorkV1([redacted])")
    }
}

impl LinuxCoreSessionV1 {
    /// Install journal intake under this exact core's completed unlock.
    /// Installs no native consumer, success setter, references or abandonment path.
    /// # Errors
    /// Foreign, duplicate, missing or retired unlock scope, or exhausted storage.
    pub fn install_contact_journal_handoff(
        &mut self,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<CoreContactJournalHandoffV1> {
        self.run(|state| {
            if state.unlock_retiring
                || state.contact_journal_handoff.is_some()
                || !Rc::ptr_eq(
                    state.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &catalogue.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            catalogue.shared.check_current()?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>() + mem::size_of::<CoreContactJournalHandoffV1>() + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                catalogue: Rc::clone(&catalogue.shared),
                status: Cell::new(Status::Active),
                pending: RefCell::new(std::array::from_fn(|_| None)),
                _memory: memory,
            });
            shared.check()?;
            state.contact_journal_handoff = Some(Rc::clone(&shared));
            Ok(CoreContactJournalHandoffV1 { shared })
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_contact_journal_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.contact_journal_handoff {
            shared.check()?;
        }
        Ok(())
    }
    pub(in crate::core_session) fn collect_contact_journal_request(&mut self) -> Result<bool> {
        let mut collected = self.collect_journal_completions()?;
        let Some(shared) = &self.contact_journal_handoff else {
            return Ok(collected);
        };
        shared.check()?;
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        for slot in slots.iter_mut() {
            let Some(pending) = slot else {
                continue;
            };
            if pending.completed.get() {
                continue;
            }
            // Check the original deadline without reborrowing the held slot array.
            let active = matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held);
            if active && pending.remaining().is_ok() {
                continue;
            }
            if active {
                pending.status.set(WorkStatus::Retired);
            }
            if !matches!(
                pending.status.get(),
                WorkStatus::Refused | WorkStatus::Retired
            ) {
                return Err(CoreSessionErrorV1);
            }
            let index = self.index(pending.number)?;
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::ListContactOperations
                || request.phase != Phase::NativePending
            {
                return Err(CoreSessionErrorV1);
            }
            request.refusal = Some(RefusalV1::Unavailable);
            request.phase = Phase::Terminal;
            *slot = None;
            collected = true;
        }
        Ok(collected)
    }
    pub(in crate::core_session) fn invalidate_contact_journal_request(&self) {
        if let Some(shared) = &self.contact_journal_handoff {
            if let Ok(slot) = shared.pending.try_borrow() {
                for pending in slot.iter().flatten() {
                    pending.status.set(WorkStatus::Retired);
                }
            } else {
                shared.status.set(Status::Abandoned);
            }
        }
    }
    pub(in crate::core_session) fn cancel_contact_journal_handoff(&mut self) {
        self.cancel_contact_abandonment_handoff();
        self.invalidate_contact_journal_request();
        self.journal_completions = std::array::from_fn(|_| None);
        if let Some(shared) = self.contact_journal_handoff.take()
            && shared.status.get() != Status::Abandoned
        {
            shared.status.set(Status::Retired);
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::ListContactOperations && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
