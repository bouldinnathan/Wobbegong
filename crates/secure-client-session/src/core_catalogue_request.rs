//! Exact request retention and trusted-local catalogue delivery bookkeeping.
//! Native provenance and continued supervision belong to the concrete endpoint.
use super::{
    After, BufferClassV1, CommandKindV1, CoreCompletedUnlockV1, CoreSessionErrorV1,
    LinuxCoreSessionV1, Outgoing, Phase, RefusalV1, Result, State, UntrustedResponseV1,
    UntrustedViewV1,
};
use crate::{RetainedBytesV1, StorageErrorV1, clock::ProtocolClock, retained::MetadataCharge};
use contract::{
    command::{CommandDecodeLimitsV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, Ref, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
};

#[path = "core_history_ingress.rs"]
pub(super) mod history;

#[path = "core_contact_journal_request.rs"]
pub(super) mod contact_journal;
pub use contact_journal::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentConfirmationWorkV1,
    CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentOutcomeOutputFenceV1,
    CoreContactAbandonmentOutcomeResourcesV1, CoreContactAbandonmentOutputFenceV1,
    CoreContactAbandonmentPreviewHandoffV1, CoreContactAbandonmentPreviewWorkV1,
    CoreContactAbandonmentResourcesV1, CoreContactAuthenticationBackingV1,
    CoreContactJournalDataChargeV1, CoreContactJournalHandoffV1, CoreContactJournalOutputFenceV1,
    CoreContactJournalReservationV1, CoreContactJournalWorkV1,
};

#[path = "core_contact_request.rs"]
pub(super) mod contact;
pub use contact::{CoreContactComparisonHandoffV1, CoreContactComparisonWorkV1};

#[path = "core_catalogue_reservation.rs"]
mod reservation;
use reservation::Names;
pub use reservation::{CoreConversationListOutputFenceV1, CoreConversationListReservationV1};

#[path = "core_message_request.rs"]
pub(super) mod message;
pub use message::{
    CoreMessagePageDataChargeV1, CoreMessagePageHandoffV1, CoreMessagePageOutputFenceV1,
    CoreMessagePageReservationV1, CoreMessagePageWorkV1,
};

#[path = "core_message_draft.rs"]
pub(super) mod draft;
pub use draft::{
    CoreMessageDraftDataChargeV1, CoreMessageDraftHandoffV1, CoreMessageDraftOutputFenceV1,
    CoreMessageDraftResourcesV1, CoreMessageDraftWorkV1, CoreMessageSendDataChargeV1,
    CoreMessageSendHandoffV1, CoreMessageSendOutcomeOutputFenceV1,
    CoreMessageSendOutcomeResourcesV1, CoreMessageSendPreparationBackingV1, CoreMessageSendWorkV1,
};

// Retained pages share the existing eight-view ceiling. Only one new native
// request is admitted at a time; older published pages keep their own charges.
pub(super) const PAGES: usize = super::VIEWS;
const DRIVER_BACKING: usize = 8 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    Retired,
    Abandoned,
}

struct Pending {
    number: u64,
    limit: usize,
    deadline: u64,
    original: RetainedBytesV1,
    clock: RefCell<ProtocolClock>,
    taken: Cell<bool>,
    work_held: Cell<bool>,
    parent: Option<u64>,
    cursor_claimed: Cell<bool>,
    refused: Cell<bool>,
    completed: Cell<bool>,
    retired: Cell<bool>,
    // Fixed, data-free mirror of the core table. Only accepted delivery may
    // publish bits; release clears them synchronously, without native polling.
    published: Cell<Option<u64>>,
    names: RefCell<Option<Names>>,
}
impl Pending {
    fn time(&self) -> Result<u64> {
        self.original
            .check_current()
            .map_err(|_| CoreSessionErrorV1)?;
        let now = self
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        if now >= self.deadline {
            return Err(CoreSessionErrorV1);
        }
        Ok(now)
    }
}

// Fixed inline slots, with separately owned non-cloneable work handles. The
// shared charge outlives the core and every cancelled retained work handle.
pub(super) struct Shared {
    scope: CoreCompletedUnlockV1,
    status: Cell<Status>,
    pending: RefCell<[Option<Pending>; PAGES]>,
    _memory: MetadataCharge,
}
impl Shared {
    fn request(&self, number: u64) -> Result<Ref<'_, Pending>> {
        Ref::filter_map(
            self.pending.try_borrow().map_err(|_| CoreSessionErrorV1)?,
            |slots| slots.iter().flatten().find(|p| p.number == number),
        )
        .map_err(|_| CoreSessionErrorV1)
    }

    fn is_work_current(&self, number: u64) -> Result<bool> {
        if !self.is_current()? {
            return Ok(false);
        }
        let pending = self.request(number)?;
        if !pending.taken.get() || !pending.work_held.get() {
            return Err(CoreSessionErrorV1);
        }
        Ok(!pending.refused.get() && !pending.retired.get())
    }

    fn is_current(&self) -> Result<bool> {
        match self.status.get() {
            Status::Retired => return Ok(false),
            Status::Abandoned => return Err(CoreSessionErrorV1),
            Status::Active => (),
        }
        let result = (|| {
            if !self.scope.is_current()? {
                return Ok(false);
            }
            for pending in self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .iter()
                .flatten()
                .filter(|p| !p.retired.get())
            {
                pending.time()?;
            }
            Ok(true)
        })();
        if result.is_err() {
            self.status.set(Status::Abandoned);
        }
        result
    }
    fn check_current(&self) -> Result<()> {
        if self.is_current()? {
            Ok(())
        } else {
            Err(CoreSessionErrorV1)
        }
    }
}

/// Exclusive, completed-unlock-bound intake for one catalogue request at a time.
///
/// Installed explicitly on the exact core, not by a GUI flag or ordinary launcher.
/// This consumes the non-cloneable completed scope, but neither authenticates a
/// human nor proves native custody/source/desktop admission. The enclosing native
/// driver must independently retain/check those owners around every use and I/O.
/// No backend is invoked and no successful view or resource can be published by
/// this handoff. Reserved names cannot resolve until its exact core publishes
/// them; unknown and correctly guessed unpublished names remain unusable. This
/// handoff accepts continuation only from an exact currently published cursor.
/// The concrete endpoint must move that cursor from its original native owner.
///
/// Dropping an active intake abandons it and fails its core closed. Normal core
/// lock/select/detach/closure first retires it. Retained handles cannot preserve a
/// cancelled unlock or the native profile lease; their memory stays charged.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationListHandoffV1;
/// let forged = CoreConversationListHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreConversationListHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreConversationListHandoffV1 {
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn sibling_unlock_scope(&self) -> Result<CoreCompletedUnlockV1> {
        self.shared.scope.sibling_scope()
    }

    /// Fixed precharged storage for the concrete supervisor's retained slots.
    /// This accounts memory only; it grants no native or output authority.
    #[must_use]
    pub const fn driver_backing_limit(&self) -> usize {
        DRIVER_BACKING
    }

    /// Observe irreversible local retirement without driving core or native I/O.
    /// # Errors
    /// Abandonment, original request expiry, storage/selection/clock loss.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.is_current()
    }

    /// Take a once-accepted, retained request exactly once, without renewing it.
    /// `None` means no unclaimed request, not EOF or native readiness. Even an
    /// already delivered Accepted record cannot create work until core capture.
    /// # Errors
    /// Retired intake, failed ownership/storage/deadline checks or inconsistent work.
    pub fn take_request(&mut self) -> Result<Option<CoreConversationListWorkV1>> {
        self.shared.check_current()?;
        let number = {
            let pending = self
                .shared
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?;
            let Some(pending) = pending
                .iter()
                .flatten()
                .find(|p| !p.taken.get() && !p.refused.get() && !p.retired.get())
            else {
                return Ok(None);
            };
            if pending.work_held.replace(true) {
                return Err(CoreSessionErrorV1);
            }
            pending.taken.set(true);
            pending.number
        };
        let work = CoreConversationListWorkV1 {
            shared: Rc::clone(&self.shared),
            number,
        };
        work.check_current()?;
        Ok(Some(work))
    }
}
impl Drop for CoreConversationListHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// One actual `ListConversations` request, not native or private-output permission.
///
/// Retains its original command bytes and thirty-second BOOTTIME deadline after
/// Accepted. Its fixed count was decoded from that request; it contains no caller
/// path, root, native cursor, provider or success result. Taking or checking it
/// performs no native read. Successful completion requires the separate exact-
/// reservation core join and the concrete endpoint's retained native guards.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationListWorkV1;
/// fn duplicate(work: &CoreConversationListWorkV1) -> CoreConversationListWorkV1 {
///     work.clone()
/// }
/// ```
pub struct CoreConversationListWorkV1 {
    shared: Rc<Shared>,
    number: u64,
}
impl CoreConversationListWorkV1 {
    /// Whether the accepted command consumes an existing catalogue cursor.
    /// This is request shape, not permission to resolve or execute that cursor.
    /// # Errors
    /// Noncurrent request, selection/storage loss or original expiry.
    pub fn is_continuation(&self) -> Result<bool> {
        self.check_current()?;
        Ok(self.shared.request(self.number)?.parent.is_some())
    }

    /// Require the exact completed unlock from which this request was retained.
    /// This is local identity/lifetime checking, not native or output permission.
    /// # Errors
    /// Foreign, incomplete, cancelled or expired request/unlock ownership.
    pub fn check_completed_unlock(&self, intent: &super::CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.scope.check_intent(intent)?;
        self.check_current()
    }

    /// Check the original request, completed unlock, selected registry and clock.
    /// This neither polls unread peer input nor checks a native/display owner.
    /// # Errors
    /// Abandonment or any original request/scope/selection/storage/clock failure.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.is_work_current(self.number)
    }
    /// Require this exact current request; no output grant is implied.
    /// # Errors
    /// Noncurrent or abandoned work.
    pub fn check_current(&self) -> Result<()> {
        if self.is_current()? {
            Ok(())
        } else {
            Err(CoreSessionErrorV1)
        }
    }
    /// Original bounded requested count, never a caller-selected native target.
    /// # Errors
    /// Noncurrent work; a cancelled ticket cannot be adopted for a new unlock.
    pub fn limit(&self) -> Result<usize> {
        self.check_current()?;
        let value = self.shared.request(self.number)?.limit;
        self.check_current()?;
        Ok(value)
    }
    /// Remaining original allowance, not an extension or replacement deadline.
    /// # Errors
    /// Noncurrent/expired work or failed original clock.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        let pending = self.shared.request(self.number)?;
        Ok(Duration::from_nanos(
            pending
                .deadline
                .checked_sub(pending.time()?)
                .ok_or(CoreSessionErrorV1)?,
        ))
    }
    /// Complete only a fixed Unavailable refusal. No data or success flag enters.
    /// Core still owns terminal publication and ACK retention under its deadlines.
    /// # Errors
    /// Noncurrent work; dropping unfinished live work abandons the intake.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        if self.shared.request(self.number)?.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.shared.request(self.number)?.refused.set(true);
        self.shared.check_current()
    }
}
impl Drop for CoreConversationListWorkV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            let finished = self
                .shared
                .request(self.number)
                .is_ok_and(|pending| pending.refused.get() || pending.retired.get());
            if !finished {
                self.shared.status.set(Status::Abandoned);
            }
        }
        if let Ok(pending) = self.shared.request(self.number) {
            pending.work_held.set(false);
        }
    }
}
impl fmt::Debug for CoreConversationListHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationListHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreConversationListWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationListWorkV1([redacted])")
    }
}

impl LinuxCoreSessionV1 {
    /// Record the trusted endpoint's exact retained catalogue-page completion.
    ///
    /// This is local bookkeeping, NOT native data authentication or output
    /// permission. The concrete endpoint must supply its own actual retained
    /// view and four precharged narrowing guards (terminal, ready, delivery and
    /// retained ownership), under continuous child/source/desktop supervision.
    /// Names must match this core's exact reservation and original ordering.
    /// Keep that native reservation alive until the core retires its resources;
    /// dropping it early fails closed. No ordinary constructor installs intake.
    /// # Errors
    /// Foreign/repeated/stale completion, wrong names/shape, expiry, failed guard
    /// or budget exhaustion closes this core. Nothing is published by this call.
    pub fn record_owned_catalogue_completion(
        &mut self,
        reservation: &CoreConversationListReservationV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            let shared = state.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            let number = reservation.check_for(shared)?;
            let index = state.index(number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if state
                .catalogue_completions
                .iter()
                .flatten()
                .any(|c| c.number == number)
                || state.unlock_retiring
                || request.command != CommandKindV1::ListConversations
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
                || shared.request(number)?.completed.get()
                || (shared.request(number)?.parent.is_some()
                    && !shared.request(number)?.cursor_claimed.get())
            {
                return Err(CoreSessionErrorV1);
            }
            for constraint in &mut constraints {
                constraint.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let page = reservation.capture_page(view)?;
            for constraint in &mut constraints {
                constraint.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            reservation.check_current()?;
            state.capture_snapshot(index)?;
            let request = state.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(request.work_deadline);
            let [terminal, ready, delivery, retained] = constraints;
            let slot = state
                .catalogue_completions
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(CoreSessionErrorV1)?;
            *slot = Some(Completion {
                number,
                page,
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: false,
                acknowledged: false,
                retiring: false,
            });
            state
                .catalogue_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .request(number)?
                .completed
                .set(true);
            Ok(())
        })
    }

    /// Install bounded request intake with this exact core's completed unlock.
    ///
    /// Consumes its once-issued scope, never a Boolean, identity string or caller
    /// authorization token. Ordinary constructors/launchers do not call this.
    /// This installs no native consumer. The concrete endpoint must separately
    /// supply retained completion and continue all native/private-output fences.
    /// # Errors
    /// Wrong core, duplicate installation, incomplete/retired unlock or retention
    /// failure closes this core. No native lease or cleanup ownership is exported.
    pub fn install_conversation_list_handoff(
        &mut self,
        scope: CoreCompletedUnlockV1,
    ) -> Result<CoreConversationListHandoffV1> {
        self.run(|state| {
            if !state.unlock_intents || state.unlock_retiring || state.catalogue_handoff.is_some() {
                return Err(CoreSessionErrorV1);
            }
            scope.check_for(state.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?)?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreConversationListHandoffV1>()
                        + PAGES * mem::size_of::<CoreConversationListWorkV1>()
                        + DRIVER_BACKING
                        + 1024,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                scope,
                status: Cell::new(Status::Active),
                pending: RefCell::new(std::array::from_fn(|_| None)),
                _memory: memory,
            });
            shared.check_current()?;
            state.catalogue_handoff = Some(Rc::clone(&shared));
            Ok(CoreConversationListHandoffV1 { shared })
        })
    }
}

impl State {
    pub(super) fn catalogue_request_refusal(
        &mut self,
        target: Option<&[u8; 16]>,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        if target.is_some_and(|cursor| {
            !self.catalogue_reference(contract::command::ReferenceKindV1::Cursor, cursor)
        }) {
            return Ok(Some(RefusalV1::Stale));
        }
        if self.catalogue_request_busy(target.is_some())? {
            return Ok(Some(RefusalV1::Busy));
        }
        if !self.catalogue_has_reference_capacity(original)? {
            return Ok(Some(RefusalV1::Limit));
        }
        Ok(None)
    }

    pub(super) fn catalogue_has_reference_capacity(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<bool> {
        let count = self
            .storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                match value.command() {
                    UntrustedCommandV1::ListConversations { count, .. } => Ok(usize::from(*count)),
                    _ => Err(StorageErrorV1::Unavailable),
                }
            })
            .map_err(|_| CoreSessionErrorV1)?;
        let shared = self.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check_current()?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let retained: usize = pending
            .iter()
            .flatten()
            .filter(|p| !p.retired.get())
            .map(|p| {
                p.published.get().map_or(p.limit, |mask| {
                    (mask & u64::from(u32::MAX)).count_ones() as usize
                })
            })
            .sum();
        // Preserve the contract's 32 conversation references, including reserved
        // unpublished slots. Eight pages never multiply this per-kind ceiling.
        Ok(retained.checked_add(count).is_some_and(|total| total <= 32))
    }

    pub(super) fn check_catalogue_handoff(&self) -> Result<()> {
        if let Some(handoff) = &self.catalogue_handoff {
            handoff.check_current()?;
        }
        Ok(())
    }
    pub(super) fn catalogue_request_busy(&self, continuation: bool) -> Result<bool> {
        let shared = self.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check_current()?;
        let slots = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        Ok(slots.iter().all(Option::is_some)
            || slots
                .iter()
                .flatten()
                .any(|p| !continuation || (!p.completed.get() && !p.retired.get()))
            || self.requests.iter().flatten().any(|request| {
                request.command == CommandKindV1::ListConversations && request.phase.pending()
            }))
    }
    pub(super) fn begin_catalogue_request(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ListConversations || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() {
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let (limit, cursor) = self
            .storage
            .with_bytes(&original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                match value.command() {
                    UntrustedCommandV1::ListConversations { count, cursor }
                        if value.request_id() == request.number =>
                    {
                        Ok((
                            usize::from(*count),
                            cursor
                                .as_ref()
                                .map(|c| zeroize::Zeroizing::new(*c.opaque())),
                        ))
                    }
                    _ => Err(StorageErrorV1::Unavailable),
                }
            })
            .map_err(|_| CoreSessionErrorV1)?;
        let parent = if let Some(cursor) = cursor {
            let Some(completion) = self.catalogue_completions.iter().flatten().find(|c| {
                c.published
                    && !c.retiring
                    && c.page
                        .contains(contract::command::ReferenceKindV1::Cursor, &cursor)
            }) else {
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.refusal = Some(RefusalV1::Stale);
                request.phase = Phase::Terminal;
                return Ok(());
            };
            let number = completion.number;
            let deadline = self
                .catalogue_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .request(number)?
                .deadline;
            self.release_catalogue_reference(contract::command::ReferenceKindV1::Cursor, &cursor)?;
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.work_deadline = request.work_deadline.min(deadline);
            Some(number)
        } else {
            None
        };
        let shared = self.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check_current()?;
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = slots
            .iter_mut()
            .find(|p| p.is_none())
            .ok_or(CoreSessionErrorV1)?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let work = Pending {
            number: request.number,
            limit,
            deadline: request.work_deadline,
            original,
            clock: RefCell::new(clock),
            taken: Cell::new(false),
            work_held: Cell::new(false),
            parent,
            cursor_claimed: Cell::new(false),
            refused: Cell::new(false),
            completed: Cell::new(false),
            retired: Cell::new(false),
            published: Cell::new(None),
            names: RefCell::new(Some(Names::issue(&mut self.issuer, limit)?)),
        };
        work.time()?;
        *pending = Some(work);
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(super) fn collect_catalogue_request(&mut self) -> Result<bool> {
        let mut collected = self.collect_catalogue_completion()?;
        let Some(shared) = &self.catalogue_handoff else {
            return Ok(collected);
        };
        shared.check_current()?;
        let mut pending = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        for slot in pending.iter_mut() {
            let Some(work) = slot.as_ref() else { continue };
            if work.retired.get() {
                if !work.work_held.get() {
                    *slot = None;
                    collected = true;
                }
                continue;
            }
            if !work.refused.get() {
                continue;
            }
            if work.work_held.get() {
                return Err(CoreSessionErrorV1);
            }
            let index = self.index(work.number)?;
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::ListConversations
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
    pub(super) fn cancel_catalogue_handoff(&mut self) {
        self.cancel_contact_journal_handoff();
        self.cancel_contact_handoff();
        self.cancel_contact_invitation_handoff();
        self.cancel_history_ingress();
        self.cancel_message_handoff();
        self.cancel_draft_handoff();
        self.catalogue_completions = std::array::from_fn(|_| None);
        if let Some(shared) = self.catalogue_handoff.take() {
            // Preserve an already observed failure; retirement cannot repair it.
            if shared.status.get() != Status::Abandoned {
                shared.status.set(Status::Retired);
            }
            if let Ok(mut pending) = shared.pending.try_borrow_mut() {
                *pending = std::array::from_fn(|_| None);
            }
        }
        for request in self.requests.iter_mut().flatten() {
            if request.command == CommandKindV1::ListConversations && request.phase.pending() {
                request.refusal = Some(RefusalV1::Unavailable);
                if request.phase == Phase::NativePending {
                    request.phase = Phase::Terminal;
                }
            }
        }
    }
}

pub(super) struct Completion {
    number: u64,
    page: reservation::Page,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: bool,
    acknowledged: bool,
    retiring: bool,
}

impl State {
    pub(super) fn catalogue_reference_count(&self) -> u16 {
        self.catalogue_completions
            .iter()
            .flatten()
            .filter(|c| c.published && !c.retiring)
            .fold(0_u16, |total, c| {
                total.saturating_add(u16::try_from(c.page.count()).unwrap_or(u16::MAX))
            })
    }

    pub(super) fn check_catalogue_completion(&mut self) -> Result<()> {
        for completion in self.catalogue_completions.iter_mut().flatten() {
            completion
                .retained
                .check_current()
                .map_err(|_| CoreSessionErrorV1)?;
            let pending = self
                .catalogue_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .request(completion.number)?;
            if pending.number != completion.number
                || pending.published.get()
                    != completion
                        .published
                        .then(|| completion.page.publication_mask())
            {
                return Err(CoreSessionErrorV1);
            }
        }
        Ok(())
    }
    pub(super) fn catalogue_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(completion) = self
            .catalogue_completions
            .iter_mut()
            .flatten()
            .find(|c| after.request() == Some(c.number))
        else {
            return Ok(None);
        };
        let index = match after {
            After::Terminal(_, true) => 0,
            After::Ready(_) => 1,
            After::Delivery(_, _) => 2,
            _ => return Ok(None),
        };
        completion.constraints[index]
            .take()
            .map(Some)
            .ok_or(CoreSessionErrorV1)
    }
    pub(super) fn catalogue_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let completion = self
            .catalogue_completions
            .iter()
            .flatten()
            .find(|c| c.number == request)
            .ok_or(CoreSessionErrorV1)?;
        if completion.number != request || completion.published || completion.retiring {
            return Err(CoreSessionErrorV1);
        }
        let mut output = completion.page.with_view(|payload| {
            Self::encode_parts(
                &mut self.storage,
                &self.attachment,
                UntrustedResponseV1::ViewDelivery {
                    control_number: control,
                    view_token: view,
                    projection_generation: generation,
                    remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                    payload,
                },
                BufferClassV1::Data,
                deadline,
                After::Delivery(request, control),
            )
        })?;
        output.constraint = self.catalogue_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }
    pub(super) fn publish_catalogue(&mut self, number: u64) -> Result<()> {
        let completion = self
            .catalogue_completions
            .iter_mut()
            .flatten()
            .find(|c| c.number == number)
            .ok_or(CoreSessionErrorV1)?;
        if completion.number != number || completion.published || completion.retiring {
            return Err(CoreSessionErrorV1);
        }
        completion
            .retained
            .check_current()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = self
            .catalogue_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .request(number)?;
        if pending.number != number || !pending.completed.get() || pending.published.get().is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        pending
            .published
            .set(Some(completion.page.publication_mask()));
        completion.published = true;
        Ok(())
    }
    pub(super) fn catalogue_reference(
        &self,
        kind: contract::command::ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        self.catalogue_completions
            .iter()
            .flatten()
            .any(|c| c.published && !c.retiring && c.page.contains(kind, token))
    }
    pub(super) fn release_catalogue_reference(
        &mut self,
        kind: contract::command::ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.catalogue_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        let completion = self
            .catalogue_completions
            .iter_mut()
            .flatten()
            .find(|c| c.published && !c.retiring && c.page.contains(kind, token))
            .ok_or(CoreSessionErrorV1)?;
        let pending = self
            .catalogue_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .request(completion.number)?;
        if pending.number != completion.number
            || pending.published.get() != Some(completion.page.publication_mask())
        {
            return Err(CoreSessionErrorV1);
        }
        completion.page.release(kind, token)?;
        pending
            .published
            .set(Some(completion.page.publication_mask()));
        Ok(())
    }
    fn collect_catalogue_completion(&mut self) -> Result<bool> {
        let mut changed = false;
        for slot in 0..PAGES {
            changed |= self.collect_catalogue_page(slot)?;
        }
        Ok(changed)
    }

    fn collect_catalogue_page(&mut self, slot: usize) -> Result<bool> {
        let Some(completion) = &mut self.catalogue_completions[slot] else {
            return Ok(false);
        };
        // The GUI cursor name is consumed at capture, but the native cursor is
        // still in its parent until the fixed adapter claims/moves it. Keep that
        // parent live even when all of its conversation names were released.
        let transferring = self
            .catalogue_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .any(|p| {
                p.parent == Some(completion.number)
                    && !p.cursor_claimed.get()
                    && !p.refused.get()
                    && !p.retired.get()
            });
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == completion.number);
        completion.acknowledged |= request.is_none();
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after, After::Delivery(n, _) if n == completion.number));
        if (!completion.published && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (completion.published
                && completion.acknowledged
                && completion.page.count() == 0
                && !transferring)
        {
            completion.retiring = true;
        }
        if !completion.retiring
            || self
                .data
                .as_ref()
                .is_some_and(|d| d.after.request() == Some(completion.number))
            || !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
        {
            return Ok(false);
        }
        // Let already accepted notices drain before retiring their original guard.
        // No new data is admitted here. ACK never retires independently published names.
        let pending = self
            .catalogue_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .request(completion.number)?;
        if pending.number != completion.number {
            return Err(CoreSessionErrorV1);
        }
        pending.published.set(None);
        pending.retired.set(true);
        self.catalogue_completions[slot] = None;
        Ok(true)
    }
}
