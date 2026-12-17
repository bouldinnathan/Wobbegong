//! One-owner core work handoff, not a native backend or authentication permit.
use super::{
    After, AttachmentStorageV1, BufferClassV1, CONTROL_NS, CoreSessionErrorV1, LifecycleStateV1,
    LinuxCoreSessionV1, LinuxProtocolOwnerV1, Phase, RefusalV1, Result, State, UntrustedResponseV1,
    fmt,
};
use crate::clock::ProtocolClock;
use ::profiles::{
    NativeProfileAttachmentV1, NativeProfileAttachmentWatchV1, ProfileSelectionV1, ProfileSlotV1,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pending,
    Selected,
    Busy,
    Detached,
}

pub(super) struct PendingProfileWork {
    number: u64,
    slot: Option<ProfileSlotV1>,
    lock_requested: bool,
    recovery_requested: bool,
    alive: Cell<bool>,
    taken: Cell<bool>,
    outcome: Cell<Outcome>,
    completed_at: Cell<Option<u64>>,
    completed_revision: Cell<Option<u64>>,
    owner: RefCell<Option<NativeProfileAttachmentV1>>,
    watch: Rc<NativeProfileAttachmentWatchV1>,
    clock: RefCell<ProtocolClock>,
    deadline: u64,
}
impl PendingProfileWork {
    pub(super) fn is_live(&self) -> bool {
        let valid = self.alive.get()
            && self.clock.try_borrow_mut().is_ok_and(|mut clock| {
                clock.current_time().is_ok_and(|now| {
                    now < self.deadline
                            // Fence completed detach before collection as well:
                            // checked getters and the first resumed core poll
                            // must refuse before performing any protocol I/O.
                            && self.completed_at.get().is_none_or(|completed_at| {
                                completed_at
                                    .checked_add(CONTROL_NS)
                                    .is_some_and(|deadline| now < deadline)
                            })
                })
            })
            && self.watch.observe().is_ok_and(|observed| {
                if self.outcome.get() == Outcome::Pending {
                    self.completed_revision.get().is_none()
                } else {
                    // Completion cannot be rebound to a later equal selection
                    // while the core is unpolled and still owns the transition.
                    self.completed_revision.get() == Some(observed.selection_revision())
                }
            });
        if !valid {
            self.alive.set(false);
        }
        valid
    }
}

/// One exact admitted selection request and its unique configuration ownership.
///
/// This is core-side bookkeeping, NOT proof of a native session, display, human,
/// cleanup, encryption review or production permission. Only trusted endpoint
/// orchestration may consume it. No callback, path, caller token, unlocked state
/// or cleanup-success Boolean enters here. Completion queues a locked-selection
/// projection only; the core still checks the original work deadline and owner.
/// The endpoint must independently retain and revalidate its actual native owner
/// before driving output. Never expose this Rust object through plugin/GUI IPC.
pub struct CoreProfileSelectionWorkV1 {
    shared: Rc<PendingProfileWork>,
    slot: ProfileSlotV1,
    owner: Option<NativeProfileAttachmentV1>,
    attachment_taken: bool,
    finished: bool,
}
impl CoreProfileSelectionWorkV1 {
    /// Exact internally resolved ordinal, never a native operation permission.
    #[must_use]
    pub fn slot(&self) -> ProfileSlotV1 {
        self.slot
    }

    /// Whether the exact admitted encrypted request was Lock. This checked
    /// provenance does not authorize native work or complete the transition.
    /// # Errors
    /// The original work, deadline or registry owner is no longer current.
    pub fn lock_requested(&self) -> Result<bool> {
        self.check_current()?;
        Ok(self.shared.lock_requested)
    }

    /// Transfer the actual unselected owner, once. None means the endpoint
    /// already owns this attachment through its prior selected native session.
    /// # Errors
    /// An abandoned/closed core or completed work cannot transfer ownership.
    pub fn take_attachment(&mut self) -> Result<Option<NativeProfileAttachmentV1>> {
        self.check_current()?;
        if self.attachment_taken {
            return Err(CoreSessionErrorV1);
        }
        self.attachment_taken = true;
        Ok(self.owner.take())
    }
    /// Independently recheck core lifetime, exact registry and the ORIGINAL
    /// BOOTTIME work deadline, even when the core has not polled after suspend.
    /// This never renews work time or establishes native/source authorization.
    /// # Errors
    /// Closed/abandoned core, expired work, changed process/time namespace or
    /// registry, or already completed work. A failed fence stays closed.
    pub fn check_current(&self) -> Result<()> {
        if !self.shared.is_live() || self.finished || self.shared.outcome.get() != Outcome::Pending
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    /// Queue locked-selection completion after the endpoint has obtained its
    /// actual native owner. This is not an acknowledgement or source proof.
    /// The core independently requires its exact attachment to remain selected
    /// to the original slot and completed selection revision; no caller lifecycle
    /// state is accepted.
    /// # Errors
    /// Closed work or a configuration owner not transferred to the endpoint.
    pub fn complete_selected(mut self) -> Result<()> {
        self.check_current()?;
        if !self.attachment_taken || self.owner.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let observed = self
            .shared
            .watch
            .observe()
            .map_err(|_| CoreSessionErrorV1)?;
        if observed.selection().map(ProfileSelectionV1::slot) != Some(self.slot) {
            return Err(CoreSessionErrorV1);
        }
        self.shared
            .completed_revision
            .set(Some(observed.selection_revision()));
        self.shared.outcome.set(Outcome::Selected);
        self.finished = true;
        Ok(())
    }
    /// Queue a conservative Busy refusal and return actual unselected ownership.
    /// A replacement owner is rejected by the core's exact weak lifetime watch.
    /// # Errors
    /// Closed/completed work, duplicate return, or retained original ownership.
    pub fn return_busy(mut self, owner: NativeProfileAttachmentV1) -> Result<()> {
        self.check_current()?;
        if !self.attachment_taken || self.owner.is_some() {
            return Err(CoreSessionErrorV1);
        }
        if !self
            .shared
            .watch
            .observes_owner(&owner)
            .map_err(|_| CoreSessionErrorV1)?
            || owner.selection().map_err(|_| CoreSessionErrorV1)?.is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        let mut returned = self
            .shared
            .owner
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if returned.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let observed = self
            .shared
            .watch
            .observe()
            .map_err(|_| CoreSessionErrorV1)?;
        *returned = Some(owner);
        self.shared
            .completed_revision
            .set(Some(observed.selection_revision()));
        self.shared.outcome.set(Outcome::Busy);
        self.finished = true;
        Ok(())
    }
}
impl Drop for CoreProfileSelectionWorkV1 {
    fn drop(&mut self) {
        if !self.finished {
            self.shared.alive.set(false);
        }
    }
}
impl fmt::Debug for CoreProfileSelectionWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreProfileSelectionWorkV1([redacted])")
    }
}

/// One terminal detach request, not a native or worker-cleanup certificate.
///
/// Trusted endpoint orchestration must drain the selected-source monitor and
/// consume its real native lifecycle before returning the SAME unselected
/// attachment. Completion permits only a bounded `Unacknowledged` epilogue;
/// it never restores commands, certifies child cleanup or produces `Quiesced`.
pub struct CoreProfileDetachWorkV1 {
    shared: Rc<PendingProfileWork>,
    owner: Option<NativeProfileAttachmentV1>,
    attachment_taken: bool,
    finished: bool,
}
impl CoreProfileDetachWorkV1 {
    /// Reports the purpose from the exact admitted encrypted request.
    /// This does not authorize recovery or establish a successful detach.
    ///
    /// # Errors
    /// The original work or registry owner is no longer current.
    pub fn recovery_requested(&self) -> Result<bool> {
        self.check_current()?;
        Ok(self.shared.recovery_requested)
    }

    /// Recheck the original work deadline, registry and core lifetime.
    /// # Errors
    /// Expired, abandoned, completed or otherwise uncertain ownership.
    pub fn check_current(&self) -> Result<()> {
        if !self.shared.is_live() || self.finished || self.shared.outcome.get() != Outcome::Pending
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    /// Take initially unselected ownership once; None means the endpoint holds
    /// the actual selected native owner and must consume its cleanup operation.
    /// # Errors
    /// Expired/closed work or duplicate transfer.
    pub fn take_attachment(&mut self) -> Result<Option<NativeProfileAttachmentV1>> {
        self.check_current()?;
        if self.attachment_taken {
            return Err(CoreSessionErrorV1);
        }
        self.attachment_taken = true;
        Ok(self.owner.take())
    }
    /// Return exact unselected ownership after endpoint cleanup. This proves
    /// registry bookkeeping only, never native/source/child cleanup by itself.
    /// # Errors
    /// Wrong/selected owner, duplicate return, untransferred or expired work.
    pub fn complete_detached(mut self, owner: NativeProfileAttachmentV1) -> Result<()> {
        self.check_current()?;
        if !self.attachment_taken
            || self.owner.is_some()
            || !self
                .shared
                .watch
                .observes_owner(&owner)
                .map_err(|_| CoreSessionErrorV1)?
            || owner.selection().map_err(|_| CoreSessionErrorV1)?.is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        let mut returned = self
            .shared
            .owner
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if returned.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let completed_at = self
            .shared
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        if completed_at >= self.shared.deadline {
            return Err(CoreSessionErrorV1);
        }
        let observed = self
            .shared
            .watch
            .observe()
            .map_err(|_| CoreSessionErrorV1)?;
        *returned = Some(owner);
        self.shared.completed_at.set(Some(completed_at));
        self.shared
            .completed_revision
            .set(Some(observed.selection_revision()));
        self.shared.outcome.set(Outcome::Detached);
        self.finished = true;
        Ok(())
    }
}
impl Drop for CoreProfileDetachWorkV1 {
    fn drop(&mut self) {
        if !self.finished {
            self.shared.alive.set(false);
        }
    }
}
impl fmt::Debug for CoreProfileDetachWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreProfileDetachWorkV1([redacted])")
    }
}

impl State {
    pub(super) fn resolve_profile_target(
        &self,
        command: contract::command::CommandKindV1,
        target: Option<&[u8; 16]>,
    ) -> Result<core::result::Result<Option<ProfileSlotV1>, RefusalV1>> {
        use contract::command::CommandKindV1;
        if !matches!(
            command,
            CommandKindV1::SelectProfile | CommandKindV1::Lock | CommandKindV1::Detach
        ) {
            return Ok(Ok(None));
        }
        if self.profile_work.is_some()
            || self.requests.iter().flatten().any(|request| {
                request.phase.pending()
                    && matches!(
                        request.command,
                        CommandKindV1::SelectProfile | CommandKindV1::Lock | CommandKindV1::Detach
                    )
            })
        {
            return Ok(Err(RefusalV1::Busy));
        }
        if command == CommandKindV1::Detach {
            return Ok(Ok(None));
        }
        let profiles = self.profiles.as_ref().ok_or(CoreSessionErrorV1)?;
        if command == CommandKindV1::Lock {
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            if !self.unlock_retiring {
                return Ok(Err(RefusalV1::Unavailable));
            }
            return Ok(profiles
                .observation_selection()?
                .map(|selection| Some(selection.slot()))
                .ok_or(RefusalV1::Unavailable));
        }
        Ok(profiles
            .resolve(target.ok_or(CoreSessionErrorV1)?)?
            .map(Some)
            .ok_or(RefusalV1::Stale))
    }

    pub(super) fn begin_profile_selection(&mut self, index: usize) -> Result<()> {
        if self.profile_work.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        let slot = match (request.command, request.profile_target) {
            (
                contract::command::CommandKindV1::SelectProfile
                | contract::command::CommandKindV1::Lock,
                Some(slot),
            ) => Some(slot),
            (contract::command::CommandKindV1::Detach, None) if self.profile_detaching => None,
            _ => return Err(CoreSessionErrorV1),
        };
        let number = request.number;
        let lock_requested = request.command == contract::command::CommandKindV1::Lock;
        let recovery_requested = if request.command == contract::command::CommandKindV1::Detach {
            let original = request.original.as_ref().ok_or(CoreSessionErrorV1)?;
            self.storage
                .with_bytes(original, |bytes| {
                    use contract::command::{CommandDecodeLimitsV1, UntrustedCommandV1};
                    use contract::decode_canonical_command_v1;
                    let request =
                        decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                            .map_err(|_| crate::StorageErrorV1::Unavailable)?;
                    if request.request_id() != number {
                        return Err(crate::StorageErrorV1::Unavailable);
                    }
                    match request.command() {
                        UntrustedCommandV1::Detach => Ok(false),
                        UntrustedCommandV1::DetachForRecovery => Ok(true),
                        _ => Err(crate::StorageErrorV1::Unavailable),
                    }
                })
                .map_err(|_| CoreSessionErrorV1)?
        } else {
            false
        };
        let deadline = request.work_deadline;
        // Separate checked clock permits endpoint checks across await boundaries
        // without borrowing the core. Retire only this clock's setup allowance;
        // the admitted request's absolute deadline is retained verbatim.
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let watch = self
            .profiles
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .work_watch()?;
        // Selection/switch invalidates old views before handing any owner out.
        // The target was resolved at admission; changing a GUI name cannot retarget it.
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let already_invalidated = self.unlock_retiring;
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let already_invalidated = false;
        // Completed unlock cancellation already invalidated at command admission,
        // before Accepted. Do not publish a second transition invalidation.
        if !already_invalidated {
            self.invalidate_profile_views()?;
        }
        let owner = self
            .profiles
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .begin_work()?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.generation = self.generation;
        request.phase = Phase::NativePending;
        self.profile_work = Some(Rc::new(PendingProfileWork {
            number,
            slot,
            lock_requested,
            recovery_requested,
            alive: Cell::new(true),
            taken: Cell::new(false),
            outcome: Cell::new(Outcome::Pending),
            completed_at: Cell::new(None),
            completed_revision: Cell::new(None),
            owner: RefCell::new(owner),
            watch,
            clock: RefCell::new(clock),
            deadline,
        }));
        Ok(())
    }

    pub(super) fn collect_profile_selection(&mut self) -> Result<bool> {
        let Some(work) = self.profile_work.as_ref().map(Rc::clone) else {
            return Ok(false);
        };
        if !work.is_live() {
            return Err(CoreSessionErrorV1);
        }
        let outcome = work.outcome.get();
        if outcome == Outcome::Pending {
            return Ok(false);
        }
        let index = self.index(work.number)?;
        if self.requests[index]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .phase
            != Phase::NativePending
        {
            return Err(CoreSessionErrorV1);
        }
        let profiles = self.profiles.as_mut().ok_or(CoreSessionErrorV1)?;
        match outcome {
            Outcome::Selected => profiles.finish_selection(work.slot.ok_or(CoreSessionErrorV1)?)?,
            Outcome::Busy | Outcome::Detached => {
                let owner = work
                    .owner
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)?
                    .take()
                    .ok_or(CoreSessionErrorV1)?;
                profiles.return_unselected(owner)?;
                if outcome == Outcome::Detached {
                    // Original fixed epilogue allowance; later commands, ACKs,
                    // views and polling cannot extend the detached lifetime.
                    if !self.profile_detaching
                        || work.slot.is_some()
                        || self.profile_epilogue_deadline.is_some()
                    {
                        return Err(CoreSessionErrorV1);
                    }
                    self.profile_epilogue_deadline = Some(
                        work.completed_at
                            .get()
                            .ok_or(CoreSessionErrorV1)?
                            .checked_add(CONTROL_NS)
                            .ok_or(CoreSessionErrorV1)?,
                    );
                }
            }
            Outcome::Pending => return Err(CoreSessionErrorV1),
        }
        self.profile_work = None;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.unlock_retiring = false;
        }
        if matches!(outcome, Outcome::Selected | Outcome::Detached) {
            self.capture_snapshot(index)?;
        } else {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Busy);
            request.phase = Phase::Terminal;
        }
        Ok(true)
    }

    pub(super) fn invalidate_profile_views(&mut self) -> Result<()> {
        let now = self.check()?;
        self.end_all_observations(
            contract::response::ObservationEndReasonV1::ProfileChanged,
            now,
        )?;
        let generation = self.generation.checked_add(1).ok_or(CoreSessionErrorV1)?;
        let deadline = now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?;
        let deadline = self
            .invalidation
            .as_ref()
            .map_or(deadline, |old| deadline.min(old.deadline));
        if self.data.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let output = self.encode(
            UntrustedResponseV1::Invalidation {
                projection_generation: generation,
                state: LifecycleStateV1::Unavailable,
                terminal: false,
            },
            BufferClassV1::Invalidation,
            deadline,
            After::None,
        )?;
        self.clock.invalidate().map_err(|_| CoreSessionErrorV1)?;
        self.invalidation = Some(output);
        self.generation = generation;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.invalidate_contact_request();
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.invalidate_contact_journal_request();
        for request in self.requests.iter_mut().flatten() {
            request.snapshot = None;
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            {
                request.history_reply = None;
            }
        }
        Ok(())
    }
}

impl LinuxCoreSessionV1 {
    /// Whether an admitted locked-selection/Lock/Detach transition is still
    /// pending, including before its Accepted publication. Scheduling only:
    /// this cannot authorize selection, unlock, success or waive native checks.
    /// # Errors
    /// Any normal core, original request deadline or registry failure.
    pub fn profile_transition_pending(&mut self) -> Result<bool> {
        self.run(|state| {
            Ok(state.requests.iter().flatten().any(|request| {
                request.phase.pending()
                    && matches!(
                        request.command,
                        contract::command::CommandKindV1::SelectProfile
                            | contract::command::CommandKindV1::Lock
                            | contract::command::CommandKindV1::Detach
                    )
            }))
        })
    }
    /// Create explicit endpoint-orchestrated selection/terminal-detach bookkeeping, not a generic
    /// provider or native dispatcher. Normal constructors remain diagnostic/list-only.
    /// The trusted endpoint must drive both this core and actual native work,
    /// preserving source/child authorization independently of these lookup names.
    /// # Errors
    /// Same exact pristine protocol/storage/registry checks as `with_profiles`.
    pub fn with_profile_handoff(
        protocol: LinuxProtocolOwnerV1,
        storage: AttachmentStorageV1,
        profiles: NativeProfileAttachmentV1,
    ) -> Result<Self> {
        let mut owner = Self::with_profiles(protocol, storage, profiles)?;
        owner.run(|state| {
            state
                .profiles
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .enable_work()
        })?;
        Ok(owner)
    }

    /// Check whether published profile work or a lifecycle sink remains untaken.
    /// This non-consuming scheduling hint does not drive I/O, extend deadlines,
    /// or authorize native work. The corresponding checked getter is still
    /// required, and already-taken work must continue to be driven independently.
    /// # Errors
    /// Lost registry, expired work, closed core or borrow/ownership uncertainty.
    pub fn has_pending_profile_handoff(&mut self) -> Result<bool> {
        self.run(|state| {
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            if state
                .unlock_work
                .as_ref()
                .is_some_and(|work| work.unclaimed())
            {
                return Ok(true);
            }
            Ok(state
                .profile_work
                .as_ref()
                .is_some_and(|work| !work.taken.get())
                || state
                    .observations
                    .iter()
                    .flatten()
                    .any(super::observations::Observation::unclaimed))
        })
    }

    /// Take one exact selection only after its Accepted publication barrier.
    /// Returns no wire tokens, paths, commands or replacement/native authority.
    /// Dropping unfinished work closes the core on its next checked poll.
    /// # Errors
    /// Lost registry, expired work, closed core or borrow/ownership uncertainty.
    pub fn take_profile_selection(&mut self) -> Result<Option<CoreProfileSelectionWorkV1>> {
        self.run(|state| {
            let Some(work) = &state.profile_work else {
                return Ok(None);
            };
            let Some(slot) = work.slot else {
                return Ok(None);
            };
            if work.taken.replace(true) {
                return Ok(None);
            }
            let owner = work
                .owner
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .take();
            Ok(Some(CoreProfileSelectionWorkV1 {
                shared: Rc::clone(work),
                slot,
                owner,
                attachment_taken: false,
                finished: false,
            }))
        })
    }

    /// Take terminal detach only after Accepted; selection work stays untouched.
    /// Dropping this unfinished ticket closes the core on its next checked poll.
    /// # Errors
    /// Closed/expired core, registry loss or uncertain ownership.
    pub fn take_profile_detach(&mut self) -> Result<Option<CoreProfileDetachWorkV1>> {
        self.run(|state| {
            let Some(work) = &state.profile_work else {
                return Ok(None);
            };
            if work.slot.is_some() || work.taken.replace(true) {
                return Ok(None);
            }
            let owner = work
                .owner
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .take();
            Ok(Some(CoreProfileDetachWorkV1 {
                shared: Rc::clone(work),
                owner,
                attachment_taken: false,
                finished: false,
            }))
        })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.cancel_unlock_intent();
        self.retire_observations();
        if let Some(work) = &self.profile_work {
            work.alive.set(false);
        }
    }
}
