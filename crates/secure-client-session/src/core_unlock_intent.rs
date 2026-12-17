//! Retained core request identity, never authentication or native authority.
use super::{
    CommandKindV1, CoreSessionErrorV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State,
};
use crate::{
    AttachmentStorageV1, LinuxProtocolOwnerV1, RetainedBytesV1, clock::ProtocolClock,
    retained::MetadataCharge,
};
use ::profiles::{NativeProfileAttachmentV1, NativeProfileAttachmentWatchV1, ProfileSelectionV1};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Status {
    Pending,
    Ready,
    Unlocked,
    Refused,
    Cancelled,
    Abandoned,
}

pub(super) struct PendingUnlock {
    number: u64,
    selection: ProfileSelectionV1,
    selection_revision: u64,
    deadline: u64,
    status: Cell<Status>,
    taken: Cell<bool>,
    terminal_queued: Cell<bool>,
    completed_scope_taken: Cell<bool>,
    original: RetainedBytesV1,
    challenge: Zeroizing<[u8; 32]>,
    clock: RefCell<ProtocolClock>,
    watch: Rc<NativeProfileAttachmentWatchV1>,
    // Remains charged through the LAST ticket, even after cancellation and ACK.
    // In particular, repeated peer requests cannot accumulate free Rc remnants.
    _memory: MetadataCharge,
}
impl PendingUnlock {
    pub(super) fn unclaimed(&self) -> bool {
        self.status.get() == Status::Pending && !self.taken.get()
    }
    fn time(&self) -> Result<u64> {
        let result = (|| {
            if !matches!(
                self.status.get(),
                Status::Pending | Status::Ready | Status::Unlocked
            ) {
                return Err(CoreSessionErrorV1);
            }
            self.original
                .check_current()
                .map_err(|_| CoreSessionErrorV1)?;
            let observed = self.watch.observe().map_err(|_| CoreSessionErrorV1)?;
            if observed.selection() != Some(self.selection)
                || observed.selection_revision() != self.selection_revision
            {
                return Err(CoreSessionErrorV1);
            }
            let now = self
                .clock
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .current_time()
                .map_err(|_| CoreSessionErrorV1)?;
            if self.status.get() != Status::Unlocked && now >= self.deadline {
                return Err(CoreSessionErrorV1);
            }
            Ok(now)
        })();
        if result.is_err()
            && matches!(
                self.status.get(),
                Status::Pending | Status::Ready | Status::Unlocked
            )
        {
            self.status.set(Status::Abandoned);
        }
        result
    }
}

/// One actual empty Unlock request, not a password check or unlock permission.
///
/// A separately opted-in core publishes Accepted before handing this out once.
/// Its immutable selected configuration, original thirty-second BOOTTIME bound,
/// request storage and exact core lifetime remain checked. The random challenge
/// names only THIS retained request; a copied value is not authority. It contains
/// no OS user/session, source epoch, human confirmation or private-output proof.
///
/// Trusted endpoint code must retain and continuously check the actual child,
/// protocol, selected native owner, source/session revision and output boundary
/// independently. This ticket does not poll those owners or detect an unread
/// peer command. Only later concrete native admission may join authentication;
/// completion bookkeeping does not perform or authenticate a native operation.
/// After completion the same retained scope fences the unlocked projection until
/// cancellation or owner loss; it cannot be spent on another authentication.
/// Never expose this object/challenge through GUI, plugin IPC or logs.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreUnlockIntentV1;
/// let forged = CoreUnlockIntentV1 { shared: Default::default() };
/// ```
pub struct CoreUnlockIntentV1 {
    shared: Rc<PendingUnlock>,
}

/// One retained completed-unlock lifetime, NOT private-output authorization.
///
/// Issued once by the exact core only after its successful Unlock terminal was
/// accepted by its encrypted protocol queue. This is not a peer receipt, rendered
/// pixels, fresh authentication or native custody proof. It cannot issue names,
/// publish content, open custody or renew the original authentication allowance.
/// The endpoint must independently drive and recheck its actual child, source,
/// selected native owner and trusted desktop around every use and output step.
///
/// Shares the original charged request allocation. The core issues one
/// non-cloneable public scope; a live bounded handoff may derive private sibling
/// handles for another request domain on that same exact unlock. Every handle
/// uses the same completion, owner, storage and clock checks. It survives terminal
/// ACK, but dropping/cancelling the actual intent or closing/changing its
/// core/storage/selected owner invalidates all handles. Keeping one cannot keep an
/// abandoned intent current. Dropping it does not cancel the native unlock and
/// never permits reissuance for the same request.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreCompletedUnlockV1;
/// let forged = CoreCompletedUnlockV1 { shared: Default::default() };
/// ```
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreCompletedUnlockV1;
/// fn duplicate(scope: &CoreCompletedUnlockV1) -> CoreCompletedUnlockV1 {
///     scope.clone()
/// }
/// ```
pub struct CoreCompletedUnlockV1 {
    shared: Rc<PendingUnlock>,
}

impl CoreCompletedUnlockV1 {
    /// Derive an internal sibling handle for another bounded request domain on
    /// the exact same completed unlock. This does not expose `Clone` and cannot
    /// outlive the shared `PendingUnlock` validity checks.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn sibling_scope(&self) -> Result<Self> {
        self.check_current()?;
        Ok(Self {
            shared: Rc::clone(&self.shared),
        })
    }

    // Compare the actual retained request allocation, not equal selection,
    // request numbers, challenges or externally supplied completion claims.
    pub(super) fn check_intent(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        // Pointer comparison is synchronous and has no side effects. Always
        // perform the fresh lifetime check after it, including on a mismatch,
        // so cancellation, expiry and sticky loss remain observable while
        // avoiding a duplicate PendingUnlock::time traversal.
        let same_intent = Rc::ptr_eq(&self.shared, &intent.shared);
        self.check_current()?;
        same_intent.then_some(()).ok_or(CoreSessionErrorV1)
    }

    // Sibling request bookkeeping must bind this exact retained allocation,
    // never matching request numbers, copied challenges or equal selections.
    pub(super) fn check_for(&self, owner: &Rc<PendingUnlock>) -> Result<()> {
        self.check_current()?;
        if !Rc::ptr_eq(&self.shared, owner) {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    /// Check the retained local lifetime without driving I/O or granting output.
    /// Cancellation is irreversible; queued but unread peer input still requires
    /// the enclosing supervisor's protocol polling and native/source fences.
    /// # Errors
    /// Abandonment, storage/registry/clock loss or inconsistent completion state.
    pub fn is_current(&self) -> Result<bool> {
        match self.shared.status.get() {
            Status::Cancelled | Status::Refused => Ok(false),
            Status::Unlocked
                if self.shared.terminal_queued.get() && self.shared.completed_scope_taken.get() =>
            {
                self.shared.time().map(|_| true)
            }
            _ => Err(CoreSessionErrorV1),
        }
    }

    /// Require this exact completed lifetime; no native/display check is implied.
    /// # Errors
    /// Cancelled, abandoned or otherwise noncurrent completed lifetime.
    pub fn check_current(&self) -> Result<()> {
        if self.is_current()? {
            Ok(())
        } else {
            Err(CoreSessionErrorV1)
        }
    }
}

impl fmt::Debug for CoreCompletedUnlockV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreCompletedUnlockV1([redacted])")
    }
}

impl CoreUnlockIntentV1 {
    /// Match the actual selected attachment owner retained by this intent.
    /// Equal configuration/slot descriptions do not establish this lineage.
    /// This checks local ownership only, never authentication or native custody.
    /// # Errors
    /// Foreign/reselected owner, expired request or cancelled storage/intent.
    pub fn check_profile_owner(&self, profiles: &NativeProfileAttachmentV1) -> Result<()> {
        self.check_current()?;
        if !self
            .shared
            .watch
            .observes_owner(profiles)
            .map_err(|_| CoreSessionErrorV1)?
        {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }

    /// False is irreversible core/consumer cancellation. An ownership/clock
    /// failure is instead an error and fences the core at its next checked use.
    /// # Errors
    /// Expiry, storage/registry loss, process/time-namespace change or abandonment.
    pub fn is_current(&self) -> Result<bool> {
        match self.shared.status.get() {
            Status::Cancelled | Status::Refused => Ok(false),
            Status::Abandoned => Err(CoreSessionErrorV1),
            Status::Pending | Status::Ready | Status::Unlocked => self.shared.time().map(|_| true),
        }
    }
    /// Check this still-retained operation without renewing it or driving I/O.
    /// # Errors
    /// Cancelled, refused, abandoned or otherwise noncurrent work.
    pub fn check_current(&self) -> Result<()> {
        if self.is_current()? {
            Ok(())
        } else {
            Err(CoreSessionErrorV1)
        }
    }
    /// Exact configuration description, not a native owner or custody identity.
    /// # Errors
    /// Noncurrent work; a matching ordinal in another registry never revives it.
    pub fn selection(&self) -> Result<ProfileSelectionV1> {
        self.check_current()?;
        Ok(self.shared.selection)
    }
    /// Fresh core-owned request binding, never a reusable authentication receipt.
    /// # Errors
    /// Noncurrent work. Do not log or disclose the returned value to the renderer.
    pub fn challenge(&self) -> Result<[u8; 32]> {
        self.check_current()?;
        Ok(*self.shared.challenge)
    }
    /// Remaining original allowance, sampled from the checked BOOTTIME clock.
    /// This is scheduling information, not a replacement for repeated fences.
    /// # Errors
    /// Noncurrent work; a caller delay cannot be added back to the allowance.
    pub fn remaining(&self) -> Result<Duration> {
        if self.shared.status.get() != Status::Pending {
            return Err(CoreSessionErrorV1);
        }
        let now = self.shared.time()?;
        Ok(Duration::from_nanos(self.shared.deadline - now))
    }
    /// Retire this exact operation. A new request requires a new retained ticket.
    pub fn cancel(&mut self) {
        if matches!(
            self.shared.status.get(),
            Status::Pending | Status::Ready | Status::Unlocked
        ) {
            self.shared.status.set(Status::Cancelled);
        }
    }
    /// Request an Unavailable refusal, without authentication/native-effect claims.
    /// Existing terminal freshness checks may instead report Stale or close.
    /// # Errors
    /// Noncurrent work. No success result or caller permission flag is accepted.
    pub fn refuse_unavailable(self) -> Result<()> {
        if self.shared.status.get() != Status::Pending {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()?;
        self.shared.status.set(Status::Refused);
        Ok(())
    }

    pub(super) fn check_completed_for(
        &self,
        watch: &Rc<NativeProfileAttachmentWatchV1>,
        selection: ProfileSelectionV1,
    ) -> Result<()> {
        self.check_current()?;
        if !matches!(self.shared.status.get(), Status::Ready | Status::Unlocked)
            || !Rc::ptr_eq(&self.shared.watch, watch)
            || self.shared.selection != selection
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
}
impl Drop for CoreUnlockIntentV1 {
    fn drop(&mut self) {
        if matches!(
            self.shared.status.get(),
            Status::Pending | Status::Ready | Status::Unlocked
        ) {
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl fmt::Debug for CoreUnlockIntentV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreUnlockIntentV1([redacted])")
    }
}

impl State {
    pub(super) fn supersede_unlock_intent(&mut self, command: CommandKindV1) -> Result<()> {
        if self.unlock_intents
            && matches!(
                command,
                CommandKindV1::Lock | CommandKindV1::SelectProfile | CommandKindV1::Detach
            )
        {
            // Retire before admission/output; refusing the newer command must
            // never revive an older target/lock/close operation.
            let was_completed = self
                .unlock_work
                .as_ref()
                .is_some_and(|work| matches!(work.status.get(), Status::Ready | Status::Unlocked));
            self.cancel_unlock_intent();
            if was_completed {
                self.unlock_retiring = true;
                self.invalidate_profile_views()?;
            }
        }
        Ok(())
    }
    pub(super) fn unlock_selection(
        &self,
    ) -> Result<core::result::Result<(ProfileSelectionV1, u64), RefusalV1>> {
        if self.unlock_retiring
            || self.unlock_work.is_some()
            || self.profile_work.is_some()
            || self.requests.iter().flatten().any(|request| {
                request.phase.pending()
                    && matches!(
                        request.command,
                        CommandKindV1::Unlock
                            | CommandKindV1::Lock
                            | CommandKindV1::SelectProfile
                            | CommandKindV1::Detach
                    )
            })
        {
            return Ok(Err(RefusalV1::Busy));
        }
        let profiles = self.profiles.as_ref().ok_or(CoreSessionErrorV1)?;
        let Some(selection) = profiles.observation_selection()? else {
            return Ok(Err(RefusalV1::Unavailable));
        };
        let observed = profiles
            .work_watch()?
            .observe()
            .map_err(|_| CoreSessionErrorV1)?;
        if observed.selection() != Some(selection) {
            return Err(CoreSessionErrorV1);
        }
        Ok(Ok((selection, observed.selection_revision())))
    }
    pub(super) fn check_unlock_intent(&self) -> Result<()> {
        if let Some(work) = &self.unlock_work {
            match work.status.get() {
                Status::Pending | Status::Ready | Status::Unlocked => {
                    work.time()?;
                }
                Status::Abandoned => return Err(CoreSessionErrorV1),
                Status::Cancelled | Status::Refused => {}
            }
        }
        Ok(())
    }
    pub(super) fn begin_unlock_intent(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if !self.unlock_intents
            || request.command != CommandKindV1::Unlock
            || request.phase != Phase::Capture
        {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() {
            request.phase = Phase::Terminal;
            return Ok(());
        }
        if self.unlock_work.is_some() || self.profile_work.is_some() || self.profile_detaching {
            return Err(CoreSessionErrorV1);
        }
        let (selection, selection_revision) = request.unlock_selection.ok_or(CoreSessionErrorV1)?;
        let profiles = self.profiles.as_ref().ok_or(CoreSessionErrorV1)?;
        if profiles.observation_selection()? != Some(selection) {
            return Err(CoreSessionErrorV1);
        }
        let watch = profiles.work_watch()?;
        let observed = watch.observe().map_err(|_| CoreSessionErrorV1)?;
        if observed.selection() != Some(selection)
            || observed.selection_revision() != selection_revision
        {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .storage
            .charge_core_work_metadata(
                mem::size_of::<PendingUnlock>()
                    + mem::size_of::<CoreUnlockIntentV1>()
                    + mem::size_of::<CoreCompletedUnlockV1>()
                    + 1024,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let mut challenge = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *challenge).map_err(|_| CoreSessionErrorV1)?;
        if *challenge == [0; 32] {
            return Err(CoreSessionErrorV1);
        }
        let work = Rc::new(PendingUnlock {
            number: request.number,
            selection,
            selection_revision,
            deadline: request.work_deadline,
            status: Cell::new(Status::Pending),
            taken: Cell::new(false),
            terminal_queued: Cell::new(false),
            completed_scope_taken: Cell::new(false),
            original: request.original.take().ok_or(CoreSessionErrorV1)?,
            challenge,
            clock: RefCell::new(clock),
            watch,
            _memory: memory,
        });
        work.time()?;
        request.phase = Phase::NativePending;
        self.unlock_work = Some(work);
        Ok(())
    }
    pub(super) fn collect_unlock_intent(&mut self) -> Result<bool> {
        let Some(work) = &self.unlock_work else {
            return Ok(false);
        };
        match work.status.get() {
            Status::Pending | Status::Unlocked => {
                work.time()?;
                return Ok(false);
            }
            Status::Ready => {
                work.time()?;
                let number = work.number;
                let index = self.index(number)?;
                let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
                if request.command != CommandKindV1::Unlock || request.phase != Phase::NativePending
                {
                    return Err(CoreSessionErrorV1);
                }
                // A freshly checked native completion is a new capture, after
                // any lifecycle invalidation collected earlier in this step.
                // Only projection freshness changes; the original work bound
                // and exact request/selected owner remain unchanged.
                self.requests[index]
                    .as_mut()
                    .ok_or(CoreSessionErrorV1)?
                    .generation = self.generation;
                self.capture_snapshot(index)?;
                if self.requests[index]
                    .as_ref()
                    .ok_or(CoreSessionErrorV1)?
                    .snapshot
                    .is_none()
                {
                    return Err(CoreSessionErrorV1);
                }
                self.unlock_work
                    .as_ref()
                    .ok_or(CoreSessionErrorV1)?
                    .status
                    .set(Status::Unlocked);
                return Ok(true);
            }
            Status::Abandoned => return Err(CoreSessionErrorV1),
            Status::Cancelled | Status::Refused => {}
        }
        let index = self.index(work.number)?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::Unlock || request.phase != Phase::NativePending {
            return Err(CoreSessionErrorV1);
        }
        request.refusal = Some(RefusalV1::Unavailable);
        request.phase = Phase::Terminal;
        self.unlock_work = None;
        Ok(true)
    }

    pub(super) fn check_unlocked_projection(&self, number: u64) -> Result<()> {
        let work = self.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
        work.time()?;
        if work.number != number || work.status.get() != Status::Unlocked {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(super) fn record_unlock_terminal_queued(&self, number: u64) -> Result<()> {
        self.check_unlocked_projection(number)?;
        let work = self.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
        if work.terminal_queued.replace(true) {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(super) fn completed_lifecycle(&self) -> super::LifecycleStateV1 {
        if self.unlock_retiring {
            return super::LifecycleStateV1::Unavailable;
        }
        if self
            .unlock_work
            .as_ref()
            .is_some_and(|work| matches!(work.status.get(), Status::Ready | Status::Unlocked))
        {
            super::LifecycleStateV1::Unlocked
        } else {
            super::LifecycleStateV1::Locked
        }
    }
    pub(super) fn cancel_unlock_intent(&mut self) {
        self.cancel_catalogue_handoff();
        if let Some(work) = self.unlock_work.take() {
            // Do not turn a previously observed failure into ordinary cancellation.
            if work.status.get() != Status::Abandoned {
                work.status.set(Status::Cancelled);
            }
        }
        for request in self.requests.iter_mut().flatten() {
            if request.command == CommandKindV1::Unlock && request.phase.pending() {
                request.refusal = Some(RefusalV1::Unavailable);
                if request.phase == Phase::NativePending {
                    request.phase = Phase::Terminal;
                }
            }
        }
    }
}

impl LinuxCoreSessionV1 {
    /// Take this actual Unlock's completed lifetime once, after terminal queueing.
    ///
    /// `None` means that the current request has not yet queued its successful
    /// terminal; native completion or captured output alone is insufficient. A
    /// later call may retry without renewing any deadline. Once issued, another
    /// take is an ownership error even if the first scope was dropped. Terminal
    /// ACK may already have retired the request record; the exact charged intent
    /// remains required. This is bookkeeping, never an output/native permit.
    /// # Errors
    /// Repeated issuance, wrong core/profile, noncurrent work or an ordinary core
    /// fence failure closes this core. No replacement ticket/Boolean is accepted.
    pub fn take_completed_unlock_scope(
        &mut self,
        intent: &CoreUnlockIntentV1,
        profiles: &NativeProfileAttachmentV1,
    ) -> Result<Option<CoreCompletedUnlockV1>> {
        self.check_owned_unlock_intent(intent, profiles)?;
        self.run(|state| {
            let work = state.unlock_work.as_ref().ok_or(CoreSessionErrorV1)?;
            work.time()?;
            if !work.terminal_queued.get() {
                return Ok(None);
            }
            if work.status.get() != Status::Unlocked || work.completed_scope_taken.replace(true) {
                return Err(CoreSessionErrorV1);
            }
            Ok(Some(CoreCompletedUnlockV1 {
                shared: Rc::clone(work),
            }))
        })
    }

    /// Record completion by trusted endpoint code for this exact retained work.
    ///
    /// This is bookkeeping, not authentication or custody authority: the endpoint
    /// must first complete its concrete native operation under fresh credentials,
    /// live source/child/profile and trusted-output checks, and continue those
    /// checks before every core I/O step. No callback, Boolean or replacement
    /// owner is accepted. Keep the actual ticket alive through unlocked use;
    /// dropping or cancelling it fences that projection. Ordinary cores never
    /// create these tickets and remain unable to unlock.
    /// # Errors
    /// Wrong core/profile, repeated completion or any noncurrent operation.
    pub fn record_owned_unlock_completion(
        &mut self,
        intent: &CoreUnlockIntentV1,
        profiles: &NativeProfileAttachmentV1,
    ) -> Result<()> {
        self.check_owned_unlock_intent(intent, profiles)?;
        self.run(|state| {
            if intent.shared.status.get() != Status::Pending {
                return Err(CoreSessionErrorV1);
            }
            intent.shared.time()?;
            intent.shared.status.set(Status::Ready);
            // Even with no passive observer, old Locked views must not remain
            // current after a newly captured native completion. This queues no
            // I/O; the enclosing endpoint still fences the next core drive.
            state.invalidate_observation_views()?;
            Ok(())
        })
    }

    /// Recheck that this ticket belongs to this exact core and selected owner.
    /// Matching configuration descriptions, request numbers or challenges are
    /// not sufficient. This does not establish native session/authentication
    /// authority or consume the ticket. An ownership mismatch closes this core.
    /// # Errors
    /// Wrong core/profile, noncurrent ticket, or any ordinary core fence failure.
    pub fn check_owned_unlock_intent(
        &mut self,
        intent: &CoreUnlockIntentV1,
        profiles: &NativeProfileAttachmentV1,
    ) -> Result<()> {
        // This entry point returns only validation, never invokes caller work
        // and never publishes or consumes a resource. Compare local identity
        // first, then perform one complete fresh core check before returning.
        // Generic run retains both brackets around operations that do work.
        let mut operation = super::Operation {
            owner: self,
            armed: true,
        };
        let state = fixture_guard!(
            operation.owner.state.as_mut().ok_or(CoreSessionErrorV1),
            "native-core-state-absent"
        )?;
        {
            let work = fixture_guard!(
                state.unlock_work.as_ref().ok_or(CoreSessionErrorV1),
                "native-core-unlock-work-absent"
            )?;
            if !state.unlock_intents
                || !work.taken.get()
                || !Rc::ptr_eq(work, &intent.shared)
                || !work.watch.matches_owner_identity(profiles)
            {
                return fixture_guard!(
                    Err(CoreSessionErrorV1),
                    "native-core-unlock-identity-refused"
                );
            }
            // The fresh State::check below validates this exact work's clock,
            // retained bytes, profile watch and all other handoffs. Reject
            // cancellation/refusal explicitly: generic checks permit terminal
            // drain for those statuses. Nothing here observes or mutates state.
            fixture_guard!(
                if matches!(
                    work.status.get(),
                    Status::Pending | Status::Ready | Status::Unlocked
                ) {
                    Ok(())
                } else {
                    Err(CoreSessionErrorV1)
                },
                "native-core-unlock-current-refused"
            )?;
        }
        fixture_guard!(state.check(), "native-core-after-refused")?;
        operation.armed = false;
        Ok(())
    }

    #[cfg(any(test, feature = "linux-client-attachment-evidence"))]
    pub(crate) fn has_pending_unlock_intent(&mut self) -> Result<bool> {
        self.run(|state| {
            Ok(state.unlock_intents
                && state
                    .unlock_work
                    .as_ref()
                    .is_some_and(|work| work.unclaimed()))
        })
    }

    /// Opt into retained Unlock requests, not authentication or native execution.
    /// Existing constructors keep Unlock unavailable even with this feature on.
    /// The trusted consumer must cancel/refuse or retain the ticket; silently
    /// dropping live work closes this core. Selection/detach handoffs are unchanged.
    /// # Errors
    /// Same pristine protocol/storage/unselected-registry checks as profile handoff.
    pub fn with_unlock_intent_handoff(
        protocol: LinuxProtocolOwnerV1,
        storage: AttachmentStorageV1,
        profiles: NativeProfileAttachmentV1,
    ) -> Result<Self> {
        let mut owner = Self::with_profile_handoff(protocol, storage, profiles)?;
        owner.run(|state| {
            state.unlock_intents = true;
            Ok(())
        })?;
        Ok(owner)
    }
    /// Take one exact retained request only after Accepted publication.
    /// The core/protocol/storage/native registry never transfer to the consumer.
    /// # Errors
    /// Expired, closed, abandoned or otherwise uncertain core/registry ownership.
    pub fn take_unlock_intent(&mut self) -> Result<Option<CoreUnlockIntentV1>> {
        self.run(|state| {
            let Some(work) = &state.unlock_work else {
                return Ok(None);
            };
            if !work.unclaimed() {
                return Ok(None);
            }
            work.time()?;
            work.taken.set(true);
            Ok(Some(CoreUnlockIntentV1 {
                shared: Rc::clone(work),
            }))
        })
    }
}
