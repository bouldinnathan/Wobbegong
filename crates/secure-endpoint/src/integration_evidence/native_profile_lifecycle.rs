//! Selected configuration lifetime, with no configuration or native authority export.

use super::{
    FirstDeviceUnlockStateV1, MAX_IDLE_TIMEOUT, NativeLifecycleControllerV1,
    NativeLifecycleObservationV1, NativeLifecycleObserverV1, NativeLogindGuardV1, Session, logind,
};
use std::{
    fmt::{self, Debug, Display, Formatter},
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    task::{JoinHandle, LocalSet},
    time::Instant,
};
use wobbegong_secure_repository_linux::{
    NativeProfileAttachmentV1, NativeProfileAttachmentWatchV1, ProfileRegistryErrorV1,
    ProfileSelectionV1, ProfileSlotIntentV1, ProfileSlotV1,
};

const DETACH_LIMIT: Duration = Duration::from_secs(5);

/// Trusted startup role for a configured slot, never a client/native permission.
/// The selected owner keeps this role until disposal; failed opening never probes
/// another role. Recovered devices can only open an existing recovered store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProfileRoleV1 {
    /// Original first-device custody, including its explicit provisioning intents.
    FirstDevice,
    /// Restricted recovered-device custody, without account signing authority.
    RecoveredDevice,
}
impl NativeProfileRoleV1 {
    fn session(self, intent: ProfileSlotIntentV1) -> Result<Session> {
        match (self, intent) {
            (Self::FirstDevice, _) => Ok(Session::first()),
            (Self::RecoveredDevice, ProfileSlotIntentV1::OpenExisting) => Ok(Session::recovered()),
            (Self::RecoveredDevice, _) => Err(NativeProfileLifecycleErrorV1::Configuration),
        }
    }
}

#[cfg(feature = "native-linux-core-profile-evidence")]
#[derive(Clone, Copy)]
pub(super) struct ProfileRoles([Option<NativeProfileRoleV1>; 4]);
#[cfg(feature = "native-linux-core-profile-evidence")]
impl Default for ProfileRoles {
    fn default() -> Self {
        // Legacy callers still require the registry's exact configured selection.
        Self([Some(NativeProfileRoleV1::FirstDevice); 4])
    }
}
#[cfg(feature = "native-linux-core-profile-evidence")]
impl ProfileRoles {
    #[cfg(any(test, feature = "native-linux-core-profile-attachment-evidence"))]
    pub(super) fn configured(roles: [Option<NativeProfileRoleV1>; 4]) -> Result<Self> {
        if roles.iter().all(Option::is_none) {
            return Err(NativeProfileLifecycleErrorV1::Configuration);
        }
        Ok(Self(roles))
    }

    pub(super) fn role(self, slot: ProfileSlotV1) -> Result<NativeProfileRoleV1> {
        self.0[usize::from(slot.ordinal() - 1)].ok_or(NativeProfileLifecycleErrorV1::Configuration)
    }
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_profile_journal.rs"]
mod journal;
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(super) use journal::AuthenticationFence;
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(in crate::integration_evidence) use journal::ConfirmedAbandonment;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use journal::{
    NativeProfileAbandonmentCheckV1, NativeProfileAbandonmentConfirmationV1,
    NativeProfileAbandonmentReadV1, NativeProfileJournalReadV1, NativeProfileJournalV1,
};

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_profile_contact.rs"]
mod contact;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(in crate::integration_evidence) use contact::ConfirmedContact;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub use contact::{
    NativeProfileContactCeremonyV1, NativeProfileContactComparisonV1, NativeProfileContactReadV1,
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use contact::{
    NativeProfileContactPromptV1, NativeProfileConversationReadV1, NativeProfileConversationV1,
    NativeProfileSelectedDraftReadV1, NativeProfileSelectedDraftV1,
    NativeProfileSelectedMessagePageV1, NativeProfileSelectedMessageReadV1,
};

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_profile_catalogue.rs"]
mod catalogue;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub use catalogue::{
    NativeProfileCatalogueReadV1, NativeProfileCatalogueV1, NativeProfileMessageDraftReadV1,
    NativeProfileMessageDraftV1, NativeProfileMessagePageV1, NativeProfileMessageReadV1,
};

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_profile_invitation.rs"]
mod invitation;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use invitation::NativeProfileInvitationIssueV1;

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(super) type SelectedOpen = Pin<Box<dyn Future<Output = Result<()>>>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SelectedCleanupOutcome {
    Joined,
    Late,
    Failed,
}

// One concrete retirement slot for the serialized selected-profile path, not
// a task registry. The unique private registration prevents a second owner from
// being constructed until the preceding owner has actually detached.
#[cfg(feature = "native-linux-core-profile-evidence")]
#[derive(Clone)]
pub(super) struct SelectedRetirement(Rc<std::cell::RefCell<RetirementState>>);
#[cfg(feature = "native-linux-core-profile-evidence")]
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // Reservation, stop and latched failure/deadline facts are independent.
struct RetirementState {
    pending: Option<NativeProfileLifecycleV1>,
    active: bool,
    stopping: bool,
    failed: bool,
    late: bool,
}
#[cfg(feature = "native-linux-core-profile-evidence")]
impl Drop for RetirementState {
    fn drop(&mut self) {
        if let Some(owner) = &mut self.pending {
            owner.begin_cleanup();
        }
    }
}
#[cfg(feature = "native-linux-core-profile-evidence")]
impl SelectedRetirement {
    #[cfg(any(test, feature = "native-linux-core-profile-attachment-evidence"))]
    pub(super) fn new() -> Self {
        Self(Rc::new(std::cell::RefCell::new(RetirementState::default())))
    }

    fn reserve(&self) -> Result<SelectedRegistration> {
        let mut state = self.0.borrow_mut();
        if state.active || state.pending.is_some() || state.stopping || state.failed || state.late {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        state.active = true;
        Ok(SelectedRegistration {
            retirement: self.clone(),
            armed: true,
        })
    }

    #[cfg(any(test, feature = "native-linux-core-profile-attachment-evidence"))]
    pub(super) fn begin_cleanup(&self) {
        let mut state = self.0.borrow_mut();
        state.stopping = true;
        if let Some(owner) = &mut state.pending {
            owner.begin_cleanup();
        }
    }

    #[cfg(any(test, feature = "native-linux-core-profile-attachment-evidence"))]
    pub(super) fn poll(&self, cx: &mut Context<'_>) -> bool {
        let mut state = self.0.borrow_mut();
        if !state.stopping {
            return false;
        }
        let outcome = state
            .pending
            .as_mut()
            .map(|owner| owner.poll_cleanup_outcome(cx));
        if state.pending.as_ref().is_some_and(|owner| {
            owner.cleanup.as_ref().is_some_and(|cleanup| {
                cleanup.controller_result == Some(false) || cleanup.source_result == Some(false)
            })
        }) {
            state.failed = true;
        }
        if let Some(Poll::Ready(outcome)) = outcome {
            state.failed |= outcome == SelectedCleanupOutcome::Failed;
            state.late |= outcome == SelectedCleanupOutcome::Late;
            // Both exact handles were joined, including on failure. Releasing
            // the facade now drops its remaining binding; no new work is possible.
            drop(state.pending.take());
        }
        !state.active && state.pending.is_none()
    }

    #[cfg(any(test, feature = "native-linux-core-profile-attachment-evidence"))]
    pub(super) fn failed(&self) -> bool {
        self.0.borrow().failed
    }
    #[cfg(any(test, feature = "native-linux-core-profile-attachment-evidence"))]
    pub(super) fn late(&self) -> bool {
        self.0.borrow().late
    }
}

#[cfg(feature = "native-linux-core-profile-evidence")]
struct SelectedRegistration {
    retirement: SelectedRetirement,
    armed: bool,
}
#[cfg(feature = "native-linux-core-profile-evidence")]
impl SelectedRegistration {
    fn retire(mut self, mut owner: NativeProfileLifecycleV1) {
        let mut state = self.retirement.0.borrow_mut();
        // reserve is the only registration constructor; registrations cannot
        // clone, and neither polling nor stopping clears an active reservation.
        assert!(
            state.active && state.pending.is_none(),
            "selected retirement ownership invariant"
        );
        state.active = false;
        if state.stopping {
            owner.begin_cleanup();
        }
        state.pending = Some(owner);
        self.armed = false;
    }

    fn finish(mut self) {
        let mut state = self.retirement.0.borrow_mut();
        assert!(
            state.active && state.pending.is_none(),
            "selected retirement ownership invariant"
        );
        state.active = false;
        self.armed = false;
    }
}
#[cfg(feature = "native-linux-core-profile-evidence")]
impl Drop for SelectedRegistration {
    fn drop(&mut self) {
        if self.armed {
            // Construction refused before creating a facade/task owner.
            self.retirement.0.borrow_mut().active = false;
        }
    }
}

// Owned by the facade, not a wait future. Retire each handle immediately after
// its one actual join observation; failure on one side never discards the other.
struct SelectedCleanup {
    deadline: Instant,
    controller: Option<JoinHandle<()>>,
    source: Option<JoinHandle<std::result::Result<(), super::NativeLogindErrorV1>>>,
    controller_result: Option<bool>,
    source_result: Option<bool>,
    finished_at: Option<Instant>,
    confirmed_at: Option<Instant>,
}
impl SelectedCleanup {
    fn poll(&mut self, cx: &mut Context<'_>) -> bool {
        if self.controller_result.is_none() {
            let result = self.controller.as_mut().map_or(Poll::Ready(false), |task| {
                Pin::new(task).poll(cx).map(|result| match result {
                    Ok(()) => true,
                    Err(error) => error.is_cancelled(),
                })
            });
            if let Poll::Ready(result) = result {
                self.controller_result = Some(result);
                self.controller = None;
            }
        }
        if self.source_result.is_none() {
            let result = self.source.as_mut().map_or(Poll::Ready(false), |task| {
                Pin::new(task)
                    .poll(cx)
                    .map(|result| matches!(result, Ok(Ok(()))))
            });
            if let Poll::Ready(result) = result {
                self.source_result = Some(result);
                self.source = None;
            }
        }
        let complete = self.controller_result.is_some() && self.source_result.is_some();
        if complete {
            self.finished_at.get_or_insert_with(Instant::now);
        }
        complete
    }

    fn timely_success(&self) -> bool {
        self.controller_result == Some(true)
            && self.source_result == Some(true)
            && self
                .finished_at
                .is_some_and(|finished| finished < self.deadline)
    }
}

#[cfg(feature = "native-linux-client-attachment-evidence")]
#[path = "native_profile_attachment.rs"]
mod attachment;
#[cfg(feature = "native-linux-client-attachment-evidence")]
pub use attachment::NativeProfileAttachmentDriverV1;

#[path = "native_profile_view.rs"]
mod profile_view;
use profile_view::ProfileViews;
pub use profile_view::{
    MAX_PROFILE_LIFECYCLE_SUBSCRIPTIONS_V1, NativeProfileLifecycleSubscriptionV1,
};

/// Content-free errors; no path, profile reference, keyring name or OS diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeProfileLifecycleErrorV1 {
    /// Invalid timeout or an attachment that was already selected.
    Configuration,
    /// The selected slot is held by another registry attachment.
    Busy,
    /// The slot has no configured target.
    InvalidSlot,
    /// Registry, source, owner or exact pinned selection is unavailable.
    Unavailable,
    /// Owner/source cleanup was not confirmed within the original detach budget.
    CleanupUnconfirmed,
}
impl Display for NativeProfileLifecycleErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "native profile lifecycle: invalid configuration",
            Self::Busy => "native profile lifecycle: busy",
            Self::InvalidSlot => "native profile lifecycle: invalid slot",
            Self::Unavailable => "native profile lifecycle: unavailable",
            Self::CleanupUnconfirmed => "native profile lifecycle: cleanup unconfirmed",
        })
    }
}
impl std::error::Error for NativeProfileLifecycleErrorV1 {}
type Result<T> = std::result::Result<T, NativeProfileLifecycleErrorV1>;

fn registry_error(error: ProfileRegistryErrorV1) -> NativeProfileLifecycleErrorV1 {
    match error {
        ProfileRegistryErrorV1::Busy => NativeProfileLifecycleErrorV1::Busy,
        ProfileRegistryErrorV1::InvalidSlot => NativeProfileLifecycleErrorV1::InvalidSlot,
        _ => NativeProfileLifecycleErrorV1::Unavailable,
    }
}

pub(super) struct Binding {
    attachment: NativeProfileAttachmentV1,
    selected: ProfileSelectionV1,
    watch: NativeProfileAttachmentWatchV1,
    selection_revision: u64,
    facade: tokio::sync::watch::Receiver<()>,
}
impl Binding {
    fn new(
        attachment: NativeProfileAttachmentV1,
        selected: ProfileSelectionV1,
        views: &ProfileViews,
    ) -> Result<Self> {
        let watch = attachment.observe_lifetime().map_err(registry_error)?;
        let observed = watch.observe().map_err(registry_error)?;
        if observed.selection() != Some(selected) {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(Self {
            attachment,
            selected,
            watch,
            selection_revision: observed.selection_revision(),
            facade: views.observe_lifetime(),
        })
    }

    fn check(&self) -> Result<()> {
        let observed = self.watch.observe().map_err(registry_error)?;
        if observed.selection() != Some(self.selected)
            || observed.selection_revision() != self.selection_revision
        {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(())
    }
}

// A fixed read's non-owning selected scope. It cannot keep a facade, registry,
// native worker or store lease alive. The facade signal retires at public close,
// even when its actual workers/binding remain retained for orderly cleanup.
// Binding::check deliberately does NOT use that signal: cleanup still needs to
// validate and release the original attachment after the facade has closed.
#[derive(Clone)]
pub(super) struct CatalogueScope(std::rc::Weak<Binding>);

impl CatalogueScope {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn check_send_disposal(
        &self,
        child: &mut wobbegong_secure_client_session::LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check()?;
        native.check_unlock_intent(child, intent, Some(&self.0))?;
        if native.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        self.check()
    }

    pub(super) fn new(binding: &Rc<Binding>) -> Self {
        Self(Rc::downgrade(binding))
    }

    pub(super) fn check(&self) -> Result<()> {
        let binding = self
            .0
            .upgrade()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        if binding.facade.has_changed().is_err() {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        binding.check()?;
        if binding.facade.has_changed().is_err() {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(())
    }
}

// Declaration order is intentional: destroy the native owner's entire future
// (including an unpolled session or in-flight command) BEFORE releasing its lease.
// The task itself owns this retention before its first poll. Aborting/dropping a
// controller, a startup future, or a detach waiter cannot release it early.
pub(super) struct RetainedTask<F> {
    owner: Pin<Box<F>>,
    profile: Option<Rc<Binding>>,
}
impl<F> RetainedTask<F> {
    pub(super) fn new(owner: F, profile: Option<Rc<Binding>>) -> Self {
        Self {
            owner: Box::pin(owner),
            profile,
        }
    }
}
impl<F: Future<Output = ()>> Future for RetainedTask<F> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this
            .profile
            .as_ref()
            .is_some_and(|profile| profile.check().is_err())
        {
            return Poll::Ready(());
        }
        this.owner.as_mut().poll(cx)
    }
}

// Retain the same exact selection through source startup, inhibitor cleanup and
// cancellation as well. Do NOT short-circuit source polling on registry loss:
// its existing revocation/quiescence path still owns inhibitor cleanup. Field
// order destroys the entire adapter future before relinquishing its lease copy.
pub(super) struct RetainedSourceTask<F> {
    source: Pin<Box<F>>,
    _profile: Option<Rc<Binding>>,
}
impl<F> RetainedSourceTask<F> {
    pub(super) fn new(source: F, profile: Option<Rc<Binding>>) -> Self {
        Self {
            source: Box::pin(source),
            _profile: profile,
        }
    }
}
impl<F: Future> Future for RetainedSourceTask<F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().source.as_mut().poll(cx)
    }
}

/// Evidence-only locked profile bound to one real native lifecycle task.
///
/// Consumes a real, unselected native-registry attachment. Only the fixed login1
/// source constructor is public: no source guard, observer, controller, configuration, key,
/// provider callback, command channel, unlock, create or worker attachment escapes.
/// This public facade deliberately cannot open custody or a database. The
/// separately opted-in endpoint coordinator has a private, fixed authenticated
/// selected-restoration join; it exports no controller or replacement operation.
/// Slot ordinals are trusted Rust inputs, NOT GUI-issued native authorization.
///
/// Owns its login1 guard; keep driving the `LocalSet`. Registry checks occur
/// on calls and owner polls, not through a continuous filesystem watcher. Drop
/// requests native cancellation and source stop; BOTH task futures retain the
/// exclusive lease until destruction, even if the `LocalSet` is undriven.
/// This is cooperative cleanup, not a real-time erasure or worker-cleanup proof.
///
/// ```compile_fail,E0599
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileLifecycleV1;
/// use wobbegong_secure_repository_linux::NativeRepositoryConfig;
/// async fn no_unlock(owner: &NativeProfileLifecycleV1, config: NativeRepositoryConfig) {
///     owner.unlock(config).await;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileLifecycleV1;
/// fn no_raw_controller(owner: &NativeProfileLifecycleV1) { let _ = &owner.controller; }
/// ```
///
/// ```compile_fail,E0616
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileLifecycleV1;
/// fn no_raw_source(owner: &NativeProfileLifecycleV1) { let _ = &owner.source; }
/// ```
pub struct NativeProfileLifecycleV1 {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    role: NativeProfileRoleV1,
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) authentication_host: super::credential_host::HostLink,
    // Closing the public facade retires observers even if a cleanup owner must
    // retain the actual controller/source tasks and selected lease afterward.
    views: Option<ProfileViews>,
    // Abort native work before dropping our own copy of the retained binding.
    controller: Option<NativeLifecycleControllerV1>,
    source: Option<NativeLogindGuardV1>,
    cleanup: Option<SelectedCleanup>,
    binding: Option<Rc<Binding>>,
    #[cfg(feature = "native-linux-core-profile-evidence")]
    retirement: Option<SelectedRegistration>,
    #[cfg(feature = "native-linux-core-profile-evidence")]
    released: bool,
}
impl Drop for NativeProfileLifecycleV1 {
    fn drop(&mut self) {
        drop(self.views.take());
        #[cfg(feature = "native-linux-core-profile-evidence")]
        if let Some(registration) = self.retirement.take() {
            if self.released {
                registration.finish();
            } else {
                registration.retire(Self {
                    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                    role: self.role,
                    #[cfg(all(
                        feature = "native-linux-authentication-host-evidence",
                        feature = "native-linux-contact-ceremony-prompt-evidence"
                    ))]
                    authentication_host: super::credential_host::HostLink::default(),
                    views: None,
                    controller: self.controller.take(),
                    source: self.source.take(),
                    cleanup: self.cleanup.take(),
                    binding: self.binding.take(),
                    retirement: None,
                    released: false,
                });
            }
        }
    }
}
impl Debug for NativeProfileLifecycleV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileLifecycleV1([redacted])")
    }
}
impl NativeProfileLifecycleV1 {
    #[cfg(test)]
    pub(super) fn fixture_native_abort_handle(&self) -> tokio::task::AbortHandle {
        self.controller
            .as_ref()
            .unwrap()
            .task
            .as_ref()
            .unwrap()
            .abort_handle()
    }

    #[cfg(test)]
    pub(super) fn start_fixture_in(
        local: &LocalSet,
        attachment: NativeProfileAttachmentV1,
        connection: zbus::Connection,
        expected_uid: u32,
    ) -> (
        Self,
        tokio::sync::oneshot::Receiver<std::result::Result<(), super::NativeLogindErrorV1>>,
    ) {
        let (owner, observer) = Self::prepare(
            local,
            Duration::from_secs(10),
            attachment,
            ProfileSlotV1::One,
        )
        .unwrap();
        Self::bind_fixture(local, owner, observer, connection, expected_uid)
    }

    #[cfg(test)]
    fn bind_fixture(
        local: &LocalSet,
        mut owner: Self,
        observer: NativeLifecycleObserverV1,
        connection: zbus::Connection,
        expected_uid: u32,
    ) -> (
        Self,
        tokio::sync::oneshot::Receiver<std::result::Result<(), super::NativeLogindErrorV1>>,
    ) {
        let binding = Rc::clone(owner.binding.as_ref().unwrap());
        let (controller, guard, started) = logind::fixture_tests::start_bound_fixture(
            local,
            connection,
            expected_uid,
            owner.controller.take().unwrap(),
            observer,
            Some(binding),
        );
        owner.controller = Some(controller);
        owner.source = Some(guard);
        (owner, started)
    }

    fn prepare(
        local: &LocalSet,
        idle_timeout: Duration,
        mut attachment: NativeProfileAttachmentV1,
        slot: ProfileSlotV1,
    ) -> Result<(Self, NativeLifecycleObserverV1)> {
        if idle_timeout.is_zero()
            || idle_timeout > MAX_IDLE_TIMEOUT
            || attachment.selection().map_err(registry_error)?.is_some()
        {
            return Err(NativeProfileLifecycleErrorV1::Configuration);
        }
        let selected = attachment.select(slot).map_err(registry_error)?;
        Self::prepare_reserved(
            local,
            idle_timeout,
            attachment,
            (selected, NativeProfileRoleV1::FirstDevice),
        )
    }

    fn prepare_reserved(
        local: &LocalSet,
        idle_timeout: Duration,
        attachment: NativeProfileAttachmentV1,
        (selected, role): (ProfileSelectionV1, NativeProfileRoleV1),
    ) -> Result<(Self, NativeLifecycleObserverV1)> {
        if idle_timeout.is_zero()
            || idle_timeout > MAX_IDLE_TIMEOUT
            || attachment.selection().map_err(registry_error)? != Some(selected)
        {
            return Err(NativeProfileLifecycleErrorV1::Configuration);
        }
        let session = role.session(selected.intent())?;
        let views = ProfileViews::new();
        let binding = Rc::new(Binding::new(attachment, selected, &views)?);
        binding.check()?;
        let (controller, observer) = NativeLifecycleControllerV1::start_owner(
            local,
            idle_timeout,
            session,
            Some(Rc::clone(&binding)),
        )
        .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        Ok((
            Self {
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                role,
                views: Some(views),
                #[cfg(all(
                    feature = "native-linux-authentication-host-evidence",
                    feature = "native-linux-contact-ceremony-prompt-evidence"
                ))]
                authentication_host: super::credential_host::HostLink::default(),
                controller: Some(controller),
                source: None,
                cleanup: None,
                binding: Some(binding),
                #[cfg(feature = "native-linux-core-profile-evidence")]
                retirement: None,
                #[cfg(feature = "native-linux-core-profile-evidence")]
                released: false,
            },
            observer,
        ))
    }

    /// Select a configured slot and bind its locked owner to fixed-system login1.
    /// The original 20-second startup bound includes registry preparation. An
    /// error consumes the supplied attachment and requests cleanup, never fallback.
    ///
    /// # Errors
    /// Refuses conflicting/unconfigured selections, invalid pins/timeouts and
    /// unsupported or unavailable native session/source/inhibitor observations.
    pub async fn start_logind_in(
        local: &LocalSet,
        idle_timeout: Duration,
        attachment: NativeProfileAttachmentV1,
        slot: ProfileSlotV1,
    ) -> Result<Self> {
        let deadline = Instant::now() + logind::STARTUP_LIMIT;
        let (owner, observer) = Self::prepare(local, idle_timeout, attachment, slot)?;
        Self::bind_source(local, owner, observer, deadline).await
    }

    #[cfg(feature = "native-linux-core-profile-evidence")]
    pub(super) async fn start_reserved_logind_in(
        local: &LocalSet,
        idle_timeout: Duration,
        attachment: NativeProfileAttachmentV1,
        selected: (ProfileSelectionV1, NativeProfileRoleV1),
        retirement: Option<SelectedRetirement>,
    ) -> Result<Self> {
        let deadline = Instant::now() + logind::STARTUP_LIMIT;
        let registration = retirement
            .as_ref()
            .map(SelectedRetirement::reserve)
            .transpose()?;
        let (mut owner, observer) =
            Self::prepare_reserved(local, idle_timeout, attachment, selected)?;
        owner.retirement = registration;
        Self::bind_source(local, owner, observer, deadline).await
    }

    #[cfg(all(test, feature = "native-linux-core-profile-evidence"))]
    pub(super) async fn start_reserved_fixture_in(
        local: &LocalSet,
        idle_timeout: Duration,
        attachment: NativeProfileAttachmentV1,
        selected: (ProfileSelectionV1, NativeProfileRoleV1),
        connection: zbus::Connection,
        expected_uid: u32,
        retirement: Option<SelectedRetirement>,
    ) -> Result<Self> {
        let deadline = Instant::now() + logind::STARTUP_LIMIT;
        let registration = retirement
            .as_ref()
            .map(SelectedRetirement::reserve)
            .transpose()?;
        let (mut owner, observer) =
            Self::prepare_reserved(local, idle_timeout, attachment, selected)?;
        owner.retirement = registration;
        let (owner, started) = Self::bind_fixture(local, owner, observer, connection, expected_uid);
        tokio::time::timeout_at(deadline, started)
            .await
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        owner.check()?;
        if Instant::now() >= deadline {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(owner)
    }

    async fn bind_source(
        local: &LocalSet,
        mut owner: Self,
        observer: NativeLifecycleObserverV1,
        deadline: Instant,
    ) -> Result<Self> {
        let controller = owner
            .controller
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        let retained = Rc::clone(
            owner
                .binding
                .as_ref()
                .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?,
        );
        let (guard, started) = NativeLifecycleControllerV1::begin_logind_binding(
            local,
            controller,
            observer,
            deadline,
            Some(retained),
        )
        .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        owner.source = Some(guard);
        tokio::time::timeout_at(deadline, started)
            .await
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        owner.check()?;
        if Instant::now() >= deadline {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(owner)
    }

    fn check(&self) -> Result<&Binding> {
        let controller = self
            .controller
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        let binding = self
            .binding
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        if binding.check().is_err()
            || self
                .source
                .as_ref()
                .is_some_and(|source| !source.task_is_live())
            || controller
                .task
                .as_ref()
                .is_none_or(tokio::task::JoinHandle::is_finished)
            || controller.status.has_changed().is_err()
            || controller.observations.has_changed().is_err()
            || controller.observations.borrow().value == NativeLifecycleObservationV1::SourceLost
        {
            if let Some(task) = &controller.task {
                task.abort();
            }
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(binding)
    }

    // Only the concrete endpoint coordinator may check the owned child against
    // this profile's actual co-owned source. No guard or permit is exported.
    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    pub(super) fn attachment_source(&mut self) -> Result<&mut NativeLogindGuardV1> {
        self.check()?;
        self.source
            .as_mut()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)
    }

    // Exact private selected owner, never just an equal ordinal/configuration.
    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    pub(super) fn check_unlock_intent(
        &self,
        child: &mut wobbegong_secure_client_session::LinuxClientAttachmentV1,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
        expected: Option<&std::rc::Weak<Binding>>,
    ) -> Result<std::rc::Weak<Binding>> {
        let binding = self.check().inspect_err(|_| {
            #[cfg(test)]
            eprintln!("native-unlock-source-before-refused");
        })?;
        let weak = Rc::downgrade(
            self.binding
                .as_ref()
                .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?,
        );
        if expected.is_some_and(|expected| !std::rc::Weak::ptr_eq(expected, &weak)) {
            #[cfg(test)]
            eprintln!("native-unlock-binding-refused");
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        child
            .check_owned_unlock_intent(intent, &binding.attachment)
            .map_err(|_| {
                #[cfg(test)]
                eprintln!("native-unlock-core-owner-refused");
                NativeProfileLifecycleErrorV1::Unavailable
            })?;
        self.check().inspect_err(|_| {
            #[cfg(test)]
            eprintln!("native-unlock-source-after-refused");
        })?;
        Ok(weak)
    }

    // Fixed internal operation under the coordinator's retained account check.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn begin_authenticated_unlock(
        &self,
        child: &mut wobbegong_secure_client_session::LinuxClientAttachmentV1,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
        deadline: std::time::Instant,
    ) -> Result<SelectedOpen> {
        self.check_unlock_intent(child, intent, None)?;
        if self.state() != FirstDeviceUnlockStateV1::Locked {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        let binding = self.check()?;
        let controller = self
            .controller
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        let operation: SelectedOpen = match self.role {
            NativeProfileRoleV1::FirstDevice => Box::pin({
                let opening = controller.unlock_selected(&binding.attachment, deadline);
                async move {
                    opening
                        .await
                        .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)
                }
            }),
            NativeProfileRoleV1::RecoveredDevice => Box::pin({
                let opening = controller.unlock_selected_recovered(&binding.attachment, deadline);
                async move {
                    opening
                        .await
                        .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)
                }
            }),
        };
        self.check()?;
        Ok(operation)
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn record_authenticated_unlock(
        &self,
        child: &mut wobbegong_secure_client_session::LinuxClientAttachmentV1,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
        desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_unlock_intent(child, intent, None)?;
        if self.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        let binding = self.check()?;
        child
            .record_owned_unlock_completion(intent, &binding.attachment, desktop)
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        self.check()?;
        Ok(())
    }

    // This witness is local completion bookkeeping, never native/output authority.
    // Retain the same explicit source/child/desktop checks around its later use.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn take_completed_unlock_scope(
        &self,
        child: &mut wobbegong_secure_client_session::LinuxClientAttachmentV1,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
        desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
    ) -> Result<Option<wobbegong_secure_client_session::CoreCompletedUnlockV1>> {
        self.check_unlock_intent(child, intent, None)?;
        if self.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        let binding = self.check()?;
        let scope = child
            .take_completed_unlock_scope(intent, &binding.attachment, desktop)
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        self.check()?;
        if self.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(scope)
    }

    // Retirement-only check: an expired/cancelled core intent cannot authorize
    // private work. Its original native identity must still be the exact owner
    // being retired, never a replacement with an equal profile ordinal.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn check_retiring_binding(
        &self,
        expected: &std::rc::Weak<Binding>,
        selection: ProfileSelectionV1,
    ) -> Result<()> {
        if !std::rc::Weak::ptr_eq(
            expected,
            &Rc::downgrade(
                self.binding
                    .as_ref()
                    .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?,
            ),
        ) || self.check()?.selected != selection
        {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(())
    }

    // Called only once the old selected-source membership query is retired.
    // Native acknowledgement is followed by full owned detach/source cleanup;
    // it alone cannot complete the encrypted core's profile handoff.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) async fn lock_for_retirement(&self) -> Result<()> {
        self.check()?;
        self.controller
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?
            .lock()
            .await
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)?;
        self.check()?;
        if self.state() != FirstDeviceUnlockStateV1::Locked {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        Ok(())
    }

    /// Rechecked slot and original explicit intent, never a native operation permit.
    /// # Errors
    /// Refuses a lost or changed registry, selection, source or owner.
    pub fn selection(&self) -> Result<ProfileSelectionV1> {
        Ok(self.check()?.selected)
    }

    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    pub(super) fn start_private_revocation_delivery(
        &self,
        local: &LocalSet,
        delivery: Rc<super::NativePrivateRevocationDeliveryV1>,
    ) -> Result<super::live_revocation::Driver> {
        if self.selection()?.slot() != delivery.slot
            || self.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        let controller = self
            .controller
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        super::live_revocation::Driver::start(local, controller, delivery)
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)
    }

    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    pub(super) fn start_private_revocation_reception(
        &self,
        local: &LocalSet,
        reception: Rc<super::NativePrivateRevocationReceptionV1>,
    ) -> Result<super::live_revocation::Driver> {
        if self.selection()?.slot() != reception.slot
            || self.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(NativeProfileLifecycleErrorV1::Unavailable);
        }
        let controller = self
            .controller
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?;
        super::live_revocation::Driver::start_receiving(local, controller, reception)
            .map_err(|_| NativeProfileLifecycleErrorV1::Unavailable)
    }

    /// Conservative content-free native projection. The explicit authenticated
    /// coordinator may open selected custody; this getter grants no authority.
    /// Failure requests cancellation without acknowledging its cleanup.
    #[must_use]
    pub fn state(&self) -> FirstDeviceUnlockStateV1 {
        if self.check().is_err() {
            return FirstDeviceUnlockStateV1::Unavailable;
        }
        self.controller.as_ref().map_or(
            FirstDeviceUnlockStateV1::Unavailable,
            NativeLifecycleControllerV1::state,
        )
    }

    fn begin_cleanup(&mut self) {
        drop(self.views.take());
        if self.cleanup.is_some() {
            return;
        }
        let deadline = Instant::now() + DETACH_LIMIT;
        let mut source = self.source.take();
        // Only existing private prepared-only tests omit a source. A public
        // lifecycle must carry its exact source handle, including on failure.
        #[cfg(test)]
        let source_result = source.is_none().then_some(true);
        #[cfg(not(test))]
        let source_result = None;
        let source_task = source
            .as_mut()
            .and_then(NativeLogindGuardV1::take_cleanup_task);
        let mut controller = self.controller.take();
        let controller_task = controller
            .as_mut()
            .and_then(|controller| controller.task.take());
        if let Some(task) = &controller_task {
            task.abort();
        }
        // Closing the facade channels must not wait for either worker join.
        drop(controller);
        drop(source);
        self.cleanup = Some(SelectedCleanup {
            deadline,
            controller: controller_task,
            source: source_task,
            controller_result: None,
            source_result,
            finished_at: None,
            confirmed_at: None,
        });
    }

    fn poll_cleanup_outcome(&mut self, cx: &mut Context<'_>) -> Poll<SelectedCleanupOutcome> {
        self.begin_cleanup();
        let cleanup = self
            .cleanup
            .as_mut()
            .expect("cleanup begins before observation");
        if !cleanup.poll(cx) {
            return Poll::Pending;
        }
        if cleanup.controller_result != Some(true) || cleanup.source_result != Some(true) {
            return Poll::Ready(SelectedCleanupOutcome::Failed);
        }
        let Some(binding) = &self.binding else {
            return Poll::Ready(SelectedCleanupOutcome::Failed);
        };
        if Rc::strong_count(binding) != 1 || binding.check().is_err() {
            return Poll::Ready(SelectedCleanupOutcome::Failed);
        }
        if !cleanup.timely_success() {
            return Poll::Ready(SelectedCleanupOutcome::Late);
        }
        if cleanup.confirmed_at.is_none() {
            let now = Instant::now();
            if now >= cleanup.deadline {
                return Poll::Ready(SelectedCleanupOutcome::Late);
            }
            cleanup.confirmed_at = Some(now);
        }
        Poll::Ready(SelectedCleanupOutcome::Joined)
    }

    /// Stop this selected owner and observe its two actual task joins, retaining
    /// the handles and their independent results in `self` across cancellation.
    /// Stop is synchronous, even when the returned future is never polled or its
    /// observation budget is invalid. Keep driving the owning `LocalSet`.
    ///
    /// Each observation is bounded separately; it never renews the first stop's
    /// five-second detach deadline. After an error, later observations may still
    /// join pending tasks, but late joins and worker failures cannot become
    /// successful cleanup. A previously observed timely success remains cached.
    /// The selected registry lease remains held until `detach` succeeds or this
    /// owner is dropped; cleanup does not restart work or release an attachment.
    /// This is not a child-process, all-worker or GUI `Quiesced` observation.
    ///
    /// # Errors
    /// Refuses zero or greater-than-60-second observation budgets, pending, late,
    /// failed or missing joins, and lost or still-shared registry ownership.
    pub fn wait_for_cleanup(
        &mut self,
        observation_budget: Duration,
    ) -> impl Future<Output = Result<()>> + '_ {
        self.begin_cleanup();
        let observed_from = Instant::now();
        async move {
            if observation_budget.is_zero() || observation_budget > Duration::from_secs(60) {
                return Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed);
            }
            let observation_deadline = observed_from + observation_budget;
            loop {
                // Register both task wakers, but also observe the bounded clock
                // when the LocalSet itself is not being driven.
                if let Poll::Ready(outcome) =
                    poll_fn(|cx| Poll::Ready(self.poll_cleanup_outcome(cx))).await
                {
                    return match outcome {
                        SelectedCleanupOutcome::Joined => Ok(()),
                        SelectedCleanupOutcome::Late | SelectedCleanupOutcome::Failed => {
                            Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
                        }
                    };
                }
                let now = Instant::now();
                if now >= observation_deadline {
                    return Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed);
                }
                tokio::time::sleep_until(observation_deadline.min(now + Duration::from_millis(5)))
                    .await;
            }
        }
    }

    /// Revoke the source, abort the native owner and recover the same, unselected
    /// attachment only after BOTH tasks have been joined and all retained copies
    /// are gone. Source cleanup must report success. The five-second budget
    /// starts on first poll, or at an earlier `wait_for_cleanup` call, and is
    /// never renewed. Cancellation or timeout consumes this owner; it returns
    /// no attachment or cleanup receipt. Retain the facade and borrow
    /// `wait_for_cleanup` when observations must survive cancellation.
    ///
    /// This confirms locked-only native task destruction and successful adapter/
    /// inhibitor cleanup. Child/process cleanup is separate. No GUI `Quiesced`
    /// result, store deletion, rollback, automatic switch or new slot is implied.
    /// # Errors
    /// Refuses overdue, panicked, still-retained or substituted ownership.
    pub async fn detach(mut self) -> Result<NativeProfileAttachmentV1> {
        // The borrowed observer owns no tasks. Consuming this facade remains a
        // convenience API; retain it and borrow wait_for_cleanup for resumption.
        // Its wait is also capped by the original deadline (not a renewed five
        // seconds when a caller previously requested cleanup).
        self.begin_cleanup();
        let deadline = self
            .cleanup
            .as_ref()
            .ok_or(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)?
            .deadline;
        let remaining = deadline.saturating_duration_since(Instant::now());
        self.wait_for_cleanup(remaining).await?;
        if Instant::now() >= deadline {
            return Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed);
        }
        let binding = Rc::try_unwrap(
            self.binding
                .take()
                .ok_or(NativeProfileLifecycleErrorV1::Unavailable)?,
        )
        .map_err(|_| NativeProfileLifecycleErrorV1::CleanupUnconfirmed)?;
        binding.check()?;
        let mut attachment = binding.attachment;
        attachment.deselect().map_err(registry_error)?;
        if attachment.selection().map_err(registry_error)?.is_some() || Instant::now() >= deadline {
            return Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed);
        }
        #[cfg(feature = "native-linux-core-profile-evidence")]
        {
            self.released = true;
        }
        Ok(attachment)
    }
}

#[cfg(test)]
#[path = "native_profile_lifecycle_tests.rs"]
pub(super) mod tests;

#[cfg(test)]
#[path = "native_profile_ack_restore_tests.rs"]
pub(super) mod ack_restore_tests;
