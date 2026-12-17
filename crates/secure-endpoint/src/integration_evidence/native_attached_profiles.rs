//! Private concrete profile work under the continuously owned child supervisor.
use super::{
    MAX_IDLE_TIMEOUT,
    core_profiles::{Detaching, NativeCoreProfilesV1, Pending, Selected, Source},
    logind::{AttachmentMonitor, NativeLogindErrorV1},
    profiles::NativeProfileLifecycleV1,
};
use std::{cell::Cell, future::poll_fn, rc::Rc, task::Poll, time::Duration};
use tokio::task::LocalSet;
use wobbegong_secure_client_session::{
    CoreProfileDetachWorkV1, CoreProfileSelectionWorkV1, LinuxClientAttachmentV1,
};
use wobbegong_secure_repository_linux::ProfileSlotV1;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;
pub(super) type RecoveryHandoff = Rc<Cell<Option<ProfileSlotV1>>>;

// Count actual dispatches, not an inferred completion. These observations are
// confined to joined test binaries and never change scheduling or admission.
#[cfg(all(
    test,
    feature = "native-linux-core-credential-composition-tests",
    feature = "native-linux-core-unlock-composition-evidence"
))]
thread_local! {
    static PROMPT_DISPATCHES: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) };
}
#[cfg(all(
    test,
    feature = "native-linux-core-credential-composition-tests",
    feature = "native-linux-core-unlock-composition-evidence"
))]
pub(super) fn fixture_prompt_dispatch_counts(reset: bool) -> (u32, u32) {
    PROMPT_DISPATCHES.with(|count| {
        if reset {
            count.replace((0, 0))
        } else {
            count.get()
        }
    })
}

// Test-binary-only event counts, not production readiness inputs or permits.
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
thread_local! {
    static COUNTS: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) };
    static DETACH_COUNTS: std::cell::Cell<(u32, u32)> = const { std::cell::Cell::new((0, 0)) };
    static RETIREMENT_WAIT_POLLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static MEMBERSHIP_QUERIES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn fixture_counts() -> (u32, u32) {
    COUNTS.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn reset_fixture_counts() {
    COUNTS.with(|count| count.set((0, 0)));
    DETACH_COUNTS.with(|count| count.set((0, 0)));
    RETIREMENT_WAIT_POLLS.with(|count| count.set(0));
    MEMBERSHIP_QUERIES.with(|count| count.set(0));
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn fixture_detach_counts() -> (u32, u32) {
    DETACH_COUNTS.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn record_retirement_wait() {
    RETIREMENT_WAIT_POLLS.with(|count| count.set(count.get().saturating_add(1).min(1024)));
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn fixture_retirement_waits() -> u32 {
    RETIREMENT_WAIT_POLLS.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn record_membership_query() {
    MEMBERSHIP_QUERIES.with(|count| count.set(count.get().saturating_add(1).min(1024)));
}
#[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
pub(super) fn fixture_membership_queries() -> u32 {
    MEMBERSHIP_QUERIES.with(std::cell::Cell::get)
}

// Its enclosing driver closes the actual attachment BEFORE dropping this state.
// No caller futures, observers, native state results or generic providers enter.
pub(super) struct AttachedProfiles<'a> {
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    private_revocation_driver: Option<super::live_revocation::Driver>,
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    private_revocation_delivery: Option<Rc<super::NativePrivateRevocationDeliveryV1>>,
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    private_revocation_reception_driver: Option<super::live_revocation::Driver>,
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    private_revocation_reception_join: Option<tokio::task::JoinHandle<()>>,
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    private_revocation_reception: Option<Rc<super::NativePrivateRevocationReceptionV1>>,
    observations: super::core_observations::Observations,
    native: Option<NativeProfileLifecycleV1>,
    monitor: Option<AttachmentMonitor>,
    operation: Option<Pending<'a>>,
    finishing: Option<CoreProfileSelectionWorkV1>,
    queued: Option<CoreProfileSelectionWorkV1>,
    queued_detach: Option<CoreProfileDetachWorkV1>,
    detaching: Option<Detaching<'a>>,
    detached: bool,
    recovery_slot: Option<ProfileSlotV1>,
    recovery_handoff: Option<RecoveryHandoff>,
    source: Source,
    local: &'a LocalSet,
    idle: Duration,
    retirement: Option<super::profiles::SelectedRetirement>,
    roles: super::profiles::ProfileRoles,
    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    contact_prompt: super::contact_supervision::ContactOwner,
    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    unlock: Option<super::unlock_context::BoundUnlockIntent>,
    #[cfg(all(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-prompt-evidence"
    ))]
    prompt: Option<super::unlock_prompt::PromptOwner>,
    #[cfg(all(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-prompt-evidence"
    ))]
    checked_unlock: Option<super::unlock_context::CheckedUnlock>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    unlock_desktop: Option<wobbegong_secure_client_session::TrustedDesktopWaylandV1>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    opening_unlock: Option<super::unlock_context::OpeningUnlock>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    unlocked: Option<super::unlock_context::BoundUnlockIntent>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    retiring_unlocked: Option<super::unlock_context::BoundUnlockIntent>,
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    credential_host: super::credential_host::HostOwner,
}

#[cfg(all(
    feature = "native-linux-core-unlock-context-evidence",
    feature = "native-linux-authentication-prompt-evidence"
))]
impl Drop for AttachedProfiles<'_> {
    fn drop(&mut self) {
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        {
            self.private_revocation_driver = None;
            if let Some(driver) = self.private_revocation_reception_driver.take() {
                self.private_revocation_reception_join = Some(driver.abort_for_join());
            }
            if let Some(join) = &self.private_revocation_reception_join {
                join.abort();
            }
        }
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        {
            // AttachmentDrive has already closed the actual core/child. Retire
            // the operation/ticket before transferring native cleanup ownership.
            self.opening_unlock = None;
            self.unlocked = None;
            self.retiring_unlocked = None;
        }
        #[cfg(all(
            feature = "native-linux-core-unlock-composition-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        self.contact_prompt.begin_cleanup();
        if let Some(prompt) = &self.prompt {
            prompt.begin_cleanup();
        }
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        self.credential_host.begin_cleanup();
    }
}
impl<'a> AttachedProfiles<'a> {
    // Cheap private scheduling predicate from the actual completion path, not
    // permission. Ordinary selected work must retain its established poll cost;
    // terminal driving still requires require_detached plus fresh core checks.
    pub(super) fn detach_completed(&self) -> bool {
        self.detached
    }

    pub(super) fn with_recovery_handoff(mut self, handoff: Option<RecoveryHandoff>) -> Self {
        self.recovery_handoff = handoff;
        self
    }

    // Called only after the exact renderer's terminal exit has been checked.
    pub(super) fn finish_recovery_handoff(&self) -> Result<()> {
        self.require_detached()?;
        if let Some(slot) = self.recovery_slot
            && self
                .recovery_handoff
                .as_ref()
                .ok_or(LOST)?
                .replace(Some(slot))
                .is_some()
        {
            return Err(LOST);
        }
        Ok(())
    }

    // The core's terminal state is checked separately on the same attachment.
    // Empty fields alone would also describe pristine startup, so require the
    // actual completed detach path as well. This never accepts a caller report.
    pub(super) fn require_detached(&self) -> Result<()> {
        #[cfg(all(
            feature = "native-linux-core-unlock-composition-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        if self.contact_prompt.has_job() {
            return Err(LOST);
        }
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        if self.credential_host.has_request() {
            return Err(LOST);
        }
        if !self.detached
            || !self.observations.is_empty()
            || self.native.is_some()
            || self.monitor.is_some()
            || self.operation.is_some()
            || self.finishing.is_some()
            || self.queued.is_some()
            || self.queued_detach.is_some()
            || self.detaching.is_some()
            || {
                #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                {
                    self.private_revocation_reception_driver.is_some()
                        || self.private_revocation_reception_join.is_some()
                }
                #[cfg(not(feature = "native-linux-live-private-revocation-evidence"))]
                {
                    false
                }
            }
            || {
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                {
                    self.opening_unlock.is_some()
                        || self.unlocked.is_some()
                        || self.retiring_unlocked.is_some()
                }
                #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
                {
                    false
                }
            }
            || {
                #[cfg(all(
                    feature = "native-linux-core-unlock-context-evidence",
                    feature = "native-linux-authentication-prompt-evidence"
                ))]
                {
                    self.checked_unlock.is_some()
                        || self
                            .prompt
                            .as_ref()
                            .is_some_and(super::unlock_prompt::PromptOwner::is_pending)
                }
                #[cfg(not(all(
                    feature = "native-linux-core-unlock-context-evidence",
                    feature = "native-linux-authentication-prompt-evidence"
                )))]
                {
                    false
                }
            }
            || {
                #[cfg(feature = "native-linux-core-unlock-context-evidence")]
                {
                    self.unlock.is_some()
                }
                #[cfg(not(feature = "native-linux-core-unlock-context-evidence"))]
                {
                    false
                }
            }
        {
            return Err(LOST);
        }
        Ok(())
    }

    pub(super) fn new(local: &'a LocalSet, idle: Duration, source: Source) -> Self {
        Self {
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            private_revocation_driver: None,
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            private_revocation_delivery: None,
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            private_revocation_reception_driver: None,
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            private_revocation_reception_join: None,
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            private_revocation_reception: None,
            observations: super::core_observations::Observations::new(),
            native: None,
            monitor: None,
            operation: None,
            finishing: None,
            queued: None,
            queued_detach: None,
            detaching: None,
            detached: false,
            recovery_slot: None,
            recovery_handoff: None,
            source,
            local,
            idle,
            retirement: None,
            roles: super::profiles::ProfileRoles::default(),
            #[cfg(all(
                feature = "native-linux-core-unlock-composition-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            contact_prompt: super::contact_supervision::ContactOwner::default(),
            #[cfg(feature = "native-linux-core-unlock-context-evidence")]
            unlock: None,
            #[cfg(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            ))]
            prompt: None,
            #[cfg(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            ))]
            checked_unlock: None,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            unlock_desktop: None,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            opening_unlock: None,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            unlocked: None,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            retiring_unlocked: None,
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-core-unlock-composition-evidence"
            ))]
            credential_host: super::credential_host::HostOwner::default(),
        }
    }

    pub(super) fn new_retained(
        local: &'a LocalSet,
        idle: Duration,
        source: Source,
        retirement: super::profiles::SelectedRetirement,
    ) -> Self {
        let mut profiles = Self::new(local, idle, source);
        profiles.retirement = Some(retirement);
        profiles
    }

    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn with_contact_prompt(
        mut self,
        owner: super::contact_supervision::ContactOwner,
    ) -> Self {
        self.contact_prompt = owner;
        self
    }

    pub(super) fn with_profile_roles(mut self, roles: super::profiles::ProfileRoles) -> Self {
        self.roles = roles;
        self
    }

    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    pub(super) fn with_private_revocation_delivery(
        mut self,
        delivery: Option<Rc<super::NativePrivateRevocationDeliveryV1>>,
    ) -> Self {
        self.private_revocation_delivery = delivery;
        self
    }

    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    pub(super) fn with_private_revocation_reception(
        mut self,
        reception: Option<Rc<super::NativePrivateRevocationReceptionV1>>,
    ) -> Self {
        self.private_revocation_reception = reception;
        self
    }

    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    fn abort_private_revocation_reception(&mut self) -> Result<()> {
        if let Some(driver) = self.private_revocation_reception_driver.take() {
            if self.private_revocation_reception_join.is_some() {
                return Err(LOST);
            }
            self.private_revocation_reception_join = Some(driver.abort_for_join());
        }
        Ok(())
    }

    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    async fn join_private_revocation_reception(&mut self) {
        if let Some(join) = self.private_revocation_reception_join.take() {
            let _ = join.await;
        }
    }

    #[cfg(all(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-prompt-evidence"
    ))]
    pub(super) fn with_prompt(mut self, prompt: super::unlock_prompt::PromptOwner) -> Self {
        self.prompt = Some(prompt);
        self
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn with_unlock_desktop(
        mut self,
        desktop: Option<wobbegong_secure_client_session::TrustedDesktopWaylandV1>,
    ) -> Self {
        self.unlock_desktop = desktop;
        self
    }

    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    pub(super) fn with_credential_host(mut self, host: super::credential_host::HostOwner) -> Self {
        self.credential_host = host;
        self
    }

    fn check_native(&mut self, attachment: &mut LinuxClientAttachmentV1) -> Result<()> {
        #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
        let _ = attachment;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if self.opening_unlock.is_some()
            || self.unlocked.is_some()
            || self.retiring_unlocked.is_some()
        {
            let native = self.native.as_ref().ok_or(LOST)?;
            native.selection().map_err(|_| LOST)?;
            let state = native.state();
            if state == super::FirstDeviceUnlockStateV1::Unlocked
                || (self.opening_unlock.is_some()
                    && state == super::FirstDeviceUnlockStateV1::Locked)
            {
                return Ok(());
            }
            // A canceled sender can close an in-flight owner operation while
            // the core retires the selected profile. That operation stripped
            // private authority before its first await, so cancellation can
            // leave a sticky fence. Only the exact retired binding may finish
            // cleanup in either terminal state.
            if matches!(
                state,
                super::FirstDeviceUnlockStateV1::Locked | super::FirstDeviceUnlockStateV1::Fenced
            ) && let Some(retiring) = &self.retiring_unlocked
                && attachment.profile_transition_pending().map_err(|_| LOST)?
            {
                self.observations.require_retired().map_err(|_| LOST)?;
                retiring.check_retiring(native, self.monitor.as_ref().ok_or(LOST)?)?;
                return Ok(());
            }
            return Err(LOST);
        }
        NativeCoreProfilesV1::check_native(self.native.as_ref()).map_err(|_| LOST)
    }

    // The outer source loop may observe a terminal owner epoch before its next
    // normal profile poll. Admit that epoch only for the exact canceled intent,
    // sealed transition and retired membership monitor checked below.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn check_retiring_terminal(
        &mut self,
        attachment: &mut LinuxClientAttachmentV1,
    ) -> Result<()> {
        if self.detached {
            if !attachment.is_profile_retiring().map_err(|_| LOST)? {
                return Err(LOST);
            }
            return self.require_detached();
        }
        if self.detaching.is_some() {
            if !attachment.is_profile_retiring().map_err(|_| LOST)? {
                return Err(LOST);
            }
            self.observations.require_retired().map_err(|_| LOST)?;
            if self.native.is_some()
                || self.monitor.is_some()
                || self.queued_detach.is_some()
                || self.retiring_unlocked.is_some()
            {
                return Err(LOST);
            }
            return Ok(());
        }
        if self.retiring_unlocked.is_none() {
            return Err(LOST);
        }
        self.check(attachment)?;
        if self.retiring_unlocked.is_none()
            || !self
                .monitor
                .as_ref()
                .is_some_and(AttachmentMonitor::is_retired)
        {
            return Err(LOST);
        }
        Ok(())
    }

    async fn advance_observations(&mut self) -> Result<()> {
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        {
            // The actual owner can finish while its result is still buffered.
            // No unlocked projection escapes until the complete join consumes it.
            if self.opening_unlock.is_some() {
                return Ok(());
            }
            if self.retiring_unlocked.is_some() {
                return self.observations.require_retired().map_err(|_| LOST);
            }
            if let Some(unlocked) = &self.unlocked {
                return self
                    .observations
                    .advance_unlocked(self.native.as_ref(), unlocked.completed_intent())
                    .await
                    .map_err(|_| LOST);
            }
        }
        self.observations
            .advance(self.native.as_ref())
            .await
            .map_err(|_| LOST)
    }

    // Called around EVERY protocol step, including the renderer-startup poll.
    // Initial selected-source membership must finish before queuing success;
    // later checks preserve that same revision/epoch, with bounded refreshes.
    #[allow(clippy::too_many_lines)] // Keep source, request and live custody fences in their original order.
    pub(super) fn check(&mut self, attachment: &mut LinuxClientAttachmentV1) -> Result<()> {
        if self.idle.is_zero() || self.idle > MAX_IDLE_TIMEOUT {
            return Err(LOST);
        }
        self.check_native(attachment)?;
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        self.credential_host.check(attachment)?;
        if let Some(work) = &self.finishing {
            work.check_current().map_err(|_| LOST)?;
        }
        if let Some(work) = &self.queued {
            work.check_current().map_err(|_| LOST)?;
        }
        if let Some(work) = &self.queued_detach {
            work.check_current().map_err(|_| LOST)?;
        }
        match (&mut self.native, &mut self.monitor) {
            (Some(native), Some(monitor)) => {
                let admitted = native
                    .attachment_source()
                    .map_err(|_| LOST)?
                    .poll_attachment_monitor(attachment, monitor)?;
                if admitted && let Some(work) = self.finishing.take() {
                    work.check_current().map_err(|_| LOST)?;
                    work.complete_selected().map_err(|_| LOST)?;
                    #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
                    COUNTS.with(|count| {
                        let (done, drain) = count.get();
                        count.set((done.saturating_add(1).min(8), drain));
                    });
                }
            }
            (None, None) if self.finishing.is_none() => (),
            _ => return Err(LOST),
        }
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        if let Some(unlock) = &self.unlock
            && !unlock.check(
                attachment,
                self.native.as_ref().ok_or(LOST)?,
                self.monitor.as_ref().ok_or(LOST)?,
            )?
        {
            #[cfg(feature = "native-linux-authentication-prompt-evidence")]
            if let Some(prompt) = &self.prompt {
                unlock.retire_prompt(prompt);
            }
            self.unlock = None;
        }
        #[cfg(all(
            feature = "native-linux-core-unlock-context-evidence",
            feature = "native-linux-authentication-prompt-evidence"
        ))]
        {
            if self.unlock.is_some() && self.checked_unlock.is_some() {
                return Err(LOST);
            }
            if let Some(checked) = &mut self.checked_unlock
                && !checked.check(
                    attachment,
                    self.native.as_ref().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                )?
            {
                self.checked_unlock = None;
            }
            if let Some(prompt) = &self.prompt {
                prompt.poll_if_retiring()?;
            }
        }
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        {
            if [
                self.unlock.is_some(),
                self.checked_unlock.is_some(),
                self.opening_unlock.is_some(),
                self.unlocked.is_some(),
                self.retiring_unlocked.is_some(),
            ]
            .into_iter()
            .filter(|present| *present)
            .count()
                > 1
            {
                return Err(LOST);
            }
            if let Some(opening) = &mut self.opening_unlock {
                attachment
                    .check_unlock_desktop(self.unlock_desktop.as_ref().ok_or(LOST)?)
                    .map_err(|_| LOST)?;
                opening.check(
                    attachment,
                    self.native.as_ref().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                )?;
            }
            if let Some(unlocked) = &mut self.unlocked {
                attachment
                    .check_unlock_desktop(self.unlock_desktop.as_ref().ok_or(LOST)?)
                    .map_err(|_| LOST)?;
                if !unlocked.check_completed(
                    attachment,
                    self.native.as_ref().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                    self.unlock_desktop.as_ref().ok_or(LOST)?,
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    &self.contact_prompt,
                )? {
                    // Cancellation permits only retiring the already-bound
                    // owner while an actual core transition is pending. It is
                    // never continued unlock/private-output authorization.
                    if !attachment.profile_transition_pending().map_err(|_| LOST)? {
                        return Err(LOST);
                    }
                    self.observations.require_retired().map_err(|_| LOST)?;
                    self.retiring_unlocked = self.unlocked.take();
                    let native = self.native.as_mut().ok_or(LOST)?;
                    let monitor = self.monitor.as_mut().ok_or(LOST)?;
                    monitor.retire();
                    self.retiring_unlocked
                        .as_ref()
                        .ok_or(LOST)?
                        .check_retiring(native, monitor)?;
                    native
                        .attachment_source()
                        .map_err(|_| LOST)?
                        .cancel_retiring_unlock_query(attachment, monitor)
                        .map_err(|_| LOST)?;
                    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                    {
                        self.private_revocation_driver = None;
                        self.abort_private_revocation_reception()?;
                    }
                }
            }
            if let Some(retiring) = &self.retiring_unlocked {
                if !attachment.profile_transition_pending().map_err(|_| LOST)? {
                    return Err(LOST);
                }
                retiring.check_retiring(
                    self.native.as_ref().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                )?;
            }
        }
        self.check_native(attachment)
    }

    #[cfg(all(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-prompt-evidence"
    ))]
    fn advance_unlock_prompt(&mut self, attachment: &mut LinuxClientAttachmentV1) -> Result<()> {
        #[cfg(all(
            test,
            feature = "native-linux-core-credential-composition-tests",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        PROMPT_DISPATCHES.with(|count| {
            let (working, empty) = count.get();
            count.set(if self.unlock.is_some() || self.checked_unlock.is_some() {
                (working.saturating_add(1).min(1024), empty)
            } else {
                (working, empty.saturating_add(1).min(1024))
            });
        });
        self.check(attachment)?;
        // Keep the typed observation across one real driver turn. Every poll
        // still validates its owned request, profile/source and original clock.
        // A test-only pause can delay consumption, never skip those checks.
        if self.checked_unlock.is_some() {
            #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
            if super::unlock_context::fixture_consumption_held() {
                return self.check(attachment);
            }
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(desktop) = &self.unlock_desktop {
                attachment.check_unlock_desktop(desktop).map_err(|_| LOST)?;
                self.opening_unlock = Some(self.checked_unlock.take().ok_or(LOST)?.open(
                    attachment,
                    self.native.as_ref().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                )?);
                return self.check(attachment);
            }
            self.checked_unlock.take().ok_or(LOST)?.refuse(
                attachment,
                self.native.as_ref().ok_or(LOST)?,
                self.monitor.as_ref().ok_or(LOST)?,
            )?;
        } else if let (Some(unlock), Some(prompt)) = (&mut self.unlock, &self.prompt) {
            match unlock.advance_prompt(
                prompt,
                attachment,
                self.native.as_ref().ok_or(LOST)?,
                self.monitor.as_ref().ok_or(LOST)?,
            )? {
                super::unlock_context::PromptAdvance::Pending => (),
                super::unlock_context::PromptAdvance::Spent => {
                    prompt.begin_cleanup();
                    self.unlock.take().ok_or(LOST)?.refuse()?;
                }
                super::unlock_context::PromptAdvance::Checked(receipt) => {
                    self.checked_unlock = Some(self.unlock.take().ok_or(LOST)?.bind_check(
                        receipt,
                        attachment,
                        self.native.as_ref().ok_or(LOST)?,
                        self.monitor.as_ref().ok_or(LOST)?,
                    )?);
                    prompt.retire_checked()?;
                }
            }
        }
        self.check(attachment)
    }

    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    // Only the joined variant awaits custody/observation work. Keep one shared,
    // poll-driven path when that feature is absent; do not add a synthetic yield.
    #[cfg_attr(
        not(feature = "native-linux-core-unlock-composition-evidence"),
        allow(unknown_lints, clippy::unused_async, clippy::unused_async_trait_impl)
    )]
    async fn advance_unlock(
        &mut self,
        attachment: &mut LinuxClientAttachmentV1,
        pending: bool,
    ) -> Result<()> {
        if pending && attachment.has_pending_unlock_intent().map_err(|_| LOST)? {
            if self.unlock.is_some()
                || {
                    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                    {
                        self.opening_unlock.is_some()
                            || self.unlocked.is_some()
                            || self.retiring_unlocked.is_some()
                    }
                    #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
                    {
                        false
                    }
                }
                || {
                    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
                    {
                        self.checked_unlock.is_some()
                    }
                    #[cfg(not(feature = "native-linux-authentication-prompt-evidence"))]
                    {
                        false
                    }
                }
                || self.operation.is_some()
                || self.finishing.is_some()
                || self.queued.is_some()
                || self.queued_detach.is_some()
                || self.detaching.is_some()
                || self.detached
            {
                return Err(LOST);
            }
            let intent = attachment
                .take_unlock_intent()
                .map_err(|_| LOST)?
                .ok_or(LOST)?;
            self.unlock = Some(super::unlock_context::BoundUnlockIntent::capture(
                intent,
                attachment,
                self.native.as_ref().ok_or(LOST)?,
                self.monitor.as_ref().ok_or(LOST)?,
            )?);
            self.check(attachment)?;
        }
        #[cfg(feature = "native-linux-authentication-prompt-evidence")]
        if self.unlock.is_some() || self.checked_unlock.is_some() {
            // Only this phase's actual retained work needs its additional
            // before/after checks. The enclosing advance still checks all live
            // ownership and drives prompt retirement; opening/unlocked work has
            // its own unchanged checks. This hint grants no work or authority.
            self.advance_unlock_prompt(attachment)?;
        }
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if let Some(opening) = &mut self.opening_unlock
            && opening
                .poll(
                    attachment,
                    self.native.as_ref().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                )
                .await?
        {
            self.unlocked = Some(self.opening_unlock.take().ok_or(LOST)?.complete(
                attachment,
                self.native.as_ref().ok_or(LOST)?,
                self.monitor.as_ref().ok_or(LOST)?,
                self.unlock_desktop.as_ref().ok_or(LOST)?,
            )?);
            // Consume native observation changes before the core creates
            // the Unlock snapshot, so its own invalidation cannot stale it.
            self.advance_observations().await?;
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            if let Some(delivery) = self.private_revocation_delivery.clone() {
                self.check(attachment)?;
                let native = self.native.as_ref().ok_or(LOST)?;
                if self.unlocked.is_some()
                    && native.selection().map_err(|_| LOST)?.slot() == delivery.slot
                {
                    self.private_revocation_driver = Some(
                        native
                            .start_private_revocation_delivery(self.local, delivery)
                            .map_err(|_| LOST)?,
                    );
                }
            }
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            if let Some(reception) = self.private_revocation_reception.clone() {
                self.check(attachment)?;
                let native = self.native.as_ref().ok_or(LOST)?;
                if self.unlocked.is_some()
                    && native.selection().map_err(|_| LOST)?.slot() == reception.slot
                {
                    self.private_revocation_reception_driver = Some(
                        native
                            .start_private_revocation_reception(self.local, reception)
                            .map_err(|_| LOST)?,
                    );
                }
            }
        }
        Ok(())
    }

    // At most one poll of real native work per advance. The explicit opening
    // path also requests a five-ms scheduling turn, then rechecks its original
    // scope/deadlines. It never awaits the entire opening across protocol fences.
    #[allow(clippy::too_many_lines)] // Keep retained ownership transitions next to their admission/cleanup checks.
    pub(super) async fn advance(&mut self, attachment: &mut LinuxClientAttachmentV1) -> Result<()> {
        self.check(attachment)?;
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        self.join_private_revocation_reception().await;
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        if !self.credential_host.check(attachment)? {
            // Protocol startup may progress while pairing. Native selection and
            // custody never start from a cached caller-supplied ready value.
            return Ok(());
        }
        self.advance_observations().await?;
        self.check(attachment)?;
        let pending = attachment.has_pending_profile_handoff().map_err(|_| LOST)?;
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        self.advance_unlock(attachment, pending).await?;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if let Some(unlocked) = &mut self.unlocked {
            unlocked
                .advance_contents(
                    attachment,
                    self.native.as_mut().ok_or(LOST)?,
                    self.monitor.as_ref().ok_or(LOST)?,
                    self.unlock_desktop.as_ref().ok_or(LOST)?,
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    &self.contact_prompt,
                )
                .await?;
        }
        while pending
            && let Some(sink) = attachment.take_lifecycle_observation().map_err(|_| LOST)?
        {
            // The core admits this only after complete_selected, which follows
            // actual selected-source child membership in check(), never before.
            if self.finishing.is_some() || self.queued.is_some() || self.queued_detach.is_some() {
                return Err(LOST);
            }
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(unlocked) = &self.unlocked {
                self.observations
                    .install_unlocked(
                        sink,
                        self.native.as_ref().ok_or(LOST)?,
                        unlocked.completed_intent(),
                    )
                    .map_err(|_| LOST)?;
                continue;
            }
            self.observations
                .install(sink, self.native.as_ref().ok_or(LOST)?)
                .map_err(|_| LOST)?;
        }
        if pending && let Some(work) = attachment.take_profile_selection().map_err(|_| LOST)? {
            // A bumped terminal owner epoch is a cleanup path for the old
            // selection. Only the original admitted Lock command may reselect
            // that same slot; a new SelectProfile command must fail closed.
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(native) = self.native.as_ref()
                && self.retiring_unlocked.is_some()
                && matches!(
                    native.state(),
                    super::FirstDeviceUnlockStateV1::Locked
                        | super::FirstDeviceUnlockStateV1::Fenced
                )
                && (!work.lock_requested().map_err(|_| LOST)?
                    || work.slot() != native.selection().map_err(|_| LOST)?.slot())
            {
                return Err(LOST);
            }
            if self.operation.is_some()
                || self.finishing.is_some()
                || self.queued.is_some()
                || self.queued_detach.is_some()
                || self.detaching.is_some()
            {
                return Err(LOST);
            }
            self.queued = Some(work);
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            self.abort_private_revocation_reception()?;
            if let Some(monitor) = &mut self.monitor {
                monitor.retire();
                #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
                if !monitor.is_retired() {
                    COUNTS.with(|count| {
                        let (done, drain) = count.get();
                        count.set((done, drain.saturating_add(1).min(8)));
                    });
                }
            }
        }
        // The hint skips only empty getters. Retained selection/detach work,
        // observation refresh and all native/lifetime checks still advance.
        self.advance_detach(attachment, pending).await?;
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        self.join_private_revocation_reception().await;
        if self.queued.is_some()
            && self
                .monitor
                .as_ref()
                .is_none_or(AttachmentMonitor::is_retired)
        {
            let work = self.queued.take().ok_or(LOST)?;
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            self.join_private_revocation_reception().await;
            self.observations.require_retired().map_err(|_| LOST)?;
            self.monitor = None;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            {
                self.retiring_unlocked = None;
            }
            self.operation = Some(Box::pin(NativeCoreProfilesV1::select_retained(
                work,
                self.native.take(),
                self.source.clone(),
                self.local,
                self.idle,
                self.retirement.clone(),
                self.roles,
            )));
        }
        let ready = poll_fn(|cx| {
            Poll::Ready(match self.operation.as_mut() {
                Some(operation) => match operation.as_mut().poll(cx) {
                    Poll::Ready(result) => Some(result),
                    Poll::Pending => None,
                },
                None => None,
            })
        })
        .await;
        if let Some(result) = ready {
            drop(self.operation.take().ok_or(LOST)?);
            let (work, selected) = result.map_err(|_| LOST)?;
            match selected {
                Selected::Owner(owner) => {
                    // Retain real cleanup ownership BEFORE any fallible check.
                    // A local owner would unwind before the enclosing driver's
                    // core-first cancellation fence on source-admission failure.
                    self.native = Some(owner);
                    #[cfg(all(
                        feature = "native-linux-authentication-host-evidence",
                        feature = "native-linux-contact-ceremony-prompt-evidence"
                    ))]
                    {
                        self.native.as_mut().ok_or(LOST)?.authentication_host =
                            self.credential_host.link();
                    }
                    self.finishing = Some(work);
                    self.finishing
                        .as_ref()
                        .ok_or(LOST)?
                        .check_current()
                        .map_err(|_| LOST)?;
                    self.monitor = Some(
                        self.native
                            .as_mut()
                            .ok_or(LOST)?
                            .attachment_source()
                            .map_err(|_| LOST)?
                            .begin_attachment_monitor(attachment)?,
                    );
                }
                Selected::Busy(owner) => work.return_busy(owner).map_err(|_| LOST)?,
            }
        }
        self.check(attachment)
    }

    // Called only inside the same source/child/core-fenced advance step. Retiring
    // a selected-source monitor must finish before its native owner is consumed.
    async fn advance_detach(
        &mut self,
        attachment: &mut LinuxClientAttachmentV1,
        pending: bool,
    ) -> Result<()> {
        if pending && let Some(work) = attachment.take_profile_detach().map_err(|_| LOST)? {
            if self.operation.is_some()
                || self.finishing.is_some()
                || self.queued.is_some()
                || self.queued_detach.is_some()
                || self.detaching.is_some()
            {
                return Err(LOST);
            }
            if work.recovery_requested().map_err(|_| LOST)? {
                #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
                return Err(LOST);
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                {
                    if self.recovery_handoff.is_none() || self.recovery_slot.is_some() {
                        return Err(LOST);
                    }
                    let native = self.native.as_ref().ok_or(LOST)?;
                    self.retiring_unlocked
                        .as_ref()
                        .ok_or(LOST)?
                        .check_retiring(native, self.monitor.as_ref().ok_or(LOST)?)?;
                    if native.state() != super::FirstDeviceUnlockStateV1::Unlocked {
                        return Err(LOST);
                    }
                    let selection = native.selection().map_err(|_| LOST)?;
                    self.recovery_slot = Some(selection.slot());
                }
            }
            self.queued_detach = Some(work);
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            self.abort_private_revocation_reception()?;
            if let Some(monitor) = &mut self.monitor {
                monitor.retire();
                #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
                if !monitor.is_retired() {
                    DETACH_COUNTS.with(|count| count.set((1, count.get().1)));
                }
            }
        }
        if self.queued_detach.is_some()
            && self
                .monitor
                .as_ref()
                .is_none_or(AttachmentMonitor::is_retired)
        {
            let work = self.queued_detach.take().ok_or(LOST)?;
            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
            self.join_private_revocation_reception().await;
            self.observations.require_retired().map_err(|_| LOST)?;
            self.monitor = None;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            {
                self.retiring_unlocked = None;
            }
            self.detaching = Some(Box::pin(NativeCoreProfilesV1::detach(
                work,
                self.native.take(),
            )));
        }
        let detached = poll_fn(|cx| {
            Poll::Ready(match self.detaching.as_mut() {
                Some(operation) => match operation.as_mut().poll(cx) {
                    Poll::Ready(result) => Some(result),
                    Poll::Pending => None,
                },
                None => None,
            })
        })
        .await;
        if let Some(result) = detached {
            drop(self.detaching.take().ok_or(LOST)?);
            let (work, owner) = result.map_err(|_| LOST)?;
            work.complete_detached(owner).map_err(|_| LOST)?;
            self.detached = true;
            #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
            DETACH_COUNTS.with(|count| count.set((count.get().0, 1)));
        }
        Ok(())
    }
}
