//! Exact retained ceremony plus its separately admitted prompt, not a contact pin.
use super::{LOST, NativeProfileContactCeremonyV1, NativeProfileLifecycleV1, Result};
use crate::integration_evidence::native_contact_prompt::invite_time::ContactTime;
use crate::integration_evidence::{
    NativeContactComparisonCheckV1, NativeContactPromptProcessV1,
    NativeContactPromptProgressV1 as Progress,
};
use std::{fmt, mem, time::Instant};
use wobbegong_secure_client_session::{
    ClientChildStopV1, CoreContactPromptBackingV1, CoreUnlockIntentV1, LinuxClientAttachmentV1,
    LinuxClientExecutableV1, TrustedDesktopWaylandV1,
};

#[path = "native_profile_contact_commit.rs"]
pub(super) mod commit;
pub use commit::{
    NativeProfileConversationReadV1, NativeProfileConversationV1, NativeProfileSelectedDraftReadV1,
    NativeProfileSelectedDraftV1, NativeProfileSelectedMessagePageV1,
    NativeProfileSelectedMessageReadV1,
};
#[path = "native_profile_contact_retirement.rs"]
mod retirement;

// Fixed external job slot and allocation metadata, retained in both phases.
const SUPERVISION_BACKING: usize = 1024;

/// The exact one-use native ceremony and admitted prompt owned together.
///
/// No comparison/result/provider can be substituted and no observation is exported
/// as contact trust. Original core/native/actual renderer/desktop checks bracket
/// every active public operation and retained result use. A successful prompt
/// still requires once-only current history/store CAS. Fresh signed-invite expiry
/// is checked against the native Linux time policy at every active edge.
/// Fixed native mutation consumes its original receipt once; successful core
/// terminal/contact-reference publication uses the fixed guarded outcome join.
///
/// On any failure retain this owner through checked child cleanup AND original
/// preview retirement. Refusal preserves charged data until actual destruction.
/// Drop requests bounded cleanup, revokes retained data, and proves no reaping.
/// It is not protection against a compromised OS, desktop or trusted prompt binary.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileContactPromptV1;
/// fn duplicate(value: NativeProfileContactPromptV1) { let _ = value.clone(); }
/// ```
pub struct NativeProfileContactPromptV1 {
    // Field order retains native data/backing through the child's Drop cleanup.
    process: Option<NativeContactPromptProcessV1>,
    commit: Option<commit::Commit>,
    observation: Option<NativeContactComparisonCheckV1>,
    time: Option<ContactTime>,
    ceremony: NativeProfileContactCeremonyV1,
    backing: Option<CoreContactPromptBackingV1>,
    scope: [u8; 32],
    deadline: Instant,
    started: bool,
    failed: bool,
}

impl NativeProfileContactCeremonyV1 {
    /// Move the same ceremony into one precharged prompt owner, before spawning.
    /// # Errors
    /// Wrong original child/native/unlock/desktop, original expiry, repeated
    /// reservation, exhausted existing backing or entropy/accounting failure.
    pub fn prepare_prompt(
        self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileContactPromptV1> {
        self.check_child(child, native, intent, desktop)?;
        let mut owner = NativeProfileContactPromptV1::prepare_native(self, native, intent)?;
        owner.check_child(child, native, intent, desktop)?;
        Ok(owner)
    }
}

impl NativeProfileContactPromptV1 {
    pub(in super::super) fn prepare_native(
        mut ceremony: NativeProfileContactCeremonyV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<Self> {
        let c = ceremony.ceremony.as_mut().ok_or(LOST)?;
        c.check(native, intent)?;
        let backing = c.work.reserve_prompt_backing().map_err(|_| LOST)?;
        let bytes = mem::size_of::<Self>()
            .checked_add(NativeContactPromptProcessV1::application_backing_bound())
            .and_then(|n| n.checked_sub(mem::size_of::<NativeContactPromptProcessV1>()))
            // Fixed supervisor slot, reference-count allocation and job metadata.
            // The existing prompt allowance is unchanged.
            .and_then(|n| n.checked_add(SUPERVISION_BACKING))
            .ok_or(LOST)?;
        if bytes > backing.backing_limit() {
            return Err(LOST);
        }
        // Sample before reading the remaining core allowance; never restart its age.
        let before = Instant::now();
        let deadline = before
            .checked_add(c.work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?
            .min(c.retained.scope.read.deadline.into_std());
        let time = ContactTime::new(deadline).map_err(|_| LOST)?;
        let mut scope = [0; 32];
        getrandom::fill(&mut scope).map_err(|_| LOST)?;
        if scope == [0; 32] || Instant::now() >= deadline {
            return Err(LOST);
        }
        c.check(native, intent)?;
        backing.check_request(&c.work).map_err(|_| LOST)?;
        let mut owner = Self {
            process: None,
            commit: None,
            observation: None,
            ceremony,
            backing: Some(backing),
            time: Some(time),
            scope,
            deadline,
            started: false,
            failed: false,
        };
        owner.check_native(native, intent)?;
        Ok(owner)
    }

    fn check_lifetime(&self) -> Result<()> {
        if self.failed {
            #[cfg(test)]
            eprintln!("native-contact-owner-failed");
            return Err(LOST);
        }
        if Instant::now() >= self.deadline {
            #[cfg(test)]
            eprintln!("native-contact-owner-expired");
            return Err(LOST);
        }
        Ok(())
    }

    fn check_native(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check_lifetime()?;
        if let Some(commit) = &self.commit {
            return commit.check_native(native, intent);
        }
        let c = self.ceremony.ceremony.as_ref().ok_or(LOST)?;
        c.retained.check_confirmation(&c.work, native, intent)?;
        self.backing
            .as_ref()
            .ok_or(LOST)?
            .check_request(&c.work)
            .map_err(|_| LOST)?;
        self.time
            .as_mut()
            .ok_or(LOST)?
            .check_candidate(
                c.retained.data.candidate(),
                c.retained.scope.context.direction,
            )
            .map_err(|_| LOST)?;
        if let Some(observation) = &mut self.observation {
            observation
                .check_comparison(
                    &c.retained.data,
                    self.scope,
                    c.retained.scope.context.direction,
                )
                .map_err(|_| LOST)?;
            c.retained.check_confirmation(&c.work, native, intent)?;
            self.backing
                .as_ref()
                .ok_or(LOST)?
                .check_request(&c.work)
                .map_err(|_| LOST)?;
            self.time
                .as_mut()
                .ok_or(LOST)?
                .check_candidate(
                    c.retained.data.candidate(),
                    c.retained.scope.context.direction,
                )
                .map_err(|_| LOST)?;
        }
        Ok(())
    }
    fn check_child(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if let Some(commit) = &self.commit {
            self.check_lifetime()?;
            // This child check already brackets attachment validation with the
            // same commit-native checks. Preserve the prompt's own lifetime gate.
            return commit.check_child(child, native, intent, desktop);
        }
        self.check_native(native, intent)?;
        let c = self.ceremony.ceremony.as_ref().ok_or(LOST)?;
        c.retained
            .scope
            .check_confirmation_attachment(child, native, intent, desktop)?;
        self.check_native(native, intent)
    }
    fn run<T>(
        &mut self,
        mut check: impl FnMut(&mut Self) -> Result<()>,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        check(guard.owner)?;
        let value = action(guard.owner)?;
        check(guard.owner)?;
        guard.armed = false;
        Ok(value)
    }
    fn start_inner(
        &mut self,
        prompt: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.started {
            return Err(LOST);
        }
        self.started = true;
        let c = self.ceremony.ceremony.as_ref().ok_or(LOST)?;
        let process = NativeContactPromptProcessV1::spawn_authorized(
            prompt,
            desktop,
            &c.retained.data,
            self.scope,
            c.retained.scope.context.direction,
            self.deadline,
        )
        .map_err(|_| LOST)?;
        // No fallible work between spawn and retaining the actual child owner.
        self.process = Some(process);
        Ok(())
    }
    /// Start one independently admitted executable on the original trusted desktop.
    /// Any error, including the post-spawn native fence, leaves cleanup owned here.
    /// # Errors
    /// Reuse, exhausted clocks, wrong/lost original owners, child or OS refusal.
    pub fn start(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prompt: LinuxClientExecutableV1,
    ) -> Result<()> {
        self.run(
            |owner| owner.check_child(child, native, intent, desktop),
            |owner| owner.start_inner(prompt, desktop),
        )
    }
    fn advance(&mut self) -> Result<Progress> {
        if self.observation.is_some() || self.commit.is_some() {
            return Ok(Progress::Reaped);
        }
        let process = self.process.as_mut().ok_or(LOST)?;
        let progress = process.poll_once().map_err(|_| LOST)?;
        if progress == Progress::Reaped {
            self.observation = Some(process.take_check().map_err(|_| LOST)?.ok_or(LOST)?);
        }
        Ok(progress)
    }
    /// Drive and retain the exact result under original request/native fences.
    /// Reaped is an observation, not a committed/verified contact or a success view.
    /// No retained receipt, raw candidate or replacement success setter is exported.
    /// # Errors
    /// Native/core/renderer/desktop loss, original expiry, prompt refusal or bad exchange.
    pub fn poll_once(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Progress> {
        self.run(
            |owner| owner.check_child(child, native, intent, desktop),
            Self::advance,
        )
    }
    /// Refuse while retaining original data, backing and child cleanup. An
    /// attempted native dispatch preserves `Indeterminate` instead of `NotApplied`.
    /// Native lifetime loss independently revokes the existing output restrictions.
    pub fn cancel(&mut self) {
        self.failed = true;
        self.observation = None;
        if let Some(process) = &mut self.process {
            process.cancel();
        }
        if let Some(commit) = &mut self.commit {
            commit.cancel();
        }
        let _ = self.ceremony.refuse_unavailable();
    }
    /// Observe original preview retirement; this never approves native/result use.
    /// False may precede an active confirmation/commit; it is not job completion.
    /// After refusal, keep this owner until core retirement and child cleanup.
    /// # Errors
    /// Abandoned/lost original core or source; enclosing core closure is required.
    pub fn is_core_current(&self) -> Result<bool> {
        if let Some(commit) = &self.commit {
            return commit.is_core_current();
        }
        self.ceremony.is_core_current()
    }
    /// Nonblocking cleanup after refusal, independent of expired operation clocks.
    /// First Boolean is true only for no spawned child or observed actual reaping;
    /// second reports the existing two-second child-cleanup overrun.
    /// # Errors
    /// Child observation failed; retain this owner and continue checked cleanup.
    pub fn poll_cleanup(&mut self) -> Result<(bool, bool)> {
        self.cancel();
        match &mut self.process {
            Some(process) => process
                .poll_retirement()
                .map(|(exit, late)| (exit.is_some(), late))
                .map_err(|_| LOST),
            None => Ok((true, false)),
        }
    }
    /// Checked direct-child shutdown; None means no retained child (unstarted or
    /// already reaped and consumed by the fixed transaction).
    /// Retain on `CleanupPending`. This is not native/core/descendant cleanup evidence.
    #[must_use]
    pub fn shutdown(&mut self) -> Option<ClientChildStopV1> {
        self.cancel();
        self.process
            .as_mut()
            .map(NativeContactPromptProcessV1::shutdown)
    }
    #[cfg(test)]
    pub(in super::super) fn start_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prompt: LinuxClientExecutableV1,
    ) -> Result<()> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| owner.start_inner(prompt, desktop),
        )
    }
    #[cfg(test)]
    pub(in super::super) fn poll_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<Progress> {
        self.run(|owner| owner.check_native(native, intent), Self::advance)
    }

    #[cfg(test)]
    pub(in super::super) fn start_component_then(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prompt: LinuxClientExecutableV1,
        after_spawn: impl FnOnce(),
    ) -> Result<()> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| {
                owner.start_inner(prompt, desktop)?;
                after_spawn();
                Ok(())
            },
        )
    }
}
struct Guard<'a> {
    owner: &'a mut NativeProfileContactPromptV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
impl Drop for NativeProfileContactPromptV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl fmt::Debug for NativeProfileContactPromptV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileContactPromptV1([redacted])")
    }
}
