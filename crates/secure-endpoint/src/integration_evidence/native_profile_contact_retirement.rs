//! Original prompt receipt through core output drain; no replacement authority.
use super::{Guard, LOST, NativeProfileContactPromptV1, NativeProfileLifecycleV1, Result};
use wobbegong_secure_client_session::{
    CoreContactConfirmationWorkV1, CoreContactPromptBackingV1, CoreUnlockIntentV1,
    LinuxClientAttachmentV1, TrustedDesktopWaylandV1,
};

impl NativeProfileContactPromptV1 {
    fn retirement_inputs(
        &self,
    ) -> Result<(&CoreContactConfirmationWorkV1, &CoreContactPromptBackingV1)> {
        // Only advance() can retain this observation, after the exact prompt
        // child has actually reaped. No supplied receipt or completion flag.
        if self.observation.is_none() || self.commit.is_some() {
            return Err(LOST);
        }
        let work = &self.ceremony.ceremony.as_ref().ok_or(LOST)?.work;
        let backing = self.backing.as_ref().ok_or(LOST)?;
        backing.check_request(work).map_err(|_| LOST)?;
        Ok((work, backing))
    }

    /// Withdraw the original preview only after the exact prompt has completed.
    /// Keep this owner and poll retirement; this call proves no drain or mutation.
    /// The same receipt, native read, input, completed unlock and clocks remain
    /// checked on both sides of the transition. No deadline is restarted.
    /// # Errors
    /// Missing original receipt, wrong phase/owner, expiry, or child/desktop loss.
    pub fn begin_output_retirement(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let (work, backing) = guard.owner.retirement_inputs()?;
        child
            .begin_contact_output_retirement(work, backing, desktop)
            .map_err(|_| LOST)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(())
    }

    /// Drain both original encrypted output lanes under their retained guards.
    /// True observes core retirement only. The retained prompt receipt and native
    /// fences must still pass when `begin_commit` consumes this owner; no successful
    /// contact result or authority is returned to the caller here.
    /// # Errors
    /// Missing/replaced original ownership, native/child/desktop loss or expiry.
    pub fn poll_output_retirement(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let (work, backing) = guard.owner.retirement_inputs()?;
        let drained = child
            .poll_contact_output_retirement(work, backing, desktop)
            .map_err(|_| LOST)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(drained)
    }

    // Component tests control the renderer only. They still need the actual
    // prompt child receipt and the exact core's real encrypted output drain.
    #[cfg(test)]
    pub(in super::super::super) fn begin_output_retirement_component(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| {
                let (work, backing) = owner.retirement_inputs()?;
                core.begin_contact_output_retirement(work, backing)
                    .map_err(|_| LOST)
            },
        )
    }

    #[cfg(test)]
    pub(in super::super::super) fn poll_output_retirement_component(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<bool> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| {
                let (work, backing) = owner.retirement_inputs()?;
                core.poll_contact_output_retirement(work, backing)
                    .map_err(|_| LOST)
            },
        )
    }
}
