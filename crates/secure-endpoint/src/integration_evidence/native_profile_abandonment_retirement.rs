//! Concrete consent to exact drained output; persistent mutation remains separate.
use super::{
    Confirmation, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileAbandonmentConfirmationV1, NativeProfileLifecycleV1, Result,
    TrustedDesktopWaylandV1,
};
use std::rc::{Rc, Weak};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Draining,
    Drained,
}

impl Confirmation {
    pub(super) fn check_retired(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.work.check_retired_output().map_err(|_| LOST)?;
        self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let scope = &self.retained.scope;
        if !Weak::ptr_eq(
            &scope.native.native,
            &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
        ) || native.state() != crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        intent
            .check_profile_owner(&native.check()?.attachment)
            .map_err(|_| LOST)?;
        // Only retired GUI publication/source lifetime is gone. The original
        // native snapshot, source/epoch/idle/deadline and typed consent remain.
        scope.snapshot.check().map_err(|_| LOST)?;
        scope.native.check(true)?;
        scope.native.check_state()?;
        self.fresh
            .as_ref()
            .ok_or(LOST)?
            .check_work(&self.work)
            .map_err(|_| LOST)?;
        scope.snapshot.check().map_err(|_| LOST)?;
        self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.work.check_retired_output().map_err(|_| LOST)
    }
}

impl NativeProfileAbandonmentConfirmationV1 {
    fn take_for_output_retirement(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<Confirmation> {
        let value = self.confirmation.take().ok_or(LOST)?;
        value.check(native, intent)?;
        if value.output_retirement.is_some() {
            return Err(LOST);
        }
        value
            .fresh
            .as_ref()
            .ok_or(LOST)?
            .begin_output_retirement(&value.work)
            .map_err(|_| LOST)?;
        value.check(native, intent)?;
        Ok(value)
    }

    /// Consume only the original retained account-and-abandonment consent into
    /// exact core output retirement. A pending account job or caller-observed
    /// Boolean cannot substitute for the concrete typed receipt. No persistent
    /// write is enqueued, clock renewed, or successful outcome granted here.
    /// The original journal owner must survive until this retirement completes.
    /// # Errors
    /// Missing/reused consent, wrong actual child/native/desktop or original loss.
    pub fn begin_output_retirement(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            let mut value = self.take_for_output_retirement(native, intent)?;
            child
                .begin_abandonment_output_retirement(&value.work, desktop)
                .map_err(|_| LOST)?;
            value.output_retirement = Some(Phase::Draining);
            value.check(native, intent)?;
            self.confirmation = Some(value);
            self.check_child(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }

    /// Drive actual source/account checks and both encrypted output lanes while
    /// retaining the original preview guards. Only after the exact core drain
    /// may this fixed owner stop depending on the retired GUI journal owner.
    /// `true` reports retirement, never GUI consumption or mutation permission.
    /// Original snapshot, native, account, consent and time restrictions remain.
    /// # Errors
    /// Not begun, lost consent/source/child/desktop, retirement failure or expiry.
    pub fn poll_output_retirement(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            self.confirmation
                .as_ref()
                .ok_or(LOST)?
                .output_retirement
                .ok_or(LOST)?;
            if !self.poll_fresh_authentication(child, native, intent, desktop)? {
                return Ok(false);
            }
            let mut value = self.confirmation.take().ok_or(LOST)?;
            value.check(native, intent)?;
            let drained = child
                .poll_abandonment_output_retirement(&value.work, desktop)
                .map_err(|_| LOST)?;
            if drained && value.output_retirement == Some(Phase::Draining) {
                value
                    .fresh
                    .as_ref()
                    .ok_or(LOST)?
                    .finish_output_retirement(&value.work)
                    .map_err(|_| LOST)?;
                value.output_retirement = Some(Phase::Drained);
            }
            value.check(native, intent)?;
            self.confirmation = Some(value);
            self.check_child(child, native, intent, desktop)?;
            Ok(drained)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }

    #[cfg(test)]
    pub(in super::super::super::super) fn fixture_begin_output_retirement(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        // Component rejection tests have no consent constructor. This still
        // requires the same concrete receipt before touching the actual core.
        let mut value = self.take_for_output_retirement(native, intent)?;
        core.begin_abandonment_output_retirement(&value.work)
            .map_err(|_| LOST)?;
        value.output_retirement = Some(Phase::Draining);
        value.check(native, intent)?;
        self.confirmation = Some(value);
        Ok(())
    }
}
