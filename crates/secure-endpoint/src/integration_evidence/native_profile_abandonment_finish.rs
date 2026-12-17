//! Consume the exact collected outcome and its original authentication job.
use super::super::lifecycle::abandonment_authentication::Request;
use super::{
    CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileAbandonmentConfirmationV1,
    NativeProfileLifecycleV1, Rc, Result, TrustedDesktopWaylandV1,
};
use std::cell::RefCell;

impl NativeProfileAbandonmentConfirmationV1 {
    /// Destroy this completed operation and retire its exact authentication job.
    /// Requires actual core collection of its recorded outcome, the same live
    /// child/native/unlock/desktop and the original host's completed protocol.
    /// No data or receipt is returned; each later operation needs a new request,
    /// protected attempt debit and consent. Old clocks and cooldowns never reset.
    /// This consumes the owner, including on error. Retain the supervisor for
    /// actual cleanup if any check fails; no ordinary dispatcher is installed.
    /// # Errors
    /// Premature/foreign/lost disposal, surviving aliases, unfinished workers or
    /// host protocol loss stops the actual child and refuses host reuse.
    pub fn retire_completed(
        self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            let expected = {
                let commit = self.commit.as_ref().ok_or(LOST)?;
                let retained = commit.delivery.as_ref().ok_or(LOST)?;
                if commit.shared.cancelled.get() || !retained.data.recorded.get() {
                    return Err(LOST);
                }
                let original = commit.shared.original.try_borrow().map_err(|_| LOST)?;
                let expected = original.retained.scope.native.native.clone();
                // Only owner identity and the current completed unlock are used
                // here. Collected data and expired consent cannot be used again.
                native.check_unlock_intent(child, intent, Some(&expected))?;
                if native.state() != crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
                {
                    return Err(LOST);
                }
                child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
                child
                    .finish_owned_abandonment_outcome(&retained.data.resources, desktop)
                    .map_err(|_| LOST)?;
                expected
            };
            native
                .authentication_host
                .clone()
                .finish_completed(child, self)
                .map_err(|_| LOST)?;
            native.check_unlock_intent(child, intent, Some(&expected))?;
            if native.state() != crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked {
                return Err(LOST);
            }
            child.check_unlock_desktop(desktop).map_err(|_| LOST)
        })();
        if result.is_err() {
            child.request_stop();
        }
        result
    }

    // The host accepts only this concrete original owner after the exact core
    // finish. A released view, stale scope or caller-reported completion is not
    // sufficient. This reads identity/disposal metadata, never retired payload.
    pub(in crate::integration_evidence::first_device::native_custody::lifecycle) fn check_finished_request(
        &self,
        request: &Rc<RefCell<Request>>,
    ) -> Result<()> {
        let commit = self.commit.as_ref().ok_or(LOST)?;
        let retained = commit.delivery.as_ref().ok_or(LOST)?;
        if commit.shared.cancelled.get()
            || commit.operation.is_some()
            || commit.outcome.is_some()
            || !retained.data.recorded.get()
            || !Rc::ptr_eq(&retained.data.outcome.original, &commit.shared)
        {
            return Err(LOST);
        }
        retained.data.resources.check_finished().map_err(|_| LOST)?;
        let original = commit.shared.original.try_borrow().map_err(|_| LOST)?;
        if !original.fresh.as_ref().ok_or(LOST)?.matches(request) {
            return Err(LOST);
        }
        Ok(())
    }
}
