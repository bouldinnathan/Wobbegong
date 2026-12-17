//! Retain the actual native draft while its exact admitted send drains output.
use super::{
    CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileLifecycleV1,
    NativeProfileSelectedDraftV1, Result, Retained, TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{NativeProfileMessageSendV1, SendOrigin, SendSource};
use std::mem;
use wobbegong_secure_client_session::{CoreMessageSendDataChargeV1, CoreMessageSendWorkV1};

// Data remains in Retained and drops before these original owners and charges.
// There is no native queue, effect marker or successful completion in this state.
pub(super) struct Send {
    pub(super) work: CoreMessageSendWorkV1,
    charge: CoreMessageSendDataChargeV1,
}
impl Retained {
    fn check_send(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let send = self.send.as_ref().ok_or(LOST)?;
        let resources = self.resources.as_ref().ok_or(LOST)?;
        if self.scope.failed.get()
            || self.scope.fence.status.borrow().state
                != crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        let parent = self.scope.parent.upgrade().ok_or(LOST)?;
        if !parent.data.recorded.get() {
            return Err(LOST);
        }
        send.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        send.work
            .check_draft_native_data(&self.scope.work, resources, &self.data.charge)
            .map_err(|_| LOST)?;
        send.work
            .check_native_data(&send.charge)
            .map_err(|_| LOST)?;
        parent.data.selection.check_native(native, intent, true)?;
        self.scope.fence.check_response().map_err(|_| LOST)?;
        send.work
            .check_draft_native_data(&self.scope.work, resources, &self.data.charge)
            .map_err(|_| LOST)?;
        self.scope.fence.check_response().map_err(|_| LOST)
    }
    fn check_send_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_send(native, intent)?;
        self.scope
            .parent
            .upgrade()
            .ok_or(LOST)?
            .data
            .selection
            .check_child(child, native, intent, desktop, true)?;
        self.check_send(native, intent)
    }
}
impl NativeProfileSelectedDraftV1 {
    pub(in crate::integration_evidence) fn send_source(&self) -> Result<SendSource<'_>> {
        let retained = self.retained.as_ref().ok_or(LOST)?;
        if retained.send.is_some()
            || retained.scope.failed.get()
            || retained.scope.fence.status.borrow().state
                != crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        let parent = retained.scope.parent.upgrade().ok_or(LOST)?;
        if !parent.data.recorded.get() {
            return Err(LOST);
        }
        parent.check()?;
        retained.scope.fence.check_response().map_err(|_| LOST)?;
        Ok(SendSource {
            draft: &retained.data.draft,
            resources: retained.resources.as_ref().ok_or(LOST)?,
            work: &retained.scope.work,
            charge: &retained.data.charge,
            read: &retained.scope.fence,
        })
    }

    pub(in crate::integration_evidence) fn check_send_owner(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        work: &CoreMessageSendWorkV1,
        charge: &CoreMessageSendDataChargeV1,
    ) -> Result<()> {
        self.send_source()?.check(work, charge)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .scope
            .parent
            .upgrade()
            .ok_or(LOST)?
            .data
            .selection
            .check_child(child, native, intent, desktop, true)?;
        self.send_source()?.check(work, charge)
    }

    /// Transfer this exact drained selected draft into fixed charged native work.
    /// Construction enqueues nothing; preserve its original selected conversation.
    /// Completion retains private evidence without publishing GUI success.
    /// # Errors
    /// Incomplete drain, original owner/source/clock loss or insufficient backing
    /// destroys the draft and stops the child. No replacement input is accepted.
    pub fn begin_send_commit_checked(
        mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileMessageSendV1> {
        macro_rules! checked {
            ($result:expr, $label:literal) => {
                $result.inspect_err(|_| {
                    #[cfg(test)]
                    eprintln!($label);
                })
            };
        }
        let result = (|| {
            let retained = checked!(
                self.retained.as_mut().ok_or(LOST),
                "native-send-commit-refusal=retained"
            )?;
            checked!(
                retained.check_send_child(child, native, intent, desktop),
                "native-send-commit-refusal=child"
            )?;
            let send = checked!(
                retained.send.take().ok_or(LOST),
                "native-send-commit-refusal=work"
            )?;
            checked!(
                send.work.check_retired_output().map_err(|_| LOST),
                "native-send-commit-refusal=drain"
            )?;
            checked!(
                self.check_send_owner(child, native, intent, desktop, &send.work, &send.charge),
                "native-send-commit-refusal=owner"
            )?;
            NativeProfileMessageSendV1::new(SendOrigin::Selected(self), send.work, send.charge)
        })();
        if result.is_err() {
            child.request_stop();
        }
        result
    }

    // Component diagnostic only: exercise construction with original native/core
    // owners; actual child/desktop admission remains covered by the GTK path.
    #[cfg(test)]
    pub(in crate::integration_evidence) fn prepare_send_component_for_test(
        mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<NativeProfileMessageSendV1> {
        let retained = self.retained.as_mut().ok_or(LOST)?;
        retained.check_send(native, intent)?;
        let send = retained.send.take().ok_or(LOST)?;
        send.work.check_retired_output().map_err(|_| LOST)?;
        self.send_source()?.check(&send.work, &send.charge)?;
        send.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        NativeProfileMessageSendV1::new(SendOrigin::Selected(self), send.work, send.charge)
    }

    fn retain_send(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        mut work: CoreMessageSendWorkV1,
    ) -> Result<()> {
        let mut retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check_native(native, intent)?;
        if retained.send.is_some() {
            return Err(LOST);
        }
        let resources = retained.resources.as_ref().ok_or(LOST)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        work.check_draft_native_data(&retained.scope.work, resources, &retained.data.charge)
            .map_err(|_| LOST)?;
        let charge = work.reserve_native_data().map_err(|_| LOST)?;
        if mem::size_of::<Send>() + 512 > charge.backing_limit() {
            return Err(LOST);
        }
        retained.send = Some(Send { work, charge });
        retained.check_send(native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }

    /// Move this actual draft's admitted send into its retained native owner,
    /// withdraw the preview and begin the existing exact two-lane output drain.
    /// The body, native charge and original work/resources stay together; the parent remains weak.
    /// No native mutation, dispatch attempt, transmission or success is produced.
    /// Continue with `poll_send_output_retirement`, retaining the original selected conversation.
    /// Original draft borrowing/publication APIs stay revoked after drain.
    /// # Errors
    /// Foreign/repeated send, missing publication, original owner/deadline loss,
    /// insufficient backing or child/desktop failure destroys the data and stops
    /// the child. Active disposal abandons unfinished work, never acknowledges it.
    pub fn begin_send_output_retirement(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageSendWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_current(child, native, intent, desktop)?;
            self.retain_send(native, intent, work)?;
            let retained = self.retained.take().ok_or(LOST)?;
            retained.check_send_child(child, native, intent, desktop)?;
            let send = retained.send.as_ref().ok_or(LOST)?;
            child
                .begin_message_send_output_retirement(
                    &send.work,
                    retained.resources.as_ref().ok_or(LOST)?,
                    &send.charge,
                    desktop,
                )
                .map_err(|_| LOST)?;
            retained.check_send_child(child, native, intent, desktop)?;
            self.retained = Some(retained);
            Ok(())
        })();
        if result.is_err() {
            self.retained = None;
            child.request_stop();
        }
        result
    }

    /// Drive the exact admitted send's drain with all original native/core owners.
    /// `true` means both encrypted output lanes drained, not permission to commit,
    /// GUI receipt, queue durability or a successful send. No deadline is renewed.
    /// The enclosing supervisor must continue source/account/membership checks.
    /// # Errors
    /// Missing/foreign/retired ownership, expiry or child/desktop/output loss
    /// destroys retained data and stops the child without reporting success.
    pub fn poll_send_output_retirement(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            let retained = self.retained.take().ok_or(LOST)?;
            retained.check_send_child(child, native, intent, desktop)?;
            let send = retained.send.as_ref().ok_or(LOST)?;
            let drained = child
                .poll_message_send_output_retirement(
                    &send.work,
                    retained.resources.as_ref().ok_or(LOST)?,
                    &send.charge,
                    desktop,
                )
                .map_err(|_| LOST)?;
            if drained {
                send.work.check_retired_output().map_err(|_| LOST)?;
            }
            retained.check_send_child(child, native, intent, desktop)?;
            self.retained = Some(retained);
            Ok(drained)
        })();
        if result.is_err() {
            self.retained = None;
            child.request_stop();
        }
        result
    }

    // Component fixtures omit only child/desktop admission; they use actual core
    // intake and drain, and cannot supply a native result or a successful send.
    #[cfg(test)]
    pub(in crate::integration_evidence) fn begin_send_core(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageSendWorkV1,
    ) -> Result<()> {
        let result = (|| {
            self.retain_send(native, intent, work)?;
            let retained = self.retained.take().ok_or(LOST)?;
            let send = retained.send.as_ref().ok_or(LOST)?;
            core.begin_message_send_output_retirement(
                &send.work,
                retained.resources.as_ref().ok_or(LOST)?,
                &send.charge,
            )
            .map_err(|_| LOST)?;
            retained.check_send(native, intent)?;
            self.retained = Some(retained);
            Ok(())
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn poll_send_core(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<bool> {
        let result = (|| {
            let retained = self.retained.take().ok_or(LOST)?;
            retained.check_send(native, intent)?;
            let send = retained.send.as_ref().ok_or(LOST)?;
            let drained = core
                .poll_message_send_output_retirement(
                    &send.work,
                    retained.resources.as_ref().ok_or(LOST)?,
                    &send.charge,
                )
                .map_err(|_| LOST)?;
            if drained {
                send.work.check_retired_output().map_err(|_| LOST)?;
            }
            retained.check_send(native, intent)?;
            self.retained = Some(retained);
            Ok(drained)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
}
