//! Retain the actual native draft while its exact admitted send drains output.
use super::{
    CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileCatalogueV1,
    NativeProfileLifecycleV1, NativeProfileMessageDraftV1, Rc, Result, Retained,
    TrustedDesktopWaylandV1, Weak,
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
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let send = self.send.as_ref().ok_or(LOST)?;
        let resources = self.resources.as_ref().ok_or(LOST)?;
        let parent = catalogue.retained.as_ref().ok_or(LOST)?;
        if self.scope.parent_revoked.get()
            || !Rc::ptr_eq(&self.scope.parent_revoked, &parent.revoked)
            || !Weak::ptr_eq(&self.scope.native, &parent.native)
        {
            return Err(LOST);
        }
        send.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        send.work
            .check_draft_native_data(&self.scope.work, resources, &self.data.charge)
            .map_err(|_| LOST)?;
        send.work
            .check_native_data(&send.charge)
            .map_err(|_| LOST)?;
        parent.check_native(native, intent)?;
        self.scope.fence.check_response()?;
        send.work
            .check_draft_native_data(&self.scope.work, resources, &self.data.charge)
            .map_err(|_| LOST)?;
        self.scope.fence.check_response()
    }
    fn check_send_child(
        &self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_send(catalogue, native, intent)?;
        catalogue.check(child, native, intent, desktop)?;
        self.check_send(catalogue, native, intent)
    }
}
impl NativeProfileMessageDraftV1 {
    pub(in crate::integration_evidence) fn send_source(&self) -> Result<SendSource<'_>> {
        let retained = self.retained.as_ref().ok_or(LOST)?;
        if retained.send.is_some() || retained.scope.parent_revoked.get() {
            return Err(LOST);
        }
        super::super::super::CatalogueScope(retained.scope.native.clone()).check()?;
        retained.scope.fence.check_response()?;
        Ok(SendSource {
            draft: &retained.data.draft,
            resources: retained.resources.as_ref().ok_or(LOST)?,
            work: &retained.scope.work,
            charge: &retained.data.charge,
            read: &retained.scope.fence.read,
        })
    }

    pub(in crate::integration_evidence) fn check_send_owner(
        &self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: &CoreMessageSendWorkV1,
        charge: &CoreMessageSendDataChargeV1,
    ) -> Result<()> {
        self.send_source()?.check(work, charge)?;
        let retained = self.retained.as_ref().ok_or(LOST)?;
        let parent = catalogue.retained.as_ref().ok_or(LOST)?;
        if !Rc::ptr_eq(&retained.scope.parent_revoked, &parent.revoked)
            || !Weak::ptr_eq(&retained.scope.native, &parent.native)
        {
            return Err(LOST);
        }
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        parent.check_native(native, intent)?;
        self.send_source()?.check(work, charge)
    }

    pub(in crate::integration_evidence) fn prepare_send_component(
        mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<NativeProfileMessageSendV1> {
        let retained = self.retained.as_mut().ok_or(LOST)?;
        retained.check_send(catalogue, native, intent)?;
        let send = retained.send.take().ok_or(LOST)?;
        send.work.check_retired_output().map_err(|_| LOST)?;
        self.check_send_owner(catalogue, native, intent, &send.work, &send.charge)?;
        NativeProfileMessageSendV1::new(SendOrigin::Catalogue(self), send.work, send.charge)
    }

    /// Transfer the exact drained draft into fixed charged native commit work.
    /// Construction enqueues nothing. Preserve the catalogue and poll the returned
    /// owner with all original native/core/desktop checks. No success is published.
    /// # Errors
    /// Incomplete drain, lost/foreign ancestry, unavailable backing or native loss
    /// destroys the original draft and stops the child.
    pub fn begin_send_commit_checked(
        self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileMessageSendV1> {
        let result = (|| {
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .check_send_child(catalogue, child, native, intent, desktop)?;
            let send = self.prepare_send_component(catalogue, native, intent)?;
            catalogue.check(child, native, intent, desktop)?;
            Ok(send)
        })();
        if result.is_err() {
            child.request_stop();
        }
        result
    }

    fn retain_send(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        mut work: CoreMessageSendWorkV1,
    ) -> Result<()> {
        let mut retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check(catalogue, native, intent)?;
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
        retained.check_send(catalogue, native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }

    /// Move this actual draft's admitted send into its retained native owner,
    /// withdraw the preview and begin the existing exact two-lane output drain.
    /// The body, native charge, original work/resources and parent stay together.
    /// No native mutation, dispatch attempt, transmission or success is produced.
    /// Continue with `poll_send_output_retirement`, retaining the original catalogue.
    /// Original draft borrowing/publication APIs stay revoked after drain.
    /// # Errors
    /// Foreign/repeated send, missing publication, original owner/deadline loss,
    /// insufficient backing or child/desktop failure destroys the data and stops
    /// the child. Active disposal abandons unfinished work, never acknowledges it.
    pub fn begin_send_output_retirement(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageSendWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_current(catalogue, child, native, intent, desktop)?;
            self.retain_send(catalogue, native, intent, work)?;
            let retained = self.retained.take().ok_or(LOST)?;
            retained.check_send_child(catalogue, child, native, intent, desktop)?;
            let send = retained.send.as_ref().ok_or(LOST)?;
            child
                .begin_message_send_output_retirement(
                    &send.work,
                    retained.resources.as_ref().ok_or(LOST)?,
                    &send.charge,
                    desktop,
                )
                .map_err(|_| LOST)?;
            retained.check_send_child(catalogue, child, native, intent, desktop)?;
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
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            let retained = self.retained.take().ok_or(LOST)?;
            retained.check_send_child(catalogue, child, native, intent, desktop)?;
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
            retained.check_send_child(catalogue, child, native, intent, desktop)?;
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
        catalogue: &NativeProfileCatalogueV1,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageSendWorkV1,
    ) -> Result<()> {
        let result = (|| {
            self.retain_send(catalogue, native, intent, work)?;
            let retained = self.retained.take().ok_or(LOST)?;
            let send = retained.send.as_ref().ok_or(LOST)?;
            core.begin_message_send_output_retirement(
                &send.work,
                retained.resources.as_ref().ok_or(LOST)?,
                &send.charge,
            )
            .map_err(|_| LOST)?;
            retained.check_send(catalogue, native, intent)?;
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
        catalogue: &NativeProfileCatalogueV1,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<bool> {
        let result = (|| {
            let retained = self.retained.take().ok_or(LOST)?;
            retained.check_send(catalogue, native, intent)?;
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
            retained.check_send(catalogue, native, intent)?;
            self.retained = Some(retained);
            Ok(drained)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
}
