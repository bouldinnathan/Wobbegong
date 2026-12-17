//! Projection of the actual draft through exact, separately charged restrictions.
use super::{
    CoreMessageDraftResourcesV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeCatalogueFence, NativeProfileCatalogueV1, NativeProfileLifecycleV1,
    NativeProfileMessageDraftV1, Result, Scope, TrustedDesktopWaylandV1,
};
use std::{cell::Cell, mem, rc::Rc};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::UntrustedViewV1;
use wobbegong_secure_client_session::CoreMessageDraftOutputFenceV1;

struct Output {
    fence: NativeCatalogueFence,
    parent_revoked: Rc<Cell<bool>>,
    core: CoreMessageDraftOutputFenceV1,
    failed: Cell<bool>,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            if self.parent_revoked.get() {
                return Err(LOST);
            }
            self.core.check_current().map_err(|_| LOST)?;
            self.fence.check_response()?;
            self.core.check_current().map_err(|_| LOST)?;
            if self.parent_revoked.get() {
                return Err(LOST);
            }
            self.fence.check_response()
        })();
        self.failed.set(result.is_err());
        result
    }
}
fn output_callback(output: Output) -> impl FnMut() -> std::result::Result<(), TlsChannelErrorV1> {
    move || output.check().map_err(|_| TlsChannelErrorV1)
}
impl Scope {
    fn constraint(&self, resources: &CoreMessageDraftResourcesV1) -> Result<TlsOutputConstraintV1> {
        resources.check_work(&self.work).map_err(|_| LOST)?;
        let core = resources.reserve_output_fence().map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = Output {
            fence: self.fence.clone(),
            parent_revoked: Rc::clone(&self.parent_revoked),
            core,
            failed: Cell::new(false),
        };
        output.check()?;
        let check = output_callback(output);
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512 > limit {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        resources.check_work(&self.work).map_err(|_| LOST)?;
        Ok(constraint)
    }
}
impl NativeProfileMessageDraftV1 {
    /// Publish only this retained native result under its original core request.
    /// Keep this owner and its original catalogue until checked core collection.
    /// Preparation/display grants no sending authority.
    /// # Errors
    /// Repeated recording, owner/source loss, expiry or output/budget refusal.
    pub fn record_completion(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_current(catalogue, child, native, intent, desktop)?;
            self.record_with(catalogue, native, intent, |resources, view, constraints| {
                child
                    .record_owned_draft_completion(resources, &view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            self.check_current(catalogue, child, native, intent, desktop)
        })();
        if result.is_err() {
            self.retained = None;
            child.request_stop();
        }
        result
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn record_core_completion(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(catalogue, native, intent, |resources, view, constraints| {
            core.record_owned_draft_completion(resources, &view, constraints)
                .map_err(|_| LOST)
        })
    }
    fn record_with(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &CoreMessageDraftResourcesV1,
            UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        let mut retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check(catalogue, native, intent)?;
        retained
            .scope
            .work
            .check_native_data(&retained.data.charge)
            .map_err(|_| LOST)?;
        if retained.resources.is_some() {
            return Err(LOST);
        }
        retained.resources = Some(
            retained
                .scope
                .work
                .reserve_draft_resources()
                .map_err(|_| LOST)?,
        );
        let resources = retained.resources.as_ref().ok_or(LOST)?;
        let constraints = [
            retained.scope.constraint(resources)?,
            retained.scope.constraint(resources)?,
            retained.scope.constraint(resources)?,
            retained.scope.constraint(resources)?,
        ];
        resources
            .with_references(|draft, conversation| {
                retained
                    .data
                    .draft
                    .with_view(draft, conversation, |view| {
                        retained.scope.check(catalogue, native, intent)?;
                        record(resources, view, constraints)?;
                        retained.scope.check(catalogue, native, intent)
                    })
                    .map_err(|_| LOST)?
            })
            .map_err(|_| LOST)??;
        retained.scope.check(catalogue, native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }
    /// Observe exact recorded-core retirement for disposal only.
    /// A retained send remains current after preview drain; it is not collected.
    /// False grants no final data use or another operation.
    /// # Errors
    /// Unrecorded result, original scope loss or inconsistent collection.
    pub fn is_core_current(&self) -> Result<bool> {
        if let Some(send) = &self.retained.as_ref().ok_or(LOST)?.send {
            send.work.check_current().map_err(|_| LOST)?;
            return Ok(true);
        }
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .as_ref()
            .ok_or(LOST)?
            .is_core_current()
            .map_err(|_| LOST)
    }
    /// Consume actual data, charge, resources and work after ACK/release/drain.
    /// Premature disposal fails and abandons the still-active request.
    /// # Errors
    /// Unrecorded/current core or original scope loss.
    pub fn finish(mut self) -> Result<()> {
        if self.is_core_current()? {
            return Err(LOST);
        }
        drop(self.retained.take().ok_or(LOST)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalogue_draft_output_callback_fits_its_precharged_slice() {
        fn callback_bytes<F>(_: fn(Output) -> F) -> usize {
            mem::size_of::<F>()
        }
        assert!(
            callback_bytes(output_callback) + mem::size_of::<TlsOutputConstraintV1>() + 512 <= 4096
        );
    }
}
