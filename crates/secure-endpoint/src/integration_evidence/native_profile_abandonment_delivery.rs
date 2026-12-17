//! Fixed retained abandonment preview; no fresh authentication or mutation admission.
use super::{
    CoreContactAbandonmentResourcesV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeFence, NativeProfileAbandonmentCheckV1, NativeProfileLifecycleV1, Result,
    TrustedDesktopWaylandV1, snapshot,
};
use std::{cell::Cell, mem, rc::Rc};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::UntrustedViewV1;
use wobbegong_secure_client_session::CoreContactAbandonmentOutputFenceV1;

struct Output {
    native: NativeFence,
    snapshot: snapshot::Fence,
    source: Rc<Cell<bool>>,
    core: CoreContactAbandonmentOutputFenceV1,
    failed: Cell<bool>,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            if self.source.get() {
                return Err(LOST);
            }
            self.snapshot.check().map_err(|_| LOST)?;
            self.core.check_current().map_err(|_| LOST)?;
            self.native.check(true)?;
            self.core.check_current().map_err(|_| LOST)?;
            self.native.check_state()?;
            self.snapshot.check().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
    }
}
impl NativeProfileAbandonmentCheckV1 {
    /// Observe orderly core disposal; false permits only dropping this result.
    /// # Errors
    /// Missing data, original active loss/expiry or abandoned ownership.
    pub fn is_core_current(&self) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .scope
            .core
            .is_core_current()
            .map_err(|_| LOST)
    }
    fn check_owners(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let retained = self.retained.as_ref().ok_or(LOST)?;
        retained.check(native, intent)?;
        retained
            .scope
            .check_child(child, native, intent, desktop, true)?;
        retained.check(native, intent)
    }
    /// Record the immutable checked preview in this actual child's matching core.
    /// Keep the result and original journal alive through published-resource use.
    /// Four separately charged restrictions cover terminal, ready, delivery and
    /// retained use. Queue acceptance is not human confirmation or mutation authority.
    /// # Errors
    /// Foreign/lost owners, repeated completion, changed snapshot or exhausted backing
    /// retire this result. Actual child/desktop supervision remains required at I/O.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            self.record_with(native, intent, |resources, view, constraints| {
                child
                    .record_owned_abandonment_preview(resources, view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            self.check_owners(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    #[cfg(test)]
    pub(in super::super::super) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(native, intent, |resources, view, constraints| {
            core.record_owned_abandonment_preview(resources, view, constraints)
                .map_err(|_| LOST)
        })
    }
    fn record_with(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &CoreContactAbandonmentResourcesV1,
            &UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        let result = (|| {
            let constraints = [
                self.native_output_constraint(native, intent)?,
                self.native_output_constraint(native, intent)?,
                self.native_output_constraint(native, intent)?,
                self.native_output_constraint(native, intent)?,
            ];
            self.with_native_resources(native, intent, |resources, view| {
                record(resources, view, constraints)
            })?
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    /// Precharge one narrowing guard under the same actual owners and clocks.
    /// At most four guards exist per result. It grants no output admission, native
    /// ownership or fresh confirmation. Encoded/queued bytes are separately charged.
    /// # Errors
    /// Original loss/expiry, changed snapshot, spent guard slots or exhausted backing.
    pub fn output_constraint(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<TlsOutputConstraintV1> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            let output = self.native_output_constraint(native, intent)?;
            self.check_owners(child, native, intent, desktop)?;
            Ok(output)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super::super) fn native_output_constraint(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<TlsOutputConstraintV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        let core = retained
            .scope
            .core
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = Output {
            native: retained.scope.native.clone(),
            snapshot: retained.scope.snapshot.clone(),
            source: Rc::clone(&retained.scope.source),
            core,
            failed: Cell::new(false),
        };
        output.check()?;
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512 > limit {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(constraint)
    }
    pub(in super::super::super) fn with_native_resources<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(
            &'a CoreContactAbandonmentResourcesV1,
            &'a UntrustedViewV1<'a>,
        ) -> R,
    ) -> Result<R> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        let peer =
            zeroize::Zeroizing::new(retained.data.entry().binding().peer_identity().as_bytes());
        let result = retained
            .scope
            .core
            .with_preview_references(|name, operation| {
                let view = UntrustedViewV1::ContactAbandonmentPreview {
                    intent: name,
                    operation,
                    peer_identity: &peer,
                };
                prepare(&retained.scope.core, &view)
            })
            .map_err(|_| LOST)?;
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(result)
    }
}
