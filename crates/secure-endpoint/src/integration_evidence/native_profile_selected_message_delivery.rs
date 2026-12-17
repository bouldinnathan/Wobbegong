//! Fixed actual selected-message projection and charged original-owner output.
use super::{
    CoreMessagePageReservationV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, MessageFence,
    NativeProfileLifecycleV1, NativeProfileSelectedMessagePageV1, Resolved, Result, Scope,
    TrustedDesktopWaylandV1,
};
use std::{cell::Cell, mem, rc::Weak};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::UntrustedViewV1;
use wobbegong_secure_client_session::CoreMessagePageOutputFenceV1;

struct Output {
    parent: Weak<Resolved>,
    fence: MessageFence,
    failed: Cell<bool>,
    core: CoreMessagePageOutputFenceV1,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            // One fresh sweep of every dependency. There is no caller work,
            // publication or callback between the former identical sweeps.
            // Each independent output guard invokes this again at its own edge.
            self.core.check_current().map_err(|_| LOST)?;
            self.parent.upgrade().ok_or(LOST)?.check()?;
            self.fence.check()
        })();
        self.failed.set(result.is_err());
        result
    }
}
impl Scope {
    fn constraints(&self) -> Result<[TlsOutputConstraintV1; 4]> {
        self.check()?;
        // Fixed, callback-free construction. Every guard still reserves its own
        // charge and validates its own output dependencies; only the enclosing
        // scope sweep is shared across this synchronous construction interval.
        // On any failure, already constructed guards and their charges drop.
        let constraint = || {
            let core = self.work.reserve_output_fence().map_err(|_| LOST)?;
            let limit = core.backing_limit();
            let output = Output {
                parent: self.parent.clone(),
                fence: self.fence.clone(),
                failed: Cell::new(false),
                core,
            };
            output.check()?;
            let check = move || output.check().map_err(|_| TlsChannelErrorV1);
            if mem::size_of_val(&check)
                + mem::size_of::<TlsOutputConstraintV1>()
                + mem::size_of::<Resolved>()
                + 512
                > limit
            {
                return Err(LOST);
            }
            Ok(TlsOutputConstraintV1::new(check))
        };
        let constraints = [constraint()?, constraint()?, constraint()?, constraint()?];
        self.check()?;
        Ok(constraints)
    }
}
impl NativeProfileSelectedMessagePageV1 {
    #[cfg(test)]
    pub(in crate::integration_evidence) fn output_constraints_for_test(
        &self,
    ) -> Result<[TlsOutputConstraintV1; 4]> {
        self.retained.as_ref().ok_or(LOST)?.scope.constraints()
    }

    /// Bind only this actual result to four separately charged output restrictions.
    /// Keep both this page and the original selected owner through publication
    /// and exact core collection. This does not install ordinary dispatch.
    /// # Errors
    /// Repeated completion, owner/source loss, expiry or budget/output refusal.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_current(child, native, intent, desktop)?;
            self.record_with(native, intent, |reservation, view, constraints| {
                child
                    .record_owned_message_completion(reservation, &view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            self.check_current(child, native, intent, desktop)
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
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(native, intent, |reservation, view, constraints| {
            core.record_owned_message_completion(reservation, &view, constraints)
                .map_err(|_| LOST)
        })
    }
    fn record_with(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &CoreMessagePageReservationV1,
            UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        let mut retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check_native(native, intent)?;
        if retained.recorded {
            return Err(LOST);
        }
        let constraints = retained.scope.constraints()?;
        retained
            .scope
            .work
            .with_reserved_names(retained.cursor.is_some(), |conversation, cursor| {
                retained
                    .view
                    .with_view(conversation, cursor, |view| {
                        retained.scope.check_native(native, intent)?;
                        record(&retained.scope.work, view, constraints)?;
                        retained.scope.check_native(native, intent)
                    })
                    .map_err(|_| LOST)?
            })
            .map_err(|_| LOST)??;
        retained.recorded = true;
        retained.scope.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }
}
