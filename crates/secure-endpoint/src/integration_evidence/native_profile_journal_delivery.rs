//! Fixed retained journal completion and exact published-entry use.
use super::{
    ContactJournalEntryV1, CoreContactJournalReservationV1, CoreUnlockIntentV1, LOST,
    LinuxClientAttachmentV1, NativeProfileJournalV1, NativeProfileLifecycleV1, ReferenceKindV1,
    Result, TrustedDesktopWaylandV1, UntrustedReferenceV1, UntrustedViewV1,
};
use std::{cell::Cell, mem, rc::Rc};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_session::CoreContactJournalOutputFenceV1;

struct Output {
    fence: super::NativeFence,
    revoked: Rc<Cell<bool>>,
    core: CoreContactJournalOutputFenceV1,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.revoked.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.core.check_current().map_err(|_| LOST)?;
            self.fence.check(true)?;
            self.core.check_current().map_err(|_| LOST)?;
            self.fence.check_state()
        })();
        if result.is_err() {
            self.revoked.set(true);
        }
        result
    }
}

impl NativeProfileJournalV1 {
    pub(super) fn check_owners(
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

    /// Record only this exact native page in this actual child's matching core.
    /// Four charged restrictions cover terminal, ready, delivery and retained use.
    /// Keep this result alive through all published references; dropping it revokes
    /// queued output. Actual child/desktop/account/source supervision remains required.
    /// Queue acceptance is not peer receipt, human authentication or GUI acceptance.
    /// # Errors
    /// Foreign/lost owners, repeated completion, expired clocks or exhausted backing
    /// retire the result. This does not install an ordinary consumer or enable production.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            self.record_with(native, intent, |reservation, view, constraints| {
                child
                    .record_owned_journal_completion(reservation, view, constraints, desktop)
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
    pub(in super::super) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(native, intent, |reservation, view, constraints| {
            core.record_owned_journal_completion(reservation, view, constraints)
                .map_err(|_| LOST)
        })
    }
    fn record_with(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &CoreContactJournalReservationV1,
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
            self.with_native_resources(native, intent, |reservation, view| {
                record(reservation, view, constraints)
            })?
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    /// Produce one charged restriction under the original actual owners.
    /// This neither binds bytes nor grants output admission. The supervisor must
    /// check actual child/desktop/account/source state around each I/O operation.
    /// Encoded output and queued copies remain separately charged.
    /// # Errors
    /// Owner/clock/storage loss, prior revocation or exhausted backing retires data.
    pub fn output_constraint(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<TlsOutputConstraintV1> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            let constraint = self.native_output_constraint(native, intent)?;
            self.check_owners(child, native, intent, desktop)?;
            Ok(constraint)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super) fn native_output_constraint(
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
            fence: retained.scope.fence.clone(),
            revoked: Rc::clone(&retained.revocation.0),
            core,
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

    /// Borrow only the exact still-published native historical operation.
    /// Release is observed immediately without a new query. Neither a historical
    /// phase nor this lookup grants replay, a live contact pin or abandonment.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileJournalV1, NativeProfileLifecycleV1, ContactJournalEntryV1};
    /// use wobbegong_secure_client_session::{CoreUnlockIntentV1, LinuxClientAttachmentV1, TrustedDesktopWaylandV1};
    /// use wobbegong_secure_client_contract::command::UntrustedReferenceV1;
    /// fn escape<'a>(value: &'a mut NativeProfileJournalV1, child: &mut LinuxClientAttachmentV1,
    /// native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1,
    /// reference: &UntrustedReferenceV1<'_>) -> &'a ContactJournalEntryV1 {
    /// value.with_published_operation(child, native, intent, desktop, reference, |entry| entry).unwrap().unwrap()
    /// }
    /// ```
    /// # Errors
    /// Lost owners, expiry, revocation or callback unwind retire the result.
    pub fn with_published_operation<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl for<'a> FnOnce(&'a ContactJournalEntryV1) -> R,
    ) -> Result<Option<R>> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            let value = self.with_native_operation(native, intent, reference, prepare)?;
            self.check_owners(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super) fn with_native_operation<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl for<'a> FnOnce(&'a ContactJournalEntryV1) -> R,
    ) -> Result<Option<R>> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        retained
            .scope
            .core
            .check_data_charge(&retained.charge)
            .map_err(|_| LOST)?;
        let value = if reference.kind() == ReferenceKindV1::ContactOperation
            && retained
                .scope
                .core
                .is_published_reference(reference)
                .map_err(|_| LOST)?
        {
            retained
                .scope
                .core
                .with_reserved_references(|names, _| {
                    let index = names
                        .iter()
                        .position(|name| name.opaque() == reference.opaque())
                        .ok_or(LOST)?;
                    let entry = retained.entries.get(index).ok_or(LOST)?;
                    retained.check(native, intent)?;
                    let value = prepare(entry);
                    retained.check(native, intent)?;
                    if !retained
                        .scope
                        .core
                        .is_published_reference(reference)
                        .map_err(|_| LOST)?
                    {
                        return Err(LOST);
                    }
                    Ok(Some(value))
                })
                .map_err(|_| LOST)??
        } else {
            None
        };
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(value)
    }
}
