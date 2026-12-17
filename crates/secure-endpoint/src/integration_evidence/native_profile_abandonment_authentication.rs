//! Exact confirmation to concrete supervised account and abandonment ceremony.
use super::{
    Confirmation, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileAbandonmentConfirmationV1, NativeProfileLifecycleV1, Result,
    TrustedDesktopWaylandV1, mem,
};
use crate::integration_evidence::NativeAbandonmentConsentViewV1;
use crate::integration_evidence::first_device::native_custody::lifecycle;
use lifecycle::abandonment_authentication::Request;
use std::{cell::Cell, rc::Rc, time::Instant};

// Restriction only. Cloning keeps no selected native owner or snapshot alive.
pub(in super::super::super::super::super) struct AuthenticationFence {
    native: super::super::super::NativeFence,
    snapshot: lifecycle::snapshot::Fence,
    source: Rc<Cell<bool>>,
    source_retired: bool,
    mutation: Option<Rc<lifecycle::snapshot::Mutation>>,
    abandoned: Rc<Cell<bool>>,
}
impl AuthenticationFence {
    fn new(value: &Confirmation, abandoned: Rc<Cell<bool>>) -> Self {
        Self {
            native: value.retained.scope.native.clone(),
            snapshot: value.retained.scope.snapshot.clone(),
            source: value.retained.scope.source.clone(),
            source_retired: false,
            mutation: None,
            abandoned,
        }
    }
    pub(in super::super::super::super::super) fn check(&self) -> Result<()> {
        let result = (|| {
            if self.abandoned.get() || (!self.source_retired && self.source.get()) {
                return Err(LOST);
            }
            self.check_snapshot()?;
            self.native.check(true)?;
            self.native.check_state()?;
            self.check_snapshot()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    fn check_snapshot(&self) -> Result<()> {
        match &self.mutation {
            Some(mutation) => mutation.check(),
            None => self.snapshot.check(),
        }
        .map_err(|_| LOST)
    }
    pub(in super::super::super::super::super) fn adopt_mutation(
        &mut self,
        mutation: &Rc<lifecycle::snapshot::Mutation>,
    ) -> Result<()> {
        self.check()?;
        if !self.source_retired || self.mutation.is_some() {
            return Err(LOST);
        }
        mutation
            .matches_original(&self.snapshot)
            .map_err(|_| LOST)?;
        self.mutation = Some(Rc::clone(mutation));
        self.check()
    }
    pub(in super::super::super::super::super) fn retire_source(
        &mut self,
        work: &wobbegong_secure_client_session::CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        // Only the exact request's private Checked -> Draining -> Drained path
        // calls this after both actual encrypted output lanes have drained.
        self.check()?;
        if self.source_retired {
            return Err(LOST);
        }
        work.check_retired_output().map_err(|_| LOST)?;
        self.check()?;
        self.source_retired = true;
        work.check_retired_output().map_err(|_| LOST)?;
        self.check()
    }
}

impl NativeProfileAbandonmentConfirmationV1 {
    #[cfg(test)]
    pub(in super::super::super::super) fn fixture_fresh_authentication_job(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<Rc<std::cell::RefCell<Request>>> {
        let mut value = self.confirmation.take().ok_or(LOST)?;
        value.check(native, intent)?;
        if value.fresh.is_some() {
            return Err(LOST);
        }
        value
            .authentication
            .ensure_reserved_for(&value.work)
            .map_err(|_| LOST)?;
        Request::check_backing(&value.authentication).map_err(|_| LOST)?;
        let earlier = Instant::now();
        let deadline = earlier
            .checked_add(value.work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        let abandoned = Rc::new(Cell::new(false));
        let fence = AuthenticationFence::new(&value, abandoned.clone());
        let seed = Request::seed(intent, value.retained.data.entry()).map_err(|_| LOST)?;
        let description = NativeAbandonmentConsentViewV1::from_entry(value.retained.data.entry())
            .map_err(|_| LOST)?;
        let request = Rc::new(std::cell::RefCell::new(Request::new(
            fence,
            lifecycle::logind::AttachmentMonitor::fixture_inactive_authentication_monitor(),
            seed,
            description,
            deadline,
            mem::take(&mut value.authentication),
        )));
        value.fresh = Some(lifecycle::abandonment_authentication::Handle::new(
            &request, abandoned,
        ));
        value.check(native, intent)?;
        self.confirmation = Some(value);
        Ok(request)
    }
    /// Begin the fixed fresh account check and distinct abandonment consent for
    /// this exact consumed confirmation and immutable original-entry description.
    /// The selected supervisor must already own its admitted host and protected
    /// attempt service. The actual session source supplies the account; the
    /// original request supplies every lifetime ceiling. No credential or result
    /// is accepted from the caller. A persisted debit is never refunded.
    /// The admitted prompt must request a separate explicit action after the
    /// account check. This does not dispatch a repository mutation.
    /// # Errors
    /// Repetition, missing host/service, foreign owners, original loss or expiry.
    pub fn begin_fresh_authentication(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            // Take before any allocation/source query: unwind abandons exact work.
            let mut value = self.confirmation.take().ok_or(LOST)?;
            value.check(native, intent)?;
            if value.fresh.is_some() {
                return Err(LOST);
            }
            value
                .authentication
                .ensure_reserved_for(&value.work)
                .map_err(|_| LOST)?;
            Request::check_backing(&value.authentication).map_err(|_| LOST)?;
            let earlier = Instant::now();
            let deadline = earlier
                .checked_add(value.work.remaining().map_err(|_| LOST)?)
                .ok_or(LOST)?;
            let abandoned = Rc::new(Cell::new(false));
            let fence = AuthenticationFence::new(&value, abandoned.clone());
            let seed = Request::seed(intent, value.retained.data.entry()).map_err(|_| LOST)?;
            let description =
                NativeAbandonmentConsentViewV1::from_entry(value.retained.data.entry())
                    .map_err(|_| LOST)?;
            let monitor = native
                .attachment_source()?
                .begin_attachment_monitor(child)
                .map_err(|_| LOST)?;
            value.check(native, intent)?;
            let request = Request::new(
                fence,
                monitor,
                seed,
                description,
                deadline,
                mem::take(&mut value.authentication),
            );
            let handle = native
                .authentication_host
                .begin(child, request, abandoned)
                .map_err(|_| LOST)?;
            value.fresh = Some(handle);
            value.check(native, intent)?;
            self.confirmation = Some(value);
            self.check_child(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }

    /// Drive one bounded turn behind the actual child/source/native/desktop fences.
    /// `true` describes a retained account-and-consent result from the admitted
    /// original-purpose prompt. It is not mutation authority and cannot be
    /// submitted to any completion setter or prove an uncompromised human/OS.
    /// Cancellation of a caller borrow retains the concrete job in its host owner;
    /// dropping this confirmation revokes it without releasing live worker backing.
    /// # Errors
    /// Missing/foreign request, source/owner/clock loss, debit or account refusal.
    pub fn poll_fresh_authentication(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            let value = self.confirmation.take().ok_or(LOST)?;
            value.check(native, intent)?;
            let link = native.authentication_host.clone();
            let ready = link
                .advance(
                    child,
                    native,
                    value.fresh.as_ref().ok_or(LOST)?,
                    &value.work,
                )
                .map_err(|_| LOST)?;
            value.check(native, intent)?;
            self.confirmation = Some(value);
            self.check_child(child, native, intent, desktop)?;
            Ok(ready)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }
}
