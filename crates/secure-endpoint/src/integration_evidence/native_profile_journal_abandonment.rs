//! Exact retained journal/preparation join and guarded immutable preview delivery.
use super::super::super::{
    contact_recovery::{AbandonmentCheck, AbandonmentRead, abandonment_backing},
    snapshot,
};
use super::{
    Cell, ContactJournalEntryV1, Context, CoreUnlockIntentV1, FirstDeviceUnlockStateV1, Future,
    LOST, LinuxClientAttachmentV1, NATIVE_JOURNAL_OPERATION_BYTES, NativeFence,
    NativeLifecycleErrorV1, NativeProfileJournalV1, NativeProfileLifecycleV1, Pin, Poll, Rc,
    Result, TrustedDesktopWaylandV1, Weak, fmt, mem,
};
use wobbegong_secure_client_session::{
    CoreContactAbandonmentDataChargeV1, CoreContactAbandonmentPreviewWorkV1,
    CoreContactAbandonmentResourcesV1,
};
#[path = "native_profile_abandonment_confirmation.rs"]
mod confirmation;
#[path = "native_profile_abandonment_delivery.rs"]
mod delivery;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(in super::super::super) use confirmation::AuthenticationFence;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(in crate::integration_evidence) use confirmation::ConfirmedAbandonment;
pub use confirmation::NativeProfileAbandonmentConfirmationV1;

type CheckOperation =
    Pin<Box<dyn Future<Output = std::result::Result<AbandonmentCheck, NativeLifecycleErrorV1>>>>;

struct Scope {
    core: CoreContactAbandonmentResourcesV1,
    native: NativeFence,
    snapshot: snapshot::Fence,
    source: Rc<Cell<bool>>,
    selected: ContactJournalEntryV1,
}
impl Scope {
    fn check_read(&self, response: bool) -> Result<()> {
        if self.source.get() {
            return Err(LOST);
        }
        self.snapshot.check().map_err(|_| LOST)?;
        self.native.check(response)?;
        self.core.check_current().map_err(|_| LOST)?;
        self.native.check_state()?;
        self.snapshot.check().map_err(|_| LOST)
    }
    fn check(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        response: bool,
    ) -> Result<()> {
        self.core.check_completed_unlock(intent).map_err(|_| LOST)?;
        if !Weak::ptr_eq(
            &self.native.native,
            &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
        ) || native.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        intent
            .check_profile_owner(&native.check()?.attachment)
            .map_err(|_| LOST)?;
        self.core.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.check_read(response)
    }
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        response: bool,
    ) -> Result<()> {
        self.check(native, intent, response)?;
        native.check_unlock_intent(child, intent, Some(&self.native.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        self.check(native, intent, response)
    }
}

/// One fixed native check bound to the original published journal operation.
/// No arbitrary entry, query, result provider, native lease or clock renewal.
/// Actual queued/reply memory stays charged independently through final destruction.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileAbandonmentReadV1;
/// fn duplicate(v: &NativeProfileAbandonmentReadV1) { let _: NativeProfileAbandonmentReadV1 = v.clone(); }
/// ```
pub struct NativeProfileAbandonmentReadV1 {
    operation: Option<CheckOperation>,
    scope: Option<Scope>,
}
impl NativeProfileJournalV1 {
    // Scheduling only. Preparation independently consumes the exact original
    // request and rechecks actual native/child/desktop ownership before any read.
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(in super::super::super) fn matches_abandonment(
        &self,
        work: &CoreContactAbandonmentPreviewWorkV1,
    ) -> Result<bool> {
        work.matches_journal(&self.retained.as_ref().ok_or(LOST)?.scope.core)
            .map_err(|_| LOST)
    }

    /// Start preparation only for this exact published native journal selection.
    /// Does not enqueue until polled or install a normal consumer/intent/output path.
    /// # Errors
    /// Foreign or lost source/request/child/desktop, stale clocks or exhausted backing.
    pub fn begin_abandonment_preflight_v1(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactAbandonmentPreviewWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileAbandonmentReadV1> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            let read = self.prepare_abandonment(native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            self.check_owners(child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super) fn prepare_abandonment(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactAbandonmentPreviewWorkV1,
    ) -> Result<NativeProfileAbandonmentReadV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        retained
            .scope
            .core
            .check_data_charge(&retained.charge)
            .map_err(|_| LOST)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        if !work
            .matches_journal(&retained.scope.core)
            .map_err(|_| LOST)?
        {
            return Err(LOST);
        }
        // Charge before copying any selected metadata or allocating a native future.
        let core = work.reserve_native_resources().map_err(|_| LOST)?;
        let snapshot =
            snapshot::Fence::capture(native.controller.as_ref().ok_or(LOST)?).map_err(|_| LOST)?;
        let selected = core
            .with_operation_reference(|reference| {
                if !retained
                    .scope
                    .core
                    .is_published_reference(&reference)
                    .map_err(|_| LOST)?
                {
                    return Err(LOST);
                }
                retained
                    .scope
                    .core
                    .with_reserved_references(|names, _| {
                        let index = names
                            .iter()
                            .position(|n| n.opaque() == reference.opaque())
                            .ok_or(LOST)?;
                        retained
                            .entries
                            .get(index)
                            .ok_or(LOST)?
                            .copy_for_preflight()
                            .map_err(|_| LOST)
                    })
                    .map_err(|_| LOST)?
            })
            .map_err(|_| LOST)??;
        let scope = Scope {
            core,
            native: retained.scope.fence.clone(),
            snapshot,
            source: Rc::clone(&retained.revocation.0),
            selected,
        };
        let read = NativeProfileAbandonmentReadV1::from_scope(scope, native, intent)?;
        retained.check(native, intent)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check(native, intent, false)?;
        self.retained = Some(retained);
        Ok(read)
    }
}
impl NativeProfileAbandonmentReadV1 {
    fn from_scope(
        mut scope: Scope,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<Self> {
        scope.check(native, intent, false)?;
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(scope.core.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        scope.native.read.deadline = scope.native.read.deadline.min(deadline);
        let request = AbandonmentRead {
            entry: scope.selected.copy_for_preflight().map_err(|_| LOST)?,
            data: Some(scope.core.take_data_charge().map_err(|_| LOST)?),
        };
        let read = scope.native.read.clone();
        let operation = async move { read.execute_abandonment(request).await };
        let backing = abandonment_backing()
            .checked_add(NATIVE_JOURNAL_OPERATION_BYTES)
            .and_then(|n| n.checked_add(mem::size_of_val(&operation)))
            .and_then(|n| {
                n.checked_add(
                    mem::size_of::<Self>()
                        + mem::size_of::<RetainedCheck>()
                        + mem::size_of::<NativeProfileAbandonmentCheckV1>()
                        + 4096,
                )
            })
            .ok_or(LOST)?;
        if backing > scope.core.backing_limit() {
            return Err(LOST);
        }
        scope.check(native, intent, false)?;
        Ok(Self {
            operation: Some(Box::pin(operation)),
            scope: Some(scope),
        })
    }
    /// Poll with the same actual child, selected native owner, unlock and desktop.
    /// # Errors
    /// Original loss/release/expiry, potential write start, native refusal or wrong backing.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileAbandonmentCheckV1>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            let result = self.poll_native(cx, native, intent);
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(data))) => {
                let result = self.finish(data).and_then(|v| {
                    v.retained
                        .as_ref()
                        .ok_or(LOST)?
                        .scope
                        .check_child(child, native, intent, desktop, true)?;
                    Ok(v)
                });
                self.retire();
                Poll::Ready(result)
            }
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.retire();
                Poll::Ready(Err(LOST))
            }
        }
    }
    pub(in super::super) fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<AbandonmentCheck>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check(native, intent, false)?;
            let result = self.operation.as_mut().ok_or(LOST)?.as_mut().poll(cx);
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check(native, intent, false)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(data))) => Poll::Ready(Ok(data)),
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.retire();
                Poll::Ready(Err(LOST))
            }
        }
    }
    pub(in super::super) fn finish(
        &mut self,
        data: AbandonmentCheck,
    ) -> Result<NativeProfileAbandonmentCheckV1> {
        self.operation = None;
        let scope = self.scope.take().ok_or(LOST)?;
        scope.check_read(true)?;
        let charge = data.data.ok_or(LOST)?;
        scope.core.check_data_charge(&charge).map_err(|_| LOST)?;
        if !scope.selected.same_snapshot(data.checked.entry()) {
            return Err(LOST);
        }
        scope.check_read(true)?;
        Ok(NativeProfileAbandonmentCheckV1 {
            retained: Some(RetainedCheck {
                scope,
                data: data.checked,
                charge,
            }),
        })
    }
    fn retire(&mut self) {
        self.operation = None;
        self.scope = None;
    }
}
struct RetainedCheck {
    scope: Scope,
    data: crate::integration_evidence::ContactAbandonmentCheckV1,
    charge: CoreContactAbandonmentDataChargeV1,
}
impl RetainedCheck {
    fn check(&self, native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.scope.check(native, intent, true)?;
        self.scope
            .core
            .check_data_charge(&self.charge)
            .map_err(|_| LOST)?;
        self.scope.check_read(true)
    }
}
/// Retained exact checked entry under original native/core/publication restrictions.
/// Private output requires fixed delivery composition and continuous actual child/
/// desktop checks. No fresh authentication or mutation authority. Borrowing data
/// requires current owners; loss/unwind permanently retires this result.
/// Copies made by trusted callbacks cannot be retracted by later revocation.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileAbandonmentCheckV1;
/// fn duplicate(v: &NativeProfileAbandonmentCheckV1) { let _: NativeProfileAbandonmentCheckV1 = v.clone(); }
/// ```
pub struct NativeProfileAbandonmentCheckV1 {
    retained: Option<RetainedCheck>,
}
impl NativeProfileAbandonmentCheckV1 {
    /// Borrow the exact still-current Prepared entry, not a replay or mutation permit.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileAbandonmentCheckV1, NativeProfileLifecycleV1, ContactJournalEntryV1};
    /// use wobbegong_secure_client_session::{LinuxClientAttachmentV1, CoreUnlockIntentV1, TrustedDesktopWaylandV1};
    /// fn escape<'a>(v: &'a mut NativeProfileAbandonmentCheckV1, child: &mut LinuxClientAttachmentV1,
    /// native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1) -> &'a ContactJournalEntryV1 {
    ///     v.with_prepared_entry(child, native, intent, desktop, |entry| entry).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Original loss/release/expiry, potential native write or callback failure/unwind.
    pub fn with_prepared_entry<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prepare: impl for<'a> FnOnce(&'a ContactJournalEntryV1) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .scope
                .check_child(child, native, intent, desktop, true)?;
            let value = self.with_native_entry(native, intent, prepare)?;
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .scope
                .check_child(child, native, intent, desktop, true)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super) fn with_native_entry<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(&'a ContactJournalEntryV1) -> R,
    ) -> Result<R> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        let value = prepare(retained.data.entry());
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(value)
    }
    /// Refuse the exact original request without publishing a preview or intent.
    /// # Errors
    /// Already retired or original request loss.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.core.refuse_unavailable().map_err(|_| LOST)
    }
}
impl fmt::Debug for NativeProfileAbandonmentReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAbandonmentReadV1([redacted])")
    }
}
impl fmt::Debug for NativeProfileAbandonmentCheckV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAbandonmentCheckV1([redacted])")
    }
}
