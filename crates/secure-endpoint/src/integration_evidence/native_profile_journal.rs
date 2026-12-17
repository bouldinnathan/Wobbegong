//! Fixed selected-native journal read and retained projection; no output grant.
use super::super::{
    CatalogueRead,
    contact_recovery::{JournalPage, JournalRead, NATIVE_JOURNAL_OPERATION_BYTES, journal_backing},
};
use super::{
    Binding, FirstDeviceUnlockStateV1, NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1,
    Result,
};
use crate::integration_evidence::{
    ContactJournalCursorV1, ContactJournalEntryV1, ContactJournalRequestV1, NativeLifecycleErrorV1,
};
use std::{
    cell::Cell,
    fmt,
    future::Future,
    mem,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
};
use wobbegong_secure_client_contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{
        ContactOperationEntriesV1, ContactOperationEntryV1, ContactOperationPhaseV1,
        UntrustedViewV1,
    },
};
use wobbegong_secure_client_session::{
    CoreContactJournalDataChargeV1, CoreContactJournalReservationV1, CoreContactJournalWorkV1,
    CoreUnlockIntentV1, LinuxClientAttachmentV1, TrustedDesktopWaylandV1,
};
use wobbegong_secure_repository::ContactConfirmationPhaseV1;

#[path = "native_profile_journal_abandonment.rs"]
mod abandonment;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(in super::super) use abandonment::AuthenticationFence;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(in crate::integration_evidence) use abandonment::ConfirmedAbandonment;
pub use abandonment::{
    NativeProfileAbandonmentCheckV1, NativeProfileAbandonmentConfirmationV1,
    NativeProfileAbandonmentReadV1,
};

const LOST: NativeProfileLifecycleErrorV1 = NativeProfileLifecycleErrorV1::Unavailable;
#[path = "native_profile_journal_continuation.rs"]
mod continuation;
#[path = "native_profile_journal_delivery.rs"]
mod delivery;
type Operation =
    Pin<Box<dyn Future<Output = std::result::Result<JournalPage, NativeLifecycleErrorV1>>>>;

#[derive(Clone)]
struct NativeFence {
    native: Weak<Binding>,
    read: CatalogueRead,
    failed: Rc<Cell<bool>>,
}
impl NativeFence {
    fn check(&self, response: bool) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            super::CatalogueScope(self.native.clone()).check()?;
            if self.read.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
                return Err(LOST);
            }
            if response {
                self.read.check_response()
            } else {
                self.read.check_pending()
            }
            .map_err(|_| LOST)
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
    fn check_state(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            if self.read.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
                return Err(LOST);
            }
            super::super::check_response_state(
                &self.read.observations,
                &self.read.status,
                self.read.revision,
                self.read.epoch,
                self.read.deadline,
            )
            .map_err(|_| LOST)
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}
struct Scope {
    fence: NativeFence,
    core: CoreContactJournalReservationV1,
}
impl Scope {
    fn check(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        response: bool,
    ) -> Result<()> {
        self.core.check_completed_unlock(intent).map_err(|_| LOST)?;
        if !Weak::ptr_eq(
            &self.fence.native,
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
    fn check_read(&self, response: bool) -> Result<()> {
        self.fence.check(response)?;
        // Final original BOOTTIME and native clocks follow filesystem observations.
        self.core.check_current().map_err(|_| LOST)?;
        self.fence.check_state()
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
        native.check_unlock_intent(child, intent, Some(&self.fence.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        self.check(native, intent, response)
    }
}

/// One fixed journal read of the exact accepted first-page or continuation request.
///
/// No caller supplies a page, future, native query, cursor, references or provider.
/// Original request BOOTTIME, native source/epoch/idle/deadline, selected owner and
/// actual child/desktop checks remain required around every public poll and use.
/// Only weak native ownership survives. Dropping this read abandons core intake;
/// memory remains charged while an actual queued job or buffered reply survives.
/// This grants no private output, historical replay or contact abandonment.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileJournalReadV1;
/// fn duplicate(value: &NativeProfileJournalReadV1) -> NativeProfileJournalReadV1 { value.clone() }
/// ```
pub struct NativeProfileJournalReadV1 {
    operation: Option<Operation>,
    scope: Option<Scope>,
}
impl NativeProfileLifecycleV1 {
    /// Prepare the exact first-page request under this actual selected owner.
    /// Construction does not enqueue work or install an ordinary consumer.
    /// # Errors
    /// Foreign/lost child, desktop, unlock, owner, original clock or data budget.
    pub fn begin_client_contact_journal_v1(
        &self,
        child: &mut LinuxClientAttachmentV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactJournalWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileJournalReadV1> {
        self.check_unlock_intent(child, intent, None)?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        let read = NativeProfileJournalReadV1::prepare(self, intent, work)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check_child(child, self, intent, desktop, false)?;
        Ok(read)
    }
}
impl NativeProfileJournalReadV1 {
    // Fixed component seam, not a public source/desktop or provider substitute.
    pub(super) fn prepare(
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactJournalWorkV1,
    ) -> Result<Self> {
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        intent
            .check_profile_owner(&native.check()?.attachment)
            .map_err(|_| LOST)?;
        if native.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(LOST);
        }
        if work.is_continuation().map_err(|_| LOST)? {
            return Err(LOST);
        }
        let core = work.reserve_journal_resources().map_err(|_| LOST)?;
        let read = CatalogueRead::new(native.controller.as_ref().ok_or(LOST)?).map_err(|_| LOST)?;
        let scope = Scope {
            fence: NativeFence {
                native: Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
                read,
                failed: Rc::new(Cell::new(false)),
            },
            core,
        };
        Self::from_scope(scope, ContactJournalRequestV1::first(), native, intent)
    }
    fn from_scope(
        mut scope: Scope,
        request: ContactJournalRequestV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<Self> {
        scope.check(native, intent, false)?;
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(scope.core.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        scope.fence.read.deadline = scope.fence.read.deadline.min(deadline);
        let request = JournalRead {
            request,
            data: Some(scope.core.take_data_charge().map_err(|_| LOST)?),
        };
        let read = scope.fence.read.clone();
        let operation = async move { read.execute_journal(request).await };
        let backing = journal_backing()
            .checked_add(NATIVE_JOURNAL_OPERATION_BYTES)
            .and_then(|n| n.checked_add(mem::size_of_val(&operation)))
            .and_then(|n| {
                n.checked_add(
                    mem::size_of::<Self>()
                        + mem::size_of::<Retained>()
                        + mem::size_of::<NativeProfileJournalV1>()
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
    /// Poll only with this read's actual current child, native owner, unlock and desktop.
    /// # Errors
    /// Lost/substituted owners, original expiry, native refusal or wrong data charge.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileJournalV1>> {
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
                let result = self.finish(data).and_then(|value| {
                    value
                        .retained
                        .as_ref()
                        .ok_or(LOST)?
                        .scope
                        .check_child(child, native, intent, desktop, true)?;
                    Ok(value)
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
    pub(super) fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<JournalPage>> {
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
    pub(super) fn finish(&mut self, data: JournalPage) -> Result<NativeProfileJournalV1> {
        self.operation = None;
        let scope = self.scope.take().ok_or(LOST)?;
        scope.core.check_current().map_err(|_| LOST)?;
        scope.check_read(true)?;
        let charge = data.data.ok_or(LOST)?;
        scope.core.check_data_charge(&charge).map_err(|_| LOST)?;
        let (entries, cursor) = data.page.into_parts();
        if entries.capacity() > 32
            || entries.len() > 32
            || (cursor.is_some() && entries.len() != 32)
        {
            return Err(LOST);
        }
        scope.core.check_current().map_err(|_| LOST)?;
        scope.check_read(true)?;
        Ok(NativeProfileJournalV1 {
            retained: Some(Retained {
                entries,
                cursor,
                charge,
                scope,
                revocation: Revocation(Rc::new(Cell::new(false))),
            }),
        })
    }
    fn retire(&mut self) {
        self.operation = None;
        self.scope = None;
    }
}

struct Retained {
    entries: Vec<ContactJournalEntryV1>,
    cursor: Option<ContactJournalCursorV1>,
    charge: CoreContactJournalDataChargeV1,
    scope: Scope,
    revocation: Revocation,
}
struct Revocation(Rc<Cell<bool>>);
impl Drop for Revocation {
    fn drop(&mut self) {
        self.0.set(true);
    }
}
impl Retained {
    fn check(&self, native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1) -> Result<()> {
        if self.revocation.0.get() {
            return Err(LOST);
        }
        self.scope.check(native, intent, true)
    }
}

/// Exact native journal data/cursor under the original request and weak native fences.
///
/// Literal projection contains only core-issued unpublished names, peer commitments
/// and historical phases. Native journal IDs, anchors and old ceremony contexts are
/// not exposed. The fixed completion adapter supplies checked core bookkeeping;
/// no arbitrary successful result, output permission or abandonment is granted.
/// Failed or unwinding preparation irreversibly destroys retained data and request
/// ownership; plaintext already copied by a trusted callback cannot be retracted.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileJournalV1;
/// fn duplicate(value: &NativeProfileJournalV1) -> NativeProfileJournalV1 { value.clone() }
/// ```
pub struct NativeProfileJournalV1 {
    retained: Option<Retained>,
}
impl NativeProfileJournalV1 {
    // Non-consuming routing only. The supervisor checks actual owners around it;
    // the fixed continuation independently claims the exact predecessor and cursor.
    pub(in super::super) fn matches_continuation(
        &self,
        work: &CoreContactJournalWorkV1,
    ) -> Result<bool> {
        work.is_continuation_of(&self.retained.as_ref().ok_or(LOST)?.scope.core)
            .map_err(|_| LOST)
    }
    /// Observe normal core disposal; false permits only dropping this result.
    /// # Errors
    /// Missing data, abandonment, cancellation or original expiry while still active.
    pub fn is_core_current(&self) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .scope
            .core
            .is_core_current()
            .map_err(|_| LOST)
    }
    /// Borrow a bounded literal view under the same actual child/desktop and owners.
    /// No new query, cursor extraction, successful terminal or reference grant occurs.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileJournalV1, NativeProfileLifecycleV1};
    /// use wobbegong_secure_client_session::{CoreUnlockIntentV1, LinuxClientAttachmentV1, TrustedDesktopWaylandV1};
    /// use wobbegong_secure_client_contract::response::UntrustedViewV1;
    /// fn escape<'a>(value: &'a mut NativeProfileJournalV1, child: &mut LinuxClientAttachmentV1,
    ///     native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1) -> &'a [u8; 32] {
    ///     value.with_view(child, native, intent, desktop, |view| {
    ///         let UntrustedViewV1::ContactOperationList { entries, .. } = view else { panic!() };
    ///         entries.get(0).unwrap().peer_identity
    ///     }).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Lost/substituted original owners, failed charge binding, expiry or retired data.
    pub fn with_view<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prepare: impl for<'a> FnOnce(&'a UntrustedViewV1<'a>) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .scope
                .check_child(child, native, intent, desktop, true)?;
            let value = self.with_native_view(native, intent, prepare)?;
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
    pub(super) fn with_native_view<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(&'a UntrustedViewV1<'a>) -> R,
    ) -> Result<R> {
        self.with_native_resources(native, intent, |_, view| prepare(view))
    }
    fn with_native_resources<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(&CoreContactJournalReservationV1, &'a UntrustedViewV1<'a>) -> R,
    ) -> Result<R> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        retained
            .scope
            .core
            .check_data_charge(&retained.charge)
            .map_err(|_| LOST)?;
        let mut peers = [[0_u8; 32]; 32];
        for (peer, entry) in peers.iter_mut().zip(&retained.entries) {
            *peer = entry.binding().peer_identity().as_bytes();
        }
        let value = retained
            .scope
            .core
            .with_reserved_references(|names, cursor| {
                let mut entries = Vec::with_capacity(32);
                for (index, entry) in retained.entries.iter().enumerate() {
                    let phase = match entry.phase() {
                        ContactConfirmationPhaseV1::Prepared => ContactOperationPhaseV1::Prepared,
                        ContactConfirmationPhaseV1::Applied => ContactOperationPhaseV1::Applied,
                        ContactConfirmationPhaseV1::AlreadyApplied => {
                            ContactOperationPhaseV1::AlreadyApplied
                        }
                        ContactConfirmationPhaseV1::Abandoned => ContactOperationPhaseV1::Abandoned,
                    };
                    entries.push(ContactOperationEntryV1 {
                        operation: UntrustedReferenceV1::new(
                            ReferenceKindV1::ContactOperation,
                            names[index].opaque(),
                        )
                        .map_err(|_| LOST)?,
                        ordinal: u8::try_from(index + 1).map_err(|_| LOST)?,
                        peer_identity: &peers[index],
                        phase,
                    });
                }
                let view = UntrustedViewV1::ContactOperationList {
                    entries: ContactOperationEntriesV1::new(&entries).map_err(|_| LOST)?,
                    cursor: retained.cursor.as_ref().map(|_| cursor),
                };
                retained.check(native, intent)?;
                let value = prepare(&retained.scope.core, &view);
                retained.check(native, intent)?;
                Ok(value)
            })
            .map_err(|_| LOST)??;
        retained
            .scope
            .core
            .check_data_charge(&retained.charge)
            .map_err(|_| LOST)?;
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(value)
    }
    /// Refuse the exact pending request without publishing names or a successful view.
    /// # Errors
    /// Lost or previously consumed original request ownership.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.core.refuse_unavailable().map_err(|_| LOST)
    }
}
impl fmt::Debug for NativeProfileJournalReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileJournalReadV1([redacted])")
    }
}
impl fmt::Debug for NativeProfileJournalV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileJournalV1([redacted])")
    }
}
