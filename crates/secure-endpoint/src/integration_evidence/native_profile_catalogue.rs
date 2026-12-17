//! Fixed selected-native read under exact completed core request ownership.
use super::super::CatalogueRead;
use super::{
    Binding, FirstDeviceUnlockStateV1, NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1,
    Result,
};
use crate::integration_evidence::{
    ClientCatalogueReservationV1, ClientCatalogueResourcesV1, ClientConversationListV1,
    ClientConversationV1, NativeLifecycleErrorV1,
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
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::{command::UntrustedReferenceV1, response::UntrustedViewV1};
use wobbegong_secure_client_session::{
    CoreConversationListOutputFenceV1, CoreConversationListWorkV1, CoreUnlockIntentV1,
    LinuxClientAttachmentV1, TrustedDesktopWaylandV1,
};

const LOST: NativeProfileLifecycleErrorV1 = NativeProfileLifecycleErrorV1::Unavailable;
#[path = "native_profile_messages.rs"]
mod messages;
pub use messages::{NativeProfileMessagePageV1, NativeProfileMessageReadV1};

#[path = "native_profile_drafts.rs"]
mod drafts;
pub use drafts::{NativeProfileMessageDraftReadV1, NativeProfileMessageDraftV1};

type Operation = Pin<
    Box<dyn Future<Output = std::result::Result<ClientConversationListV1, NativeLifecycleErrorV1>>>,
>;

// Continuation inherits an irreversible native-loss observation as well as its
// original clocks. Core retirement is separate: a released old page's guard may
// fail without revoking a still-live successor. Every holder is precharged.
#[derive(Clone)]
struct NativeCatalogueFence {
    read: CatalogueRead,
    failed: Rc<Cell<bool>>,
}
impl NativeCatalogueFence {
    fn check_pending(&self) -> Result<()> {
        self.check(false)
    }

    fn check_response(&self) -> Result<()> {
        self.check(true)
    }

    fn check(&self, response: bool) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let unlocked = || self.read.status.borrow().state == FirstDeviceUnlockStateV1::Unlocked;
        if !unlocked()
            || (if response {
                self.read.check_response()
            } else {
                self.read.check_pending()
            })
            .is_err()
            || !unlocked()
        {
            self.failed.set(true);
            return Err(LOST);
        }
        Ok(())
    }
}

/// A single fixed native catalogue read, not a provider or output permission.
///
/// Constructed from an actual core request, its exact completed unlock, selected
/// native owner and checked child/desktop. It cannot accept a page, replacement
/// future, raw cursor, success flag or caller-selected native query. Every checked
/// poll requires those same live owners. The enclosing supervisor must still
/// drive source/account/membership monitoring and its ordinary core I/O fences.
///
/// This object holds only weak native selection/queue ownership, so it cannot
/// prolong custody, prevent cleanup or reopen a cancelled selection. The core
/// request's original BOOTTIME, captured native source/epoch, original operation
/// deadline and live native idle limit remain in force. Dropping work cancels the read
/// and abandons the core intake; that is not a native cleanup acknowledgement.
///
/// Its result retains these same fences around unpublished data/name bindings,
/// not a successful core terminal or private-output grant. The explicit
/// authenticated supervisor owns its concrete completion and continued checks.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileCatalogueReadV1;
/// fn duplicate(value: &NativeProfileCatalogueReadV1) -> NativeProfileCatalogueReadV1 { value.clone() }
/// ```
pub struct NativeProfileCatalogueReadV1 {
    // Destroy the receiver/future and any buffered data before releasing charge.
    operation: Option<Operation>,
    native: Weak<Binding>,
    // Move the original source/epoch/idle/deadline fence into the completed result.
    fence: Option<NativeCatalogueFence>,
    reservation: Option<ClientCatalogueReservationV1>,
}

impl NativeProfileLifecycleV1 {
    /// Prepare this exact selected owner's first catalogue read, without polling it.
    ///
    /// The request must belong to the supplied actual completed unlock, not an
    /// equal request number or profile ordinal. Child/startup/desktop checks are
    /// repeated by every `poll_checked` call; enclosing membership supervision
    /// remains required. Construction enqueues no native operation.
    /// # Errors
    /// Wrong/lost core, unlock, native owner, child or desktop; locked custody;
    /// original expiry, fixed backing overflow or ordinary budget exhaustion.
    pub fn begin_client_catalogue_v1(
        &self,
        child: &mut LinuxClientAttachmentV1,
        intent: &CoreUnlockIntentV1,
        work: CoreConversationListWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileCatalogueReadV1> {
        self.check_unlock_intent(child, intent, None)?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        let read = NativeProfileCatalogueReadV1::prepare(self, intent, work)?;
        read.check(child, self, intent, desktop)?;
        Ok(read)
    }
}

impl NativeProfileCatalogueReadV1 {
    // Fixed implementation seam for component tests; never accepts a replacement
    // native future/page or authentication flag. Public entry checks the child.
    pub(super) fn prepare(
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreConversationListWorkV1,
    ) -> Result<Self> {
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let binding = native.check()?;
        // Independently match the retained core selection owner, even in the
        // component seam. Equal descriptions must never substitute for lineage.
        intent
            .check_profile_owner(&binding.attachment)
            .map_err(|_| LOST)?;
        if native.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(LOST);
        }
        let (reservation, request) = ClientCatalogueReservationV1::begin(work).map_err(|_| LOST)?;
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(reservation.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        let (fence, operation) = native
            .controller
            .as_ref()
            .ok_or(LOST)?
            .list_client_conversations_before(request, deadline)
            .map_err(|_| LOST)?;
        Self::from_operation(
            native,
            intent,
            reservation,
            NativeCatalogueFence {
                read: fence,
                failed: Rc::new(Cell::new(false)),
            },
            operation,
        )
    }

    fn from_operation(
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        reservation: ClientCatalogueReservationV1,
        fence: NativeCatalogueFence,
        operation: impl Future<
            Output = std::result::Result<ClientConversationListV1, NativeLifecycleErrorV1>,
        > + 'static,
    ) -> Result<Self> {
        // Include the concrete future, wrapper and bounded queue/reply metadata
        // in addition to the retained native result and simultaneous view scratch.
        reservation
            .check_native_backing(
                mem::size_of_val(&operation)
                    + mem::size_of::<Self>()
                    + mem::size_of::<NativeProfileCatalogueV1>()
                    + 512,
            )
            .map_err(|_| LOST)?;
        let read = Self {
            operation: Some(Box::pin(operation)),
            native: Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
            fence: Some(fence),
            reservation: Some(reservation),
        };
        read.check_native(native, intent)?;
        Ok(read)
    }

    fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.reservation
            .as_ref()
            .ok_or(LOST)?
            .check_completed_unlock(intent)
            .map_err(|_| LOST)?;
        if self.operation.is_none()
            || !Weak::ptr_eq(
                &self.native,
                &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
            )
            || native.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        let binding = native.check()?;
        intent
            .check_profile_owner(&binding.attachment)
            .map_err(|_| LOST)?;
        super::CatalogueScope(self.native.clone()).check()?;
        self.reservation
            .as_ref()
            .ok_or(LOST)?
            .check_completed_unlock(intent)
            .map_err(|_| LOST)?;
        self.fence
            .as_ref()
            .ok_or(LOST)?
            .check_pending()
            .map_err(|_| LOST)
    }

    fn check(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_native(native, intent)?;
        native.check_unlock_intent(child, intent, Some(&self.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        self.check_native(native, intent)
    }

    /// Poll only the captured fixed operation under its same actual owners.
    ///
    /// This borrows neither native owner nor child between polls, allowing their
    /// supervision/cleanup to continue. It grants no output authority; callers
    /// must retain normal source/account/membership checks around this method.
    /// No repoll after completion can restart or consume another operation.
    /// # Errors
    /// Any owner substitution/loss, original deadline, native refusal or malformed
    /// result retires this operation and its unfinished core work without retry.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileCatalogueV1>> {
        let result: Result<_> = (|| {
            self.check(child, native, intent, desktop)?;
            let result = self.poll_native(cx, native, intent);
            self.check(child, native, intent, desktop)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(page))) => {
                let result = (|| {
                    let catalogue = self.finish(page)?;
                    catalogue.check(child, native, intent, desktop)?;
                    Ok(catalogue)
                })();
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
    ) -> Poll<Result<ClientConversationListV1>> {
        self.check_native(native, intent)?;
        let result = self.operation.as_mut().ok_or(LOST)?.as_mut().poll(cx);
        self.check_native(native, intent)?;
        result.map(|result| result.map_err(|_| LOST))
    }

    pub(super) fn finish(
        &mut self,
        page: ClientConversationListV1,
    ) -> Result<NativeProfileCatalogueV1> {
        self.operation = None;
        let reservation = self.reservation.take().ok_or(LOST)?;
        let fence = self.fence.take().ok_or(LOST)?;
        fence.check_response().map_err(|_| LOST)?;
        let resources = reservation.bind(page).map_err(|_| LOST)?;
        fence.check_response().map_err(|_| LOST)?;
        Ok(NativeProfileCatalogueV1 {
            retained: Some(RetainedCatalogue {
                native: self.native.clone(),
                fence,
                revoked: Rc::new(Cell::new(false)),
                resources,
            }),
        })
    }

    fn retire(&mut self) {
        self.operation = None;
        self.fence = None;
        self.reservation = None;
    }
}

impl fmt::Debug for NativeProfileCatalogueReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileCatalogueReadV1([redacted])")
    }
}

// Weak checks are destroyed before the data owner releases its backing charge.
// The resource owner itself drops its data/cursor before releasing that charge.
struct RetainedCatalogue {
    native: Weak<Binding>,
    fence: NativeCatalogueFence,
    // Shared only with charged restrictions, not a native owner or result clone.
    // The existing fixed metadata allowance covers this small Rc allocation.
    revoked: Rc<Cell<bool>>,
    resources: ClientCatalogueResourcesV1,
}

impl RetainedCatalogue {
    fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        if self.revoked.get() {
            return Err(LOST);
        }
        self.resources
            .check_completed_unlock(intent)
            .map_err(|_| LOST)?;
        if !Weak::ptr_eq(
            &self.native,
            &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
        ) || native.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        let binding = native.check()?;
        intent
            .check_profile_owner(&binding.attachment)
            .map_err(|_| LOST)?;
        super::CatalogueScope(self.native.clone()).check()?;
        self.resources
            .check_completed_unlock(intent)
            .map_err(|_| LOST)?;
        // Registry/core checks can perform filesystem work. Check the native
        // clocks last, so slow observations cannot extend idle/read admission.
        self.fence.check_response().map_err(|_| LOST)
    }
}

/// Retained, revocable preparation from one actual selected-native read.
///
/// Only the fixed reader constructs this non-cloneable result. It exposes no raw
/// page/resources, continuation extraction or caller-data success setter.
/// Checked lookup borrows only the exact descriptor whose name remains published
/// by its core; it does not authorize a native message read or transfer ownership.
/// Its fixed `record_completion` method joins only its own retained result to
/// the exact child/core; the explicit authenticated supervisor retains the driver.
/// It keeps the original request charge, completed unlock, weak selected owner,
/// captured native source/epoch, operation deadline and live idle checks. Keeping
/// it cannot keep a native store lease alive or renew the original deadline.
///
/// This is NOT private-output admission. Borrowed syntax is inert preparation;
/// callbacks must not publish it. Enclosing account/membership/source supervision,
/// charged response storage and checks at actual output remain required. A late
/// refusal cannot retract callback copies, screenshots or other OS observations.
/// Default locked launchers do not install this path; production stays disabled.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileCatalogueV1;
/// fn duplicate(value: &NativeProfileCatalogueV1) -> NativeProfileCatalogueV1 { value.clone() }
/// ```
pub struct NativeProfileCatalogueV1 {
    retained: Option<RetainedCatalogue>,
}

impl NativeProfileCatalogueV1 {
    // Routing observations only; the driver brackets them with actual owner
    // checks and the fixed preparation independently validates the full binding.
    pub(in super::super) fn matches_continuation(
        &self,
        work: &CoreConversationListWorkV1,
    ) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .matches_continuation(work)
            .map_err(|_| LOST)
    }

    pub(in super::super) fn matches_message(
        &self,
        work: &wobbegong_secure_client_session::CoreMessagePageWorkV1,
    ) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .matches_message(work)
            .map_err(|_| LOST)
    }

    /// Transfer this page's actual cursor to its exact accepted next-page request.
    ///
    /// Old conversation references remain owned here; the new read owns its own
    /// request, backing and result. The cursor is moved once, never reconstructed
    /// from GUI bytes. Source/epoch, original native deadline and live idle checks
    /// are inherited; neither transfer nor later polling renews them. Enclosing
    /// account/membership supervision and actual-output checks remain required.
    /// # Errors
    /// Foreign/repeated request, lost original owner, child/desktop or clocks,
    /// locked custody or exhausted backing. Failure permanently retires this page.
    pub fn begin_continuation_checked(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreConversationListWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileCatalogueReadV1> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let read = self.prepare_continuation(native, intent, work)?;
            self.check(child, native, intent, desktop)?;
            read.check(child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Same exact transfer for component tests, omitting only child/desktop entry.
    pub(super) fn prepare_continuation(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreConversationListWorkV1,
    ) -> Result<NativeProfileCatalogueReadV1> {
        let mut retained = self.retained.take().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let (reservation, request) =
            ClientCatalogueReservationV1::begin_continuation(work, &mut retained.resources)
                .map_err(|_| LOST)?;
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(reservation.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        let mut fence = retained.fence.clone();
        fence.read.deadline = fence.read.deadline.min(deadline);
        fence.check_response().map_err(|_| LOST)?;
        let read = NativeProfileCatalogueReadV1::from_operation(
            native,
            intent,
            reservation,
            fence.clone(),
            fence.read.execute(request),
        )?;
        retained.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(read)
    }

    /// Check a published conversation/cursor name against this exact native owner.
    ///
    /// False means unknown, unpublished, unused, released or wrong-kind syntax.
    /// True is an immediate lookup observation, never a reusable permit or proof
    /// of fresh human admission. No cursor is extracted and no query is started.
    /// Actual child/desktop, native and original request fences bracket the check.
    /// # Errors
    /// Owner/source/clock loss or inconsistent binding permanently retires this
    /// result. Later use must repeat all checks; no native lease is prolonged.
    pub fn contains_checked_reference(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        reference: &UntrustedReferenceV1<'_>,
    ) -> Result<bool> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let found = self.contains_native_reference(native, intent, reference)?;
            self.check(child, native, intent, desktop)?;
            Ok(found)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // The same fixed lookup with only actual child/desktop composition omitted.
    pub(super) fn contains_native_reference(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        reference: &UntrustedReferenceV1<'_>,
    ) -> Result<bool> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        let found = retained
            .resources
            .is_published_reference(reference)
            .map_err(|_| LOST)?;
        retained.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(found)
    }

    /// Borrow only the original descriptor bound to a currently published name.
    ///
    /// Unknown/unpublished/released/wrong-kind references return None without
    /// calling preparation. The descriptor cannot escape this borrow. The callback
    /// must only prepare data: this is NOT message-read/send or private-output
    /// permission, and a late refusal cannot undo callback/OS copies or effects.
    /// Native and exact core lookup checks run before/after preparation, followed
    /// by actual child/desktop checks. No query, new name or clock is created.
    /// # Errors
    /// Any original scope loss or release during preparation retires this result
    /// and drops the prepared value; callback unwind also abandons it permanently.
    ///
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{
    ///     NativeProfileCatalogueV1, NativeProfileLifecycleV1, ClientConversationV1,
    /// };
    /// use wobbegong_secure_client_session::{LinuxClientAttachmentV1, CoreUnlockIntentV1, TrustedDesktopWaylandV1};
    /// use wobbegong_secure_client_contract::command::UntrustedReferenceV1;
    /// fn escape<'a>(catalogue: &'a mut NativeProfileCatalogueV1, child: &mut LinuxClientAttachmentV1,
    ///     native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1,
    ///     desktop: &TrustedDesktopWaylandV1, reference: &UntrustedReferenceV1<'_>) -> &'a ClientConversationV1 {
    ///     catalogue.with_checked_conversation(child, native, intent, desktop, reference, |value| value).unwrap().unwrap()
    /// }
    /// ```
    pub fn with_checked_conversation<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl FnOnce(&ClientConversationV1) -> R,
    ) -> Result<Option<R>> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let value = self.with_native_conversation(native, intent, reference, prepare)?;
            self.check(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    pub(super) fn with_native_conversation<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl FnOnce(&ClientConversationV1) -> R,
    ) -> Result<Option<R>> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        let value = retained
            .resources
            .with_published_conversation(reference, |conversation| {
                retained.check_native(native, intent)?;
                let value = prepare(conversation);
                retained.check_native(native, intent)?;
                Ok(value)
            })
            .map_err(|_| LOST)?
            .transpose()?;
        retained.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(value)
    }

    /// Observe core resource retirement so the driver can drop this owner.
    /// This does not check native authority or permit another read/output.
    /// # Errors
    /// Failed/abandoned core ownership or an already closed result.
    pub fn is_core_current(&self) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .core_is_current()
            .map_err(|_| LOST)
    }
    /// Stage this actual retained native result on its exact supervised child.
    ///
    /// No caller data, replacement operation or success flag enters. Four fixed
    /// charged native/request constraints cover terminal, ready, delivery and
    /// retained references. The core alone encodes records and publishes names
    /// after accepted delivery. Keep this owner until resources are retired;
    /// dropping it early revokes pending/queued output. It holds no native lease.
    /// Continuous account/source/child/desktop supervision remains required:
    /// queue acceptance is not peer receipt, human admission or GUI acceptance.
    /// # Errors
    /// Any foreign/stale owner, repeated completion, deadline/budget failure or
    /// core refusal permanently retires this result. Production stays disabled.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            self.record_with(native, intent, |reservation, view, constraints| {
                child
                    .record_owned_catalogue_completion(reservation, &view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            self.check(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Component evidence joins real encrypted core/client pipes but does not
    // stand in for the public method's actual child/desktop supervision.
    #[cfg(test)]
    pub(super) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(native, intent, |reservation, view, constraints| {
            core.record_owned_catalogue_completion(reservation, &view, constraints)
                .map_err(|_| LOST)
        })
    }

    fn record_with(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &wobbegong_secure_client_session::CoreConversationListReservationV1,
            UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        let constraints = [
            self.native_output_constraint(native, intent)?,
            self.native_output_constraint(native, intent)?,
            self.native_output_constraint(native, intent)?,
            self.native_output_constraint(native, intent)?,
        ];
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        retained
            .resources
            .with_core_view(|reservation, view| {
                retained.check_native(native, intent)?;
                record(reservation, view, constraints)?;
                retained.check_native(native, intent)
            })
            .map_err(|_| LOST)??;
        retained.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }

    /// Produce a charged narrowing constraint for the original native/core scope.
    ///
    /// Checks this same actual child, desktop, native owner and completed unlock
    /// before and after construction. The returned constraint retains only weak
    /// native selection/queue references and charged request metadata, never the
    /// catalogue result or a native lease. Dropping/refusing this result revokes
    /// it without core/native polling. Errors permanently retire this result.
    ///
    /// This is NOT private-output admission. It binds neither bytes nor transport
    /// and cannot publish names or grant successful core completion. Supervision
    /// must still check child/desktop/account/membership around actual I/O; the
    /// callback observes native/core lifetime only. Encoded delivery requires its
    /// own charge. Only the explicit authenticated supervisor joins this path.
    /// # Errors
    /// Lost/foreign owner, original expiry, closed result or exhausted backing.
    pub fn output_constraint(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<TlsOutputConstraintV1> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let constraint = self.native_output_constraint(native, intent)?;
            self.check(child, native, intent, desktop)?;
            Ok(constraint)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Fixed component seam. No caller-supplied scope, callback, result or clock.
    pub(super) fn native_output_constraint(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<TlsOutputConstraintV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        let core = retained
            .resources
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = NativeCatalogueOutput {
            fence: retained.fence.clone(),
            revoked: Rc::clone(&retained.revoked),
            core,
        };
        output.check()?;
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        // Include the exact closure and queue wrapper, plus fixed allocation
        // metadata. No caller-provided budget or uncharged native Rc is retained.
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512 > limit {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        retained.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(constraint)
    }

    pub(in super::super) fn check(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let retained = self.retained.as_ref().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        native.check_unlock_intent(child, intent, Some(&retained.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        retained.check_native(native, intent)
    }

    /// Prepare literal syntax only while the original native/request scope lives.
    ///
    /// The same actual child/desktop and native/unlock owners are checked before
    /// and after preparation. Checks do not reset deadlines or perform output.
    /// Any failure permanently retires this result. Callback unwind also drops
    /// the owned data and abandons unfinished work; no panic is suppressed.
    /// # Errors
    /// Wrong/retired owner, child or desktop, original expiry, native source/epoch/
    /// idle loss, invalid resources, or previously retired result. No callback is
    /// invoked on a failed precheck. Late refusal cannot undo callback effects.
    pub fn with_checked_view<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prepare: impl FnOnce(UntrustedViewV1<'_>) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let value = self.with_native_view(native, intent, prepare)?;
            self.check(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Component seam uses the same exact native/request fences as the public
    // method; only actual child/desktop composition is absent from these tests.
    pub(super) fn with_native_view<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl FnOnce(UntrustedViewV1<'_>) -> R,
    ) -> Result<R> {
        // Temporarily moving the sole owner ensures every error/unwind drops its
        // data and charge. Restore only after the unchanged original fences pass.
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check_native(native, intent)?;
        let value = retained
            .resources
            .with_view(|view| {
                // Repeat at the actual callback edge, after the data/name
                // preparation checks and allocation, not merely before them.
                retained.check_native(native, intent)?;
                let value = prepare(view);
                retained.check_native(native, intent)?;
                Ok(value)
            })
            .map_err(|_| LOST)??;
        retained.check_native(native, intent)?;
        self.retained = Some(retained);
        Ok(value)
    }

    /// Discard the result and request only the fixed Unavailable terminal.
    ///
    /// A refusal need not preserve native-read eligibility, but the original
    /// core work must still be current. This never authorizes successful output.
    /// # Errors
    /// Previously retired result, cancelled/expired request or lost core scope.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let RetainedCatalogue {
            native,
            fence,
            revoked,
            resources,
        } = self.retained.take().ok_or(LOST)?;
        revoked.set(true);
        drop(native);
        drop(fence);
        drop(revoked);
        resources.refuse_unavailable().map_err(|_| LOST)
    }
}

impl fmt::Debug for NativeProfileCatalogueV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileCatalogueV1([redacted])")
    }
}

// Drop native watch/weak-allocation references before releasing their charge.
struct NativeCatalogueOutput {
    fence: NativeCatalogueFence,
    revoked: Rc<Cell<bool>>,
    core: CoreConversationListOutputFenceV1,
}

impl NativeCatalogueOutput {
    fn check(&self) -> Result<()> {
        if self.revoked.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.core.check_current().map_err(|_| LOST)?;
            self.check_native()?;
            self.core.check_current().map_err(|_| LOST)?;
            // Native clocks follow the core/registry filesystem observations.
            self.check_native()
        })();
        if result.is_err() {
            self.revoked.set(true);
        }
        result
    }

    fn check_native(&self) -> Result<()> {
        // Check actual unlocked state around filesystem work and propagate only
        // native failure through the inherited fence, never core-only retirement.
        self.fence.check_response()
    }
}
