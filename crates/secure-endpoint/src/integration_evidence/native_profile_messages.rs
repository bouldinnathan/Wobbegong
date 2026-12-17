//! Fixed message read from the exact published native catalogue descriptor.
use super::{
    Binding, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeCatalogueFence,
    NativeLifecycleErrorV1, NativeProfileCatalogueV1, NativeProfileLifecycleV1, Result,
    TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{
    ClientMessageViewV1, MAX_DM_TEXT_EVENT_BYTES_V1, MAX_MESSAGE_PAGE_BYTES_V1,
    MAX_MESSAGE_PAGE_ITEMS_V1, MessagePageCursorV1, MessagePageRequestV1, MessagePageV1,
    StoredMessageV1,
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
use wobbegong_secure_client_contract::response::{MessageItemV1, UntrustedViewV1};
use wobbegong_secure_client_session::{
    CoreMessagePageOutputFenceV1, CoreMessagePageReservationV1, CoreMessagePageWorkV1,
};

type MessageOperation =
    Pin<Box<dyn Future<Output = std::result::Result<MessagePageV1, NativeLifecycleErrorV1>>>>;

// No native lease or catalogue data is cloned. The original parent must still
// be supplied and checked at each use; dropping it invalidates core publication.
struct Scope {
    native: Weak<Binding>,
    fence: NativeCatalogueFence,
    parent_revoked: Rc<Cell<bool>>,
    // Destroy every native watcher/data owner before releasing its fixed charge.
    work: CoreMessagePageReservationV1,
}
impl Scope {
    // Fixed typed query only. Keep the inherited native clock while additionally
    // narrowing it to the successor's original core deadline.
    fn into_read(mut self, request: MessagePageRequestV1) -> Result<NativeProfileMessageReadV1> {
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(self.work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        self.fence.read.deadline = self.fence.read.deadline.min(deadline);
        self.fence.check_response()?;
        let backing = self
            .work
            .with_conversation_reference(|_, count| backing_bound(count))
            .map_err(|_| LOST)?;
        let charge = self.work.reserve_native_data().map_err(|_| LOST)?;
        let operation = self
            .fence
            .read
            .clone()
            .execute_charged_messages(request, charge);
        if backing
            .checked_add(mem::size_of_val(&operation))
            .is_none_or(|size| size > self.work.backing_limit())
        {
            return Err(LOST);
        }
        Ok(NativeProfileMessageReadV1 {
            operation: Some(Box::pin(operation)),
            scope: Some(self),
        })
    }

    fn check(
        &self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let parent = catalogue.retained.as_ref().ok_or(LOST)?;
        if self.parent_revoked.get()
            || !Rc::ptr_eq(&self.parent_revoked, &parent.revoked)
            || !Weak::ptr_eq(&self.native, &parent.native)
        {
            return Err(LOST);
        }
        self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        parent
            .resources
            .check_message_work(&self.work)
            .map_err(|_| LOST)?;
        parent.check_native(native, intent)?;
        self.work.check_current().map_err(|_| LOST)?;
        // Native clocks follow all potentially slow core/registry observations.
        self.fence.check_response()
    }

    fn check_child(
        &self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check(catalogue, native, intent)?;
        catalogue.check(child, native, intent, desktop)?;
        self.check(catalogue, native, intent)
    }
}

/// One fixed native message query under its exact accepted core request.
///
/// Only an original retained catalogue can construct this object. No provider,
/// raw selector, replacement page, cursor or success flag enters. It retains
/// the original native/core clocks, weak owner and sticky native-loss fence.
/// Every poll requires the same parent, child, native owner, unlock and desktop.
/// Enclosing source/account/membership supervision remains mandatory.
///
/// This is staged read/result ownership, not private-output admission. No normal
/// launcher installs a consumer; abandoning live unfinished work closes intake.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileMessageReadV1;
/// fn duplicate(value: &NativeProfileMessageReadV1) -> NativeProfileMessageReadV1 { value.clone() }
/// ```
pub struct NativeProfileMessageReadV1 {
    operation: Option<MessageOperation>,
    scope: Option<Scope>,
}

impl NativeProfileCatalogueV1 {
    /// Read the exact published conversation named by the accepted message work.
    ///
    /// Preparation enqueues nothing. It derives the fixed query from this page's
    /// original descriptor and accepted count, never from a caller-selected ID.
    /// Both the original parent deadline and the message deadline are retained.
    /// # Errors
    /// Foreign/released work or parent, lost owners/desktop, locked custody,
    /// original expiry or insufficient precharged backing. Failure retires parent.
    pub fn begin_message_page_checked(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileMessageReadV1> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let read = self.prepare_message(native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(self, child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Component seam omits only actual child/desktop composition. It uses the
    // same fixed operation, never an injected result or native-authorization flag.
    pub(in super::super) fn prepare_message(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
    ) -> Result<NativeProfileMessageReadV1> {
        let parent = self.retained.take().ok_or(LOST)?;
        parent.check_native(native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        if work.is_continuation().map_err(|_| LOST)? {
            return Err(LOST);
        }
        let work = work.reserve_message_resources().map_err(|_| LOST)?;
        let request = parent
            .resources
            .with_message_conversation(&work, |conversation, count| {
                MessagePageRequestV1::for_conversation(conversation, count, None)
            })
            .map_err(|_| LOST)?
            .map_err(|_| LOST)?;
        let read = Scope {
            native: parent.native.clone(),
            fence: parent.fence.clone(),
            parent_revoked: Rc::clone(&parent.revoked),
            work,
        }
        .into_read(request)?;
        parent.check_native(native, intent)?;
        self.retained = Some(parent);
        if let Err(error) = read.scope.as_ref().ok_or(LOST)?.check(self, native, intent) {
            self.retained = None;
            return Err(error);
        }
        Ok(read)
    }
}

// Conservatively cover both bounded body buffers, simultaneous native and
// literal vectors/scratch, exact wrapper types, and small allocation metadata.
// Output encoding/transport copies need their own charge before later delivery.
fn backing_bound(count: usize) -> usize {
    2 * count
        .saturating_mul(MAX_DM_TEXT_EVENT_BYTES_V1 + 8)
        .min(MAX_MESSAGE_PAGE_BYTES_V1)
        + MAX_MESSAGE_PAGE_ITEMS_V1
            * (mem::size_of::<StoredMessageV1>() + mem::size_of::<MessageItemV1<'static>>() + 64)
        + mem::size_of::<MessagePageV1>()
        + mem::size_of::<MessagePageRequestV1>()
        + mem::size_of::<NativeProfileMessageReadV1>()
        + mem::size_of::<NativeProfileMessagePageV1>()
        + 1024
}

impl NativeProfileMessageReadV1 {
    /// Poll the fixed captured read while all original owners remain current.
    /// No controller or catalogue borrow survives between polls.
    /// # Errors
    /// Wrong/lost owner, release, clock/source/epoch loss or invalid native reply.
    /// Any failure destroys buffered data and retires this read without retry.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileMessagePageV1>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(catalogue, child, native, intent, desktop)?;
            match self.poll_native(cx, catalogue, native, intent) {
                Poll::Pending => {
                    self.scope
                        .as_ref()
                        .ok_or(LOST)?
                        .check_child(catalogue, child, native, intent, desktop)?;
                    Ok(Poll::Pending)
                }
                Poll::Ready(result) => {
                    let mut page = result?;
                    page.check_current(catalogue, child, native, intent, desktop)?;
                    Ok(Poll::Ready(Ok(page)))
                }
            }
        })();
        if let Ok(value) = result {
            value
        } else {
            self.operation = None;
            self.scope = None;
            Poll::Ready(Err(LOST))
        }
    }

    pub(in super::super) fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<NativeProfileMessagePageV1>> {
        // Move both owners out so every error and unwind releases data before
        // its charge. A pending poll restores only after all original checks.
        let scope = self.scope.take().ok_or(LOST)?;
        let mut operation = self.operation.take().ok_or(LOST)?;
        scope.check(catalogue, native, intent)?;
        let result = operation.as_mut().poll(cx);
        scope.check(catalogue, native, intent)?;
        let Poll::Ready(page) = result else {
            self.operation = Some(operation);
            self.scope = Some(scope);
            return Poll::Pending;
        };
        drop(operation);
        let page = page.map_err(|_| LOST)?;
        let parent = catalogue.retained.as_ref().ok_or(LOST)?;
        let (view, cursor) = parent
            .resources
            .with_message_conversation(&scope.work, |conversation, count| {
                if page.messages().len() > count {
                    return Err(LOST);
                }
                ClientMessageViewV1::from_page(conversation, page).map_err(|_| LOST)
            })
            .map_err(|_| LOST)??;
        scope.check(catalogue, native, intent)?;
        Poll::Ready(Ok(NativeProfileMessagePageV1 {
            retained: Some(RetainedMessage {
                view,
                cursor,
                scope,
            }),
        }))
    }
}

struct RetainedMessage {
    view: ClientMessageViewV1,
    cursor: Option<MessagePageCursorV1>,
    scope: Scope,
}

/// Bounded literal message data and its intact native continuation.
///
/// Only the fixed reader constructs this result. It retains the same charged
/// original request and weak native fences; it exposes no bodies, raw resources,
/// cursor extraction or arbitrary successful completion. Its fixed completion
/// method joins only its own retained page to charged core delivery/publication.
/// Only the explicit authenticated supervisor joins this path; production remains disabled.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileMessagePageV1;
/// fn duplicate(value: &NativeProfileMessagePageV1) -> NativeProfileMessagePageV1 { value.clone() }
/// ```
pub struct NativeProfileMessagePageV1 {
    retained: Option<RetainedMessage>,
}
impl NativeProfileMessagePageV1 {
    pub(in super::super::super) fn matches_continuation(
        &self,
        work: &CoreMessagePageWorkV1,
    ) -> Result<bool> {
        work.is_continuation_of(&self.retained.as_ref().ok_or(LOST)?.scope.work)
            .map_err(|_| LOST)
    }

    /// Observe normal completed-page retirement so the supervisor can drop data.
    /// This bookkeeping result never authorizes a native read or output operation.
    /// # Errors
    /// Lost/expired/cancelled core work, incomplete result or an already closed page.
    pub fn is_core_current(&self) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .scope
            .work
            .is_core_current()
            .map_err(|_| LOST)
    }

    /// Continue this exact message page using its once-consumed published cursor.
    ///
    /// The accepted work must name this predecessor and its original conversation.
    /// Only the intact retained native cursor is moved; caller-selected cursors or
    /// restarted scans are not accepted. The successor inherits the original
    /// native/core ceilings and sticky native loss. Keep this predecessor until
    /// its ACK/output retirement; the successor does not keep its data alive.
    /// # Errors
    /// Wrong/claimed/released cursor or owner, source/child/desktop loss, original
    /// expiry or budget failure retires this page and unfinished work.
    pub fn begin_continuation_checked(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileMessageReadV1> {
        let result = (|| {
            self.check_current(catalogue, child, native, intent, desktop)?;
            let read = self.prepare_continuation(catalogue, native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(catalogue, child, native, intent, desktop)?;
            self.check_current(catalogue, child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    pub(in super::super) fn prepare_continuation(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
    ) -> Result<NativeProfileMessageReadV1> {
        let mut source = self.retained.take().ok_or(LOST)?;
        source.scope.check(catalogue, native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let work = work.reserve_message_resources().map_err(|_| LOST)?;
        work.claim_continuation_from(&source.scope.work)
            .map_err(|_| LOST)?;
        let cursor = source.cursor.take().ok_or(LOST)?;
        let request = catalogue
            .retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .with_message_conversation(&work, |conversation, count| {
                MessagePageRequestV1::for_conversation(conversation, count, Some(cursor))
            })
            .map_err(|_| LOST)?
            .map_err(|_| LOST)?;
        let read = Scope {
            native: source.scope.native.clone(),
            fence: source.scope.fence.clone(),
            parent_revoked: Rc::clone(&source.scope.parent_revoked),
            work,
        }
        .into_read(request)?;
        source.scope.check(catalogue, native, intent)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check(catalogue, native, intent)?;
        self.retained = Some(source);
        Ok(read)
    }

    /// Join this exact retained native result to its original actual child's core.
    ///
    /// No supplied page, cursor, result flag or provider is accepted. The core
    /// validates exact names and charges its copy and each encoded output. Keep
    /// this owner until the core retires the page/cursor; early drop revokes all
    /// queued restrictions. Continuous child/account/source/desktop supervision
    /// remains required in the explicit authenticated supervisor.
    /// # Errors
    /// Foreign/stale owner, repeated completion, original expiry or budget/core
    /// refusal destroys the retained result; production remains disabled.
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
            self.record_with(
                catalogue,
                native,
                intent,
                |reservation, view, constraints| {
                    child
                        .record_owned_message_completion(reservation, &view, constraints, desktop)
                        .map_err(|_| LOST)
                },
            )?;
            self.check_current(catalogue, child, native, intent, desktop)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    #[cfg(test)]
    pub(in super::super) fn record_core_completion(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(
            catalogue,
            native,
            intent,
            |reservation, view, constraints| {
                core.record_owned_message_completion(reservation, &view, constraints)
                    .map_err(|_| LOST)
            },
        )
    }

    fn record_with(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &CoreMessagePageReservationV1,
            UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        let constraints = [
            self.native_output_constraint(catalogue, native, intent)?,
            self.native_output_constraint(catalogue, native, intent)?,
            self.native_output_constraint(catalogue, native, intent)?,
            self.native_output_constraint(catalogue, native, intent)?,
        ];
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check(catalogue, native, intent)?;
        retained
            .scope
            .work
            .with_reserved_names(retained.cursor.is_some(), |conversation, cursor| {
                retained
                    .view
                    .with_view(conversation, cursor, |view| {
                        retained.scope.check(catalogue, native, intent)?;
                        record(&retained.scope.work, view, constraints)?;
                        retained.scope.check(catalogue, native, intent)
                    })
                    .map_err(|_| LOST)?
            })
            .map_err(|_| LOST)??;
        retained.scope.check(catalogue, native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }

    /// Reserve a separately charged restriction on queued output for this result.
    ///
    /// Checks the exact original parent/child/native/unlock/desktop before and
    /// after preparation. The guard retains only original weak native fences and
    /// charged core metadata. It cannot keep a native lease alive or publish a
    /// cursor/message. Dropping this result revokes guards without worker progress.
    /// This is not private-output admission; actual output needs charged bytes,
    /// the fixed successful completion join and enclosing continuous supervision.
    /// # Errors
    /// Owner/source/clock loss or exhausted guard backing permanently retires the
    /// result. No caller-supplied check, page, success flag or budget is accepted.
    pub fn output_constraint(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<TlsOutputConstraintV1> {
        let result = (|| {
            self.check_current(catalogue, child, native, intent, desktop)?;
            let constraint = self.native_output_constraint(catalogue, native, intent)?;
            self.check_current(catalogue, child, native, intent, desktop)?;
            Ok(constraint)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Fixed component seam; no substitute callback, native result or clock.
    pub(in super::super) fn native_output_constraint(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<TlsOutputConstraintV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check(catalogue, native, intent)?;
        let core = retained
            .scope
            .work
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = NativeMessageOutput {
            fence: retained.scope.fence.clone(),
            parent_revoked: Rc::clone(&retained.scope.parent_revoked),
            core,
        };
        output.check()?;
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512 > limit {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        retained.scope.check(catalogue, native, intent)?;
        self.retained = Some(retained);
        Ok(constraint)
    }

    /// Recheck the same actual parent/child/native/unlock/desktop ownership.
    /// This observation grants no output permission and does not renew clocks.
    /// # Errors
    /// Foreign/released parent, scope/clock loss or a previously retired result.
    /// A failed observation destroys the retained result irreversibly.
    pub fn check_current(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained
            .scope
            .check_child(catalogue, child, native, intent, desktop)?;
        self.retained = Some(retained);
        Ok(())
    }

    #[cfg(test)]
    pub(in super::super) fn check_native(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<(usize, bool)> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check(catalogue, native, intent)?;
        let shape = (retained.view.len(), retained.cursor.is_some());
        self.retained = Some(retained);
        Ok(shape)
    }

    /// Clear the owned data and request only the fixed Unavailable refusal.
    /// # Errors
    /// Previously retired result, lost work or original clock expiry.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let scope = {
            let RetainedMessage {
                view,
                cursor: _cursor,
                scope,
            } = self.retained.take().ok_or(LOST)?;
            drop(view);
            scope
        };
        let Scope {
            native,
            fence,
            parent_revoked,
            work,
        } = scope;
        drop(native);
        drop(fence);
        drop(parent_revoked);
        work.refuse_unavailable().map_err(|_| LOST)
    }
}

impl fmt::Debug for NativeProfileMessageReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileMessageReadV1([redacted])")
    }
}

struct NativeMessageOutput {
    fence: NativeCatalogueFence,
    parent_revoked: Rc<Cell<bool>>,
    core: CoreMessagePageOutputFenceV1,
}
impl NativeMessageOutput {
    fn check(&self) -> Result<()> {
        if self.parent_revoked.get() {
            return Err(LOST);
        }
        self.core.check_current().map_err(|_| LOST)?;
        self.fence.check_response()?;
        self.core.check_current().map_err(|_| LOST)?;
        self.fence.check_response()
    }
}
impl fmt::Debug for NativeProfileMessagePageV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileMessagePageV1([redacted])")
    }
}
