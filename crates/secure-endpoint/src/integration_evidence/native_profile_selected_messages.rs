//! Fixed message reads from the original privately retained selected descriptor.
use super::{
    CatalogueRead, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileConversationV1,
    NativeProfileLifecycleV1, Resolved, Result, TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{
    ClientConversationV1, ClientMessageViewV1, FirstDeviceUnlockStateV1,
    MAX_DM_TEXT_EVENT_BYTES_V1, MAX_MESSAGE_PAGE_BYTES_V1, MAX_MESSAGE_PAGE_ITEMS_V1,
    MessagePageCursorV1, MessagePageRequestV1, MessagePageV1, NativeLifecycleErrorV1,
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
use wobbegong_secure_client_contract::response::MessageItemV1;
use wobbegong_secure_client_session::{CoreMessagePageReservationV1, CoreMessagePageWorkV1};

#[path = "native_profile_selected_message_delivery.rs"]
mod delivery;

type Operation =
    Pin<Box<dyn Future<Output = std::result::Result<MessagePageV1, NativeLifecycleErrorV1>>>>;

// Successors share only native loss. Retiring an old core page must not poison
// a separately accepted successor whose actual cursor has already moved.
#[derive(Clone)]
struct MessageFence {
    read: CatalogueRead,
    failed: Rc<Cell<bool>>,
}
impl MessageFence {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            if self.read.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
                return Err(LOST);
            }
            self.read.check_response().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
    }
}

struct Scope {
    parent: Weak<Resolved>,
    fence: MessageFence,
    // Data and native watchers are destroyed before their original fixed charge.
    work: CoreMessagePageReservationV1,
}
impl Scope {
    fn check(&self) -> Result<()> {
        let parent = self.parent.upgrade().ok_or(LOST)?;
        // Matching uses the same with_pending brackets as check_current and
        // ends with a fresh original-work check. Only the local publication bit
        // is read before the parent/fence sweep; do not repeat the work check.
        // Callers still bracket callbacks and native operations with fresh
        // checks, and no observation survives this invocation.
        self.work
            .check_selected_conversation(&parent.data.selection.resources)
            .map_err(|_| LOST)?;
        if !parent.data.recorded.get() {
            return Err(LOST);
        }
        parent.check()?;
        self.fence.check()
    }
    fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check()?;
        self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.parent
            .upgrade()
            .ok_or(LOST)?
            .data
            .selection
            .check_native(native, intent, true)?;
        self.check()
    }
    fn check_message_owner(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check()?;
        self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.check()
    }
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        // Selection::check_child retains its complete opening/closing native
        // selection checks around actual child/desktop validation. Keep the
        // message's own work, parent, fence and unlock checks on both sides
        // without repeating those inner selection brackets a second time.
        self.check_message_owner(intent)?;
        self.parent
            .upgrade()
            .ok_or(LOST)?
            .data
            .selection
            .check_child(child, native, intent, desktop, true)?;
        self.check_message_owner(intent)
    }
    // Private fixed adapters only: the untrusted name supplies no descriptor.
    fn with_conversation<T>(
        &self,
        prepare: impl FnOnce(&ClientConversationV1, usize) -> Result<T>,
    ) -> Result<T> {
        self.check()?;
        let parent = self.parent.upgrade().ok_or(LOST)?;
        let result = self
            .work
            .with_conversation_reference(|_, count| prepare(&parent.data.conversation, count))
            .map_err(|_| LOST)??;
        self.check()?;
        Ok(result)
    }
    fn into_read(
        mut self,
        request: MessagePageRequestV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(self.work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        self.fence.read.deadline = self.fence.read.deadline.min(deadline);
        self.check()?;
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
            .is_none_or(|bytes| bytes > self.work.backing_limit())
        {
            return Err(LOST);
        }
        Ok(NativeProfileSelectedMessageReadV1 {
            operation: Some(Box::pin(operation)),
            scope: Some(self),
        })
    }
}

/// One fixed query derived from the exact published selected conversation.
/// Keeps only weak parent/native ownership and original clocks. No raw selector,
/// provider, replacement result or caller cursor enters this adapter.
/// Ordinary dispatch and native acceptance remain separate requirements.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileSelectedMessageReadV1;
/// fn duplicate(v: &NativeProfileSelectedMessageReadV1) -> NativeProfileSelectedMessageReadV1 { v.clone() }
/// ```
pub struct NativeProfileSelectedMessageReadV1 {
    operation: Option<Operation>,
    scope: Option<Scope>,
}

impl NativeProfileConversationV1 {
    /// Match accepted work to this original selected resource for routing only.
    /// This observation grants neither native read nor output authority.
    /// # Errors
    /// Original parent/work loss or expiry.
    pub fn matches_message_request(&self, work: &CoreMessagePageWorkV1) -> Result<bool> {
        self.retained.check()?;
        let matches = work
            .belongs_to_selected_conversation(&self.retained.data.selection.resources)
            .map_err(|_| LOST)?;
        self.retained.check()?;
        Ok(matches)
    }
    /// Prepare a first-page query from this actual descriptor and accepted count.
    /// No query is enqueued until polling. The original selected owner must live
    /// through reads, result publication and retained reference use.
    /// # Errors
    /// Foreign/unpublished/continued work, original loss/expiry or backing refusal.
    pub fn begin_message_page_checked(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        let result = (|| {
            self.check_current(child, native, intent, desktop)?;
            let read = self.prepare_selected_message(native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            child.request_stop();
        }
        result
    }
    pub(in crate::integration_evidence) fn prepare_selected_message(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        self.retained
            .data
            .selection
            .check_native(native, intent, true)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        work.check_selected_conversation(&self.retained.data.selection.resources)
            .map_err(|_| LOST)?;
        if work.is_continuation().map_err(|_| LOST)? {
            return Err(LOST);
        }
        let scope = Scope {
            parent: Rc::downgrade(&self.retained),
            fence: MessageFence {
                read: self.retained.data.selection.fence.clone(),
                failed: Rc::new(Cell::new(false)),
            },
            work: work.reserve_message_resources().map_err(|_| LOST)?,
        };
        scope.check_native(native, intent)?;
        let request = scope.with_conversation(|conversation, count| {
            MessagePageRequestV1::for_conversation(conversation, count, None).map_err(|_| LOST)
        })?;
        let read = scope.into_read(request)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check_native(native, intent)?;
        Ok(read)
    }
}

fn backing_bound(count: usize) -> usize {
    2 * count
        .saturating_mul(MAX_DM_TEXT_EVENT_BYTES_V1 + 8)
        .min(MAX_MESSAGE_PAGE_BYTES_V1)
        + MAX_MESSAGE_PAGE_ITEMS_V1
            * (mem::size_of::<StoredMessageV1>() + mem::size_of::<MessageItemV1<'static>>() + 64)
        + mem::size_of::<MessagePageV1>()
        + mem::size_of::<MessagePageRequestV1>()
        + mem::size_of::<NativeProfileSelectedMessageReadV1>()
        + mem::size_of::<NativeProfileSelectedMessagePageV1>()
        + mem::size_of::<Scope>()
        + mem::size_of::<Resolved>()
        + 1024
}

impl NativeProfileSelectedMessageReadV1 {
    #[cfg(test)]
    pub(in crate::integration_evidence) fn check_message_owner_for_test(
        &self,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.scope.as_ref().ok_or(LOST)?.check_message_owner(intent)
    }

    /// Poll only the original captured query under actual child/native supervision.
    /// # Errors
    /// Original parent/child/source/clock loss or invalid native response. Failure
    /// destroys buffered data and unfinished work; no retry is installed.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileSelectedMessagePageV1>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop)?;
            match self.poll_component(cx, native, intent) {
                Poll::Pending => {
                    self.scope
                        .as_ref()
                        .ok_or(LOST)?
                        .check_child(child, native, intent, desktop)?;
                    Ok(Poll::Pending)
                }
                Poll::Ready(result) => {
                    let mut page = result?;
                    page.check_current(child, native, intent, desktop)?;
                    Ok(Poll::Ready(Ok(page)))
                }
            }
        })();
        if let Ok(value) = result {
            value
        } else {
            self.operation = None;
            self.scope = None;
            child.request_stop();
            Poll::Ready(Err(LOST))
        }
    }
    // Component entry omits only the actual child/desktop, never native data.
    pub(in crate::integration_evidence) fn poll_component(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<NativeProfileSelectedMessagePageV1>> {
        let mut scope = self.scope.take().ok_or(LOST)?;
        let mut operation = self.operation.take().ok_or(LOST)?;
        scope.check_native(native, intent)?;
        let result = operation.as_mut().poll(cx);
        scope.check_native(native, intent)?;
        let Poll::Ready(page) = result else {
            self.operation = Some(operation);
            self.scope = Some(scope);
            return Poll::Pending;
        };
        drop(operation);
        let page = page.map_err(|_| LOST)?;
        let (view, cursor) = scope.with_conversation(|conversation, count| {
            if page.messages().len() > count {
                return Err(LOST);
            }
            ClientMessageViewV1::from_page(conversation, page).map_err(|_| LOST)
        })?;
        scope.check_native(native, intent)?;
        // Projection moves bodies out of the native page; its preparation buffer
        // and completed operation are gone. Keep all metadata in the retained bound.
        let retained_bound = scope.with_conversation(|_, count| {
            Ok(backing_bound(count)
                - count
                    .saturating_mul(MAX_DM_TEXT_EVENT_BYTES_V1 + 8)
                    .min(MAX_MESSAGE_PAGE_BYTES_V1))
        })?;
        scope
            .work
            .finish_native_preparation(retained_bound)
            .map_err(|_| LOST)?;
        scope.check_native(native, intent)?;
        Poll::Ready(Ok(NativeProfileSelectedMessagePageV1 {
            retained: Some(RetainedMessage {
                view,
                cursor,
                recorded: false,
                scope,
            }),
        }))
    }
}

struct RetainedMessage {
    view: ClientMessageViewV1,
    cursor: Option<MessagePageCursorV1>,
    recorded: bool,
    scope: Scope,
}

/// Actual bounded message data and its once-movable native cursor.
/// Holds no strong selected-conversation owner and exposes no raw data or cursor.
/// Keep it through exact ACK/output/cursor retirement. Dropping unfinished work
/// revokes queued restrictions; no successful completion can be supplied.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileSelectedMessagePageV1;
/// fn duplicate(v: &NativeProfileSelectedMessagePageV1) -> NativeProfileSelectedMessagePageV1 { v.clone() }
/// ```
pub struct NativeProfileSelectedMessagePageV1 {
    retained: Option<RetainedMessage>,
}
impl NativeProfileSelectedMessagePageV1 {
    /// Match the exact accepted successor without claiming its native cursor.
    /// # Errors
    /// Lost/retired parent or work; this is routing only.
    pub fn matches_continuation(&self, work: &CoreMessagePageWorkV1) -> Result<bool> {
        let retained = self.retained.as_ref().ok_or(LOST)?;
        retained.scope.check()?;
        let matches = work
            .is_continuation_of(&retained.scope.work)
            .map_err(|_| LOST)?;
        retained.scope.check()?;
        Ok(matches)
    }
    /// Observe exact core collection for disposal only, never final data use.
    /// # Errors
    /// Incomplete result, original active work loss or an already closed owner.
    pub fn is_core_current(&self) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .scope
            .work
            .is_core_current()
            .map_err(|_| LOST)
    }
    /// Move this actual cursor once into its exact accepted successor.
    /// The successor inherits the original native deadline and sticky loss;
    /// retiring this predecessor cannot renew or revoke that independent work.
    /// # Errors
    /// Foreign/released/claimed cursor, owner/source loss or original expiry.
    pub fn begin_continuation_checked(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        let result = (|| {
            self.check_current(child, native, intent, desktop)?;
            let read = self.prepare_continuation_component(native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop)?;
            self.check_current(child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
            child.request_stop();
        }
        result
    }
    pub(in crate::integration_evidence) fn prepare_continuation_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        let mut source = self.retained.take().ok_or(LOST)?;
        source.scope.check_native(native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let work = work.reserve_message_resources().map_err(|_| LOST)?;
        work.claim_continuation_from(&source.scope.work)
            .map_err(|_| LOST)?;
        let cursor = source.cursor.take().ok_or(LOST)?;
        let scope = Scope {
            parent: source.scope.parent.clone(),
            fence: source.scope.fence.clone(),
            work,
        };
        let request = scope.with_conversation(|conversation, count| {
            MessagePageRequestV1::for_conversation(conversation, count, Some(cursor))
                .map_err(|_| LOST)
        })?;
        let read = scope.into_read(request)?;
        source.scope.check_native(native, intent)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check_native(native, intent)?;
        self.retained = Some(source);
        Ok(read)
    }
    /// Check original selected/core/native/child ownership without renewing clocks.
    /// # Errors
    /// Any original loss destroys the retained result irreversibly.
    pub fn check_current(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check_child(child, native, intent, desktop)?;
        self.retained = Some(retained);
        Ok(())
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn check_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<(usize, bool)> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check_native(native, intent)?;
        let shape = (retained.view.len(), retained.cursor.is_some());
        self.retained = Some(retained);
        Ok(shape)
    }
    /// Destroy actual data before requesting only a fixed Unavailable refusal.
    /// # Errors
    /// Already retired/lost work or original expiry.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let scope = {
            let RetainedMessage {
                view,
                cursor: _cursor,
                scope,
                ..
            } = self.retained.take().ok_or(LOST)?;
            drop(view);
            scope
        };
        let Scope {
            parent,
            fence,
            work,
        } = scope;
        drop(parent);
        drop(fence);
        work.refuse_unavailable().map_err(|_| LOST)
    }
}
impl fmt::Debug for NativeProfileSelectedMessageReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileSelectedMessageReadV1([redacted])")
    }
}
impl fmt::Debug for NativeProfileSelectedMessagePageV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileSelectedMessagePageV1([redacted])")
    }
}
