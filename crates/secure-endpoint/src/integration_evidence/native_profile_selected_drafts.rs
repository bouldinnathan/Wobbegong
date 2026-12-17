//! Fixed compose preparation from the original published selected descriptor.
use super::super::super::super::super::super::super::{
    NativeLifecycleErrorV1,
    draft_queue::{self, DraftRequest, DraftResult},
};
use super::{
    CatalogueRead, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileConversationV1,
    NativeProfileLifecycleV1, Resolved, Result, TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{ClientMessageDraftRequestV1, FirstDeviceUnlockStateV1};
use std::{
    cell::Cell,
    fmt,
    future::Future,
    mem,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
};
use wobbegong_secure_client_session::{CoreMessageDraftResourcesV1, CoreMessageDraftWorkV1};

#[path = "native_profile_selected_draft_delivery.rs"]
mod delivery;
#[path = "native_profile_selected_draft_send.rs"]
mod send;
type Operation =
    Pin<Box<dyn Future<Output = std::result::Result<DraftResult, NativeLifecycleErrorV1>>>>;

struct Scope {
    parent: Weak<Resolved>,
    fence: CatalogueRead,
    failed: Cell<bool>,
    work: CoreMessageDraftWorkV1,
}
impl Scope {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.work.check_current().map_err(|_| LOST)?;
            let parent = self.parent.upgrade().ok_or(LOST)?;
            self.work
                .check_selected_conversation(&parent.data.selection.resources)
                .map_err(|_| LOST)?;
            if !parent.data.recorded.get()
                || self.fence.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked
            {
                return Err(LOST);
            }
            parent.check()?;
            self.fence.check_response().map_err(|_| LOST)?;
            self.work.check_current().map_err(|_| LOST)?;
            parent.check()?;
            self.fence.check_response().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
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
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_native(native, intent)?;
        self.parent
            .upgrade()
            .ok_or(LOST)?
            .data
            .selection
            .check_child(child, native, intent, desktop, true)?;
        self.check_native(native, intent)
    }
    fn check_result(&self, data: &DraftResult) -> Result<()> {
        self.check()?;
        self.work
            .check_native_data(&data.charge)
            .map_err(|_| LOST)?;
        let parent = self.parent.upgrade().ok_or(LOST)?;
        let matches = self
            .work
            .with_inputs(|_, body| {
                parent.data.conversation.binding == data.draft.conversation().binding
                    && body == data.draft.body()
            })
            .map_err(|_| LOST)?;
        if !matches {
            return Err(LOST);
        }
        self.check()
    }
}
/// Fixed preparation under the exact accepted selected-conversation request.
/// Holds weak parent/native ownership; cannot select another descriptor or body.
/// No native result, provider, publication or sending permit can be supplied.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileSelectedDraftReadV1;
/// fn copy(v: &NativeProfileSelectedDraftReadV1) -> NativeProfileSelectedDraftReadV1 { v.clone() }
/// ```
pub struct NativeProfileSelectedDraftReadV1 {
    operation: Option<Operation>,
    scope: Option<Scope>,
}
impl NativeProfileConversationV1 {
    /// Match the actual accepted request for routing, without preparing native data.
    /// # Errors
    /// Lost, foreign or expired original ownership/publication.
    pub fn matches_draft_request(&self, work: &CoreMessageDraftWorkV1) -> Result<bool> {
        self.retained.check()?;
        let matches = work
            .belongs_to_selected_conversation(&self.retained.data.selection.resources)
            .map_err(|_| LOST)?;
        self.retained.check()?;
        Ok(matches)
    }
    /// Prepare only the original accepted literal text under this exact descriptor.
    /// Enqueues nothing until polled, and never refreshes native or core clocks.
    /// # Errors
    /// Lost/foreign core, parent, native owner, unlock, child/desktop or backing.
    pub fn begin_message_draft_checked(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageDraftWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileSelectedDraftReadV1> {
        let result = (|| {
            self.check_current(child, native, intent, desktop)?;
            let read = self.prepare_draft_component(native, intent, work)?;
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
    pub(in crate::integration_evidence) fn prepare_draft_component(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageDraftWorkV1,
    ) -> Result<NativeProfileSelectedDraftReadV1> {
        self.retained
            .data
            .selection
            .check_native(native, intent, true)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        work.check_selected_conversation(&self.retained.data.selection.resources)
            .map_err(|_| LOST)?;
        let mut scope = Scope {
            parent: Rc::downgrade(&self.retained),
            fence: self.retained.data.selection.fence.clone(),
            failed: Cell::new(false),
            work,
        };
        scope.check_native(native, intent)?;
        let charge = scope.work.reserve_native_data().map_err(|_| LOST)?;
        let request = scope
            .work
            .with_inputs(|_, body| {
                ClientMessageDraftRequestV1::new(&self.retained.data.conversation, body)
            })
            .map_err(|_| LOST)?
            .map_err(|_| LOST)?;
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(scope.work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        scope.fence.deadline = scope.fence.deadline.min(deadline);
        scope.check_native(native, intent)?;
        let operation = scope
            .fence
            .clone()
            .execute_charged_draft(DraftRequest { request, charge });
        if !draft_queue::adapter_fits(
            mem::size_of_val(&operation),
            mem::size_of::<NativeProfileSelectedDraftReadV1>()
                + mem::size_of::<NativeProfileSelectedDraftV1>()
                + mem::size_of::<Scope>()
                + mem::size_of::<Resolved>(),
            scope.work.backing_limit(),
        ) {
            return Err(LOST);
        }
        scope.check_native(native, intent)?;
        Ok(NativeProfileSelectedDraftReadV1 {
            operation: Some(Box::pin(operation)),
            scope: Some(scope),
        })
    }
}
impl NativeProfileSelectedDraftReadV1 {
    /// Poll only the original fixed operation with actual enclosing owners.
    /// # Errors
    /// Original loss/expiry, wrong result/charge, native refusal or child/desktop loss.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileSelectedDraftV1>> {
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
                Poll::Ready(value) => {
                    let mut value = value?;
                    value.check_current(child, native, intent, desktop)?;
                    Ok(Poll::Ready(Ok(value)))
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
    pub(in crate::integration_evidence) fn poll_component(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<NativeProfileSelectedDraftV1>> {
        let scope = self.scope.take().ok_or(LOST)?;
        let mut operation = self.operation.take().ok_or(LOST)?;
        scope.check_native(native, intent)?;
        let result = operation.as_mut().poll(cx);
        scope.check_native(native, intent)?;
        let Poll::Ready(result) = result else {
            self.operation = Some(operation);
            self.scope = Some(scope);
            return Poll::Pending;
        };
        drop(operation);
        let data = result.map_err(|_| LOST)?;
        scope.check_result(&data)?;
        scope.check_native(native, intent)?;
        Poll::Ready(Ok(NativeProfileSelectedDraftV1 {
            retained: Some(Retained {
                data,
                resources: None,
                scope,
                send: None,
            }),
        }))
    }
}
struct Retained {
    data: DraftResult,
    resources: Option<CoreMessageDraftResourcesV1>,
    scope: Scope,
    send: Option<send::Send>,
}
/// Actual native draft retained under original selected ownership and its charge.
/// Fixed recording binds only this result to guarded preview output; raw data
/// and sending authority remain unavailable.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileSelectedDraftV1;
/// fn copy(v: &NativeProfileSelectedDraftV1) -> NativeProfileSelectedDraftV1 { v.clone() }
/// ```
pub struct NativeProfileSelectedDraftV1 {
    retained: Option<Retained>,
}
impl NativeProfileSelectedDraftV1 {
    /// Recheck actual parent, charge and original child/native/unlock/desktop owners.
    /// # Errors
    /// Any loss irreversibly destroys data and unfinished work.
    pub fn check_current(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check_child(child, native, intent, desktop)?;
        retained.scope.check_result(&retained.data)?;
        retained.scope.check_child(child, native, intent, desktop)?;
        self.retained = Some(retained);
        Ok(())
    }
    /// Destroy actual draft data before consuming only a fixed core refusal.
    /// # Errors
    /// Already recorded, closed, expired or otherwise lost original request/parent.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let Retained {
            data,
            resources,
            scope,
            send,
        } = self.retained.take().ok_or(LOST)?;
        if resources.is_some() || send.is_some() {
            return Err(LOST);
        }
        drop(data);
        let Scope {
            parent,
            fence,
            work,
            ..
        } = scope;
        drop((parent, fence));
        work.refuse_unavailable().map_err(|_| LOST)
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn check_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check_native(native, intent)?;
        retained.scope.check_result(&retained.data)?;
        self.retained = Some(retained);
        Ok(())
    }
}
macro_rules! redacted { ($($t:ty),+) => {$(impl fmt::Debug for $t {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {f.write_str(concat!(stringify!($t),"([redacted])"))}
})+}; }
redacted!(
    NativeProfileSelectedDraftReadV1,
    NativeProfileSelectedDraftV1
);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_draft_actual_future_and_wrappers_fit_reserved_adapter_slice() {
        assert!(draft_queue::adapter_fits(
            draft_queue::operation_bytes(),
            mem::size_of::<NativeProfileSelectedDraftReadV1>()
                + mem::size_of::<NativeProfileSelectedDraftV1>()
                + mem::size_of::<Scope>()
                + mem::size_of::<Resolved>(),
            32 * 1024
        ));
    }
}
