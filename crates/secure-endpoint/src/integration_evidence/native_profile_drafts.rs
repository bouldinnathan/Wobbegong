//! Fixed draft preparation from the original published native catalogue row.
use super::super::super::{
    NativeLifecycleErrorV1,
    draft_queue::{self, DraftRequest, DraftResult},
};
use super::{
    Binding, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeCatalogueFence,
    NativeProfileCatalogueV1, NativeProfileLifecycleV1, Result, TrustedDesktopWaylandV1,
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
use wobbegong_secure_client_session::{CoreMessageDraftResourcesV1, CoreMessageDraftWorkV1};

#[path = "native_profile_draft_delivery.rs"]
mod delivery;
#[path = "native_profile_draft_send.rs"]
mod send;

type Operation =
    Pin<Box<dyn Future<Output = std::result::Result<DraftResult, NativeLifecycleErrorV1>>>>;

struct Scope {
    native: Weak<Binding>,
    fence: NativeCatalogueFence,
    parent_revoked: Rc<Cell<bool>>,
    work: CoreMessageDraftWorkV1,
}
impl Scope {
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
            .check_draft_work(&self.work)
            .map_err(|_| LOST)?;
        parent.check_native(native, intent)?;
        self.work.check_current().map_err(|_| LOST)?;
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

/// One fixed native compose operation under exact accepted catalogue ancestry.
/// No caller descriptor, body, provider or result enters. The original catalogue
/// must remain alive and be supplied at every poll. Source/account supervision
/// remains mandatory; retaining this object does not keep native custody alive.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileMessageDraftReadV1;
/// fn copy(v: &NativeProfileMessageDraftReadV1) -> NativeProfileMessageDraftReadV1 { v.clone() }
/// ```
pub struct NativeProfileMessageDraftReadV1 {
    operation: Option<Operation>,
    scope: Option<Scope>,
}

impl NativeProfileCatalogueV1 {
    /// Observe exact published ancestry for routing; grants no native work.
    /// # Errors
    /// Lost/expired parent, request or publication.
    pub fn matches_draft_request(&self, work: &CoreMessageDraftWorkV1) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .matches_draft(work)
            .map_err(|_| LOST)
    }
    /// Prepare the exact accepted draft using this parent's privately retained row.
    /// Construction enqueues nothing and retains the original minimum deadline.
    /// # Errors
    /// Wrong/lost parent, native owner, unlock, child or desktop, or backing failure.
    pub fn begin_message_draft_checked(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageDraftWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileMessageDraftReadV1> {
        let result = (|| {
            self.check(child, native, intent, desktop)?;
            let read = self.prepare_draft_component(native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(self, child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
            child.request_stop();
        }
        result
    }
    pub(in crate::integration_evidence) fn prepare_draft_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        mut work: CoreMessageDraftWorkV1,
    ) -> Result<NativeProfileMessageDraftReadV1> {
        let parent = self.retained.take().ok_or(LOST)?;
        parent.check_native(native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        parent.resources.check_draft_work(&work).map_err(|_| LOST)?;
        let charge = work.reserve_native_data().map_err(|_| LOST)?;
        let request = parent.resources.prepare_draft(&work).map_err(|_| LOST)?;
        let mut scope = Scope {
            native: parent.native.clone(),
            fence: parent.fence.clone(),
            parent_revoked: Rc::clone(&parent.revoked),
            work,
        };
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(scope.work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        scope.fence.read.deadline = scope.fence.read.deadline.min(deadline);
        scope.fence.check_response()?;
        let operation = scope
            .fence
            .read
            .clone()
            .execute_charged_draft(DraftRequest { request, charge });
        if !draft_queue::adapter_fits(
            mem::size_of_val(&operation),
            mem::size_of::<NativeProfileMessageDraftReadV1>()
                + mem::size_of::<NativeProfileMessageDraftV1>()
                + mem::size_of::<Scope>(),
            scope.work.backing_limit(),
        ) {
            return Err(LOST);
        }
        parent.check_native(native, intent)?;
        self.retained = Some(parent);
        if let Err(error) = scope.check(self, native, intent) {
            self.retained = None;
            return Err(error);
        }
        Ok(NativeProfileMessageDraftReadV1 {
            operation: Some(Box::pin(operation)),
            scope: Some(scope),
        })
    }
}
impl NativeProfileMessageDraftReadV1 {
    /// Poll only the fixed operation with the original parent and live owners.
    /// # Errors
    /// Any original loss, wrong charge/result, native refusal or expired clock.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileMessageDraftV1>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(catalogue, child, native, intent, desktop)?;
            match self.poll_component(cx, catalogue, native, intent) {
                Poll::Pending => {
                    self.scope
                        .as_ref()
                        .ok_or(LOST)?
                        .check_child(catalogue, child, native, intent, desktop)?;
                    Ok(Poll::Pending)
                }
                Poll::Ready(value) => {
                    let mut value = value?;
                    value.check_current(catalogue, child, native, intent, desktop)?;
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
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<NativeProfileMessageDraftV1>> {
        let scope = self.scope.take().ok_or(LOST)?;
        let mut operation = self.operation.take().ok_or(LOST)?;
        scope.check(catalogue, native, intent)?;
        let result = operation.as_mut().poll(cx);
        scope.check(catalogue, native, intent)?;
        let Poll::Ready(result) = result else {
            self.operation = Some(operation);
            self.scope = Some(scope);
            return Poll::Pending;
        };
        drop(operation);
        let data = result.map_err(|_| LOST)?;
        scope
            .work
            .check_native_data(&data.charge)
            .map_err(|_| LOST)?;
        catalogue
            .retained
            .as_ref()
            .ok_or(LOST)?
            .resources
            .check_draft_result(&scope.work, &data.draft)
            .map_err(|_| LOST)?;
        scope.check(catalogue, native, intent)?;
        Poll::Ready(Ok(NativeProfileMessageDraftV1 {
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
/// Actual immutable native draft retained through checked preview and disposal.
/// Data and its charge remain together. Fixed recording uses only this result;
/// neither raw data nor sending authority escapes.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileMessageDraftV1;
/// fn copy(v: &NativeProfileMessageDraftV1) -> NativeProfileMessageDraftV1 { v.clone() }
/// ```
pub struct NativeProfileMessageDraftV1 {
    retained: Option<Retained>,
}
impl NativeProfileMessageDraftV1 {
    /// Recheck original ancestry, core charge and all actual enclosing owners.
    /// # Errors
    /// Any original loss irreversibly destroys retained data and unfinished work.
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
        retained
            .scope
            .work
            .check_native_data(&retained.data.charge)
            .map_err(|_| LOST)?;
        retained
            .scope
            .check_child(catalogue, child, native, intent, desktop)?;
        self.retained = Some(retained);
        Ok(())
    }
    /// Destroy the actual draft before consuming only a fixed core refusal.
    /// # Errors
    /// Already recorded/retired, expired or lost core request/parent.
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
            native,
            fence,
            parent_revoked,
            work,
        } = scope;
        drop((native, fence, parent_revoked));
        work.refuse_unavailable().map_err(|_| LOST)
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn check_component(
        &mut self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.scope.check(catalogue, native, intent)?;
        retained
            .scope
            .work
            .check_native_data(&retained.data.charge)
            .map_err(|_| LOST)?;
        self.retained = Some(retained);
        Ok(())
    }
}
macro_rules! redacted { ($($t:ty),+) => {$(impl fmt::Debug for $t {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {f.write_str(concat!(stringify!($t),"([redacted])"))}
})+}; }
redacted!(NativeProfileMessageDraftReadV1, NativeProfileMessageDraftV1);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalogue_draft_actual_future_and_wrappers_fit_reserved_adapter_slice() {
        assert!(draft_queue::adapter_fits(
            draft_queue::operation_bytes(),
            mem::size_of::<NativeProfileMessageDraftReadV1>()
                + mem::size_of::<NativeProfileMessageDraftV1>()
                + mem::size_of::<Scope>(),
            32 * 1024
        ));
    }
}
