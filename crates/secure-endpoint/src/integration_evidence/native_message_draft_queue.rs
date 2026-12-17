//! Exact charged compose data follows the actual queue, worker and reply.
use super::{CatalogueRead, NativeLifecycleErrorV1, Response, SnapshotQuery};
use crate::integration_evidence::{
    ClientMessageDraftRequestV1, ClientMessageDraftV1, NativeFirstDeviceSessionV1,
    NativeRecoveredDeviceSessionV1,
};
use std::mem;
use wobbegong_secure_client_session::CoreMessageDraftDataChargeV1;

// Fields are private to the fixed lifecycle implementation. Data drops first.
pub(super) struct DraftRequest {
    pub(super) request: ClientMessageDraftRequestV1,
    pub(super) charge: CoreMessageDraftDataChargeV1,
}
pub(super) struct DraftResult {
    pub(super) draft: ClientMessageDraftV1,
    pub(super) charge: CoreMessageDraftDataChargeV1,
}

// The client future/wrappers can coexist with the native worker. Reserve this
// same slice at worker admission and measure actual adapter sizes before enqueue.
const ADAPTER_BYTES: usize = 4096;
#[cfg(test)]
pub(super) fn operation_bytes() -> usize {
    fn size<F>(_: impl FnOnce(CatalogueRead, DraftRequest) -> F) -> usize {
        mem::size_of::<F>()
    }
    size(CatalogueRead::execute_charged_draft)
}
pub(super) fn adapter_fits(operation: usize, wrapper: usize, limit: usize) -> bool {
    operation
        .checked_add(wrapper)
        .is_some_and(|n| n <= ADAPTER_BYTES)
        && backing_bytes(0, ADAPTER_BYTES).is_some_and(|n| n <= limit)
}

// One text allocation moves from query to reply. Cover both enum allocations,
// native values, watches/oneshot metadata and the concrete operation separately.
// Core input text and output encoding have independent charges.
pub(super) fn backing_bytes(operation: usize, wrapper: usize) -> Option<usize> {
    crate::MAX_TEXT_BODY_BYTES
        .checked_add(mem::size_of::<DraftRequest>())?
        .checked_add(mem::size_of::<DraftResult>())?
        .checked_add(mem::size_of::<super::Request>())?
        .checked_add(mem::size_of::<Response>())?
        .checked_add(mem::size_of::<CatalogueRead>())?
        .checked_add(4096)?
        .checked_add(operation)?
        .checked_add(wrapper)
}

impl DraftRequest {
    pub(super) async fn first(
        self,
        owner: &mut NativeFirstDeviceSessionV1,
    ) -> Result<DraftResult, NativeLifecycleErrorV1> {
        let Self { request, charge } = self;
        let operation = owner.prepare_client_message_draft_v1(request);
        check_worker(mem::size_of_val(&operation), &charge)?;
        let draft = operation.await.map_err(NativeLifecycleErrorV1::Session)?;
        Ok(DraftResult { draft, charge })
    }

    pub(super) async fn recovered(
        self,
        owner: &mut NativeRecoveredDeviceSessionV1,
    ) -> Result<DraftResult, NativeLifecycleErrorV1> {
        let Self { request, charge } = self;
        let operation = owner.prepare_client_message_draft_v1(request);
        check_worker(mem::size_of_val(&operation), &charge)?;
        let draft = operation
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession)?;
        Ok(DraftResult { draft, charge })
    }
}

fn check_worker(
    bytes: usize,
    charge: &CoreMessageDraftDataChargeV1,
) -> Result<(), NativeLifecycleErrorV1> {
    if backing_bytes(bytes, ADAPTER_BYTES).is_none_or(|bound| bound > charge.backing_limit()) {
        return Err(NativeLifecycleErrorV1::Interrupted);
    }
    Ok(())
}

impl CatalogueRead {
    pub(super) async fn execute_charged_draft(
        self,
        request: DraftRequest,
    ) -> Result<DraftResult, NativeLifecycleErrorV1> {
        match self
            .execute_snapshot(SnapshotQuery::ChargedDraft(Box::new(request)))
            .await?
        {
            Response::ChargedClientDraft(result) => Ok(*result),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }
}
