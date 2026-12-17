//! File-specific, keyless, volatile handoff. No filesystem or endpoint authority.

use super::{WorkerReplyV1, WorkerRequestV1};
use wobbegong_carrier_api::CarrierError;
use wobbegong_carrier_file::{FileBundleAdapter, FileCarrierError};

pub(super) fn invoke(adapter: &mut FileBundleAdapter, request: WorkerRequestV1) -> WorkerReplyV1 {
    let result = match request {
        WorkerRequestV1::FileExport {
            operation_ids,
            now_ms,
        } => adapter
            .export_selected(&operation_ids, now_ms)
            .map(WorkerReplyV1::FileExported),
        WorkerRequestV1::FileImport { candidates, now_ms } => adapter
            .stage_untrusted_inbound(&candidates, now_ms)
            .map(WorkerReplyV1::FileImported),
        WorkerRequestV1::FileReceive {
            operation_ids,
            now_ms,
        } => adapter
            .receive_selected(&operation_ids, now_ms)
            .map(WorkerReplyV1::FileReceived),
        ordinary => return super::worker_session::invoke(adapter, ordinary),
    };
    result.unwrap_or_else(|error| WorkerReplyV1::Failed(carrier_error(error)))
}

fn carrier_error(error: FileCarrierError) -> CarrierError {
    match error {
        FileCarrierError::Carrier(error) => error,
        FileCarrierError::OperationCollision => CarrierError::OperationCollision,
        FileCarrierError::CapacityExceeded => CarrierError::CapacityExceeded,
        FileCarrierError::Expired => CarrierError::Expired,
        FileCarrierError::EntryCount | FileCarrierError::BundleSize => CarrierError::LimitExceeded,
        _ => CarrierError::Malformed,
    }
}
