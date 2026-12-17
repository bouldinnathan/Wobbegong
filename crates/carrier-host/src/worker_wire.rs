//! Private IPC payload encoding. No repository/journal type crosses this seam.

#[cfg(test)]
#[path = "worker_file_tests.rs"]
mod file_tests;

use std::fmt::{Debug, Display, Formatter};
use wobbegong_carrier_api::{
    AckDeleteRequest, CancelOutcome, CarrierError, CarrierEvidence, CarrierHealth,
    CarrierOperation, CarrierReceipt, DurableOperationId, ExactCiphertext, Expiry, Lane,
    MAX_WHOLE_WIRE_BYTES_V1, OpaqueDeleteCapability, OpaqueReceiptId, OpaqueRouteHandle,
    Reconciliation, SealedSubmission,
};
use wobbegong_carrier_file::ImportDisposition;

/// Independent IPC receive/backpressure ceiling, below the carrier API maximum.
pub const MAX_WORKER_RECEIVE_ITEMS_V1: u16 = 8;
/// A fresh descriptor bootstrap is required after this many requests.
pub const MAX_WORKER_REQUESTS_V1: u64 = 1024;
pub(super) const HEADER_BYTES: usize = 37;
pub(super) const MAX_BODY_BYTES: usize =
    11 + MAX_WORKER_RECEIVE_ITEMS_V1 as usize * (77 + MAX_WHOLE_WIRE_BYTES_V1);
/// Complete IPC frame ceiling, including length prefix, authenticated header and tag.
pub const MAX_WORKER_FRAME_BYTES_V1: usize = HEADER_BYTES + MAX_BODY_BYTES + 16;

/// A terminal, deliberately non-oracular IPC rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerIpcError;
impl Display for WorkerIpcError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("carrier.worker_ipc_rejected")
    }
}
impl std::error::Error for WorkerIpcError {}

/// Worker commands contain only the already sealed carrier contract.
#[derive(Clone, Eq, PartialEq)]
pub enum WorkerRequestV1 {
    /// Hand off the original complete sealed submission.
    Submit {
        submission: SealedSubmission,
        now_ms: u64,
    },
    /// Cancel by opaque operation only.
    Cancel(DurableOperationId),
    /// Query without resubmission.
    Reconcile {
        operation_id: DurableOperationId,
        now_ms: u64,
    },
    /// Receive a bounded sealed batch.
    Receive { max_items: u16, now_ms: u64 },
    /// Check a nonsemantic route.
    Probe {
        route: OpaqueRouteHandle,
        now_ms: u64,
    },
    /// Delete carrier bytes using its opaque capability.
    AckDelete(AckDeleteRequest),
    /// Return only closed-vocabulary health.
    Health,
    /// Close this session and the adapter.
    Close,
    /// Read exact selected sealed outbox candidates; no handoff or durability claim.
    /// Nonempty, strictly ordered unique IDs, at most eight. File workers only.
    FileExport {
        operation_ids: Vec<DurableOperationId>,
        now_ms: u64,
    },
    /// Stage untrusted sealed inputs, not an authentication permit. Endpoint
    /// bundle/message verification remains separate. At most eight ordered IDs.
    FileImport {
        candidates: Vec<SealedSubmission>,
        now_ms: u64,
    },
    /// Read exact selected untrusted inbound entries, without consuming them.
    /// One to eight strictly ordered unique IDs; file workers only.
    FileReceive {
        operation_ids: Vec<DurableOperationId>,
        now_ms: u64,
    },
}

/// Carrier evidence only; never an endpoint acknowledgement or journal snapshot.
#[derive(Clone, Eq, PartialEq)]
pub enum WorkerReplyV1 {
    /// Adapter accepted the submission.
    Submitted(CarrierReceipt),
    /// Cancellation result.
    Cancelled(CancelOutcome),
    /// Reconciliation result.
    Reconciled(Reconciliation),
    /// Exact sealed inputs.
    Received(Vec<SealedSubmission>),
    /// Route suitability.
    Probed(bool),
    /// Opaque carrier deletion result.
    AckDeleted(bool),
    /// Bounded adapter health.
    Health(CarrierHealth),
    /// Adapter close completed.
    Closed,
    /// Exact requested candidates, still untrusted carrier evidence.
    FileExported(Vec<SealedSubmission>),
    /// Volatile staging dispositions in request order; no endpoint ACK credit.
    FileImported(Vec<ImportDisposition>),
    /// Exact selected untrusted inbound candidates; no recipient authentication.
    FileReceived(Vec<SealedSubmission>),
    /// Typed carrier error; not proof that no handoff occurred.
    Failed(CarrierError),
}

impl Debug for WorkerRequestV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerRequestV1([REDACTED])")
    }
}
impl Debug for WorkerReplyV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerReplyV1([REDACTED])")
    }
}

#[derive(Clone)]
pub(super) struct Expected {
    kind: u8,
    operation: Option<DurableOperationId>,
    receive_limit: usize,
    file_ids: Option<Box<[Option<DurableOperationId>; MAX_WORKER_RECEIVE_ITEMS_V1 as usize]>>,
    file_now: u64,
}
impl Expected {
    pub(super) fn new(request: &WorkerRequestV1) -> Self {
        let mut file_ids = None;
        let (file_now, file_count) = match request {
            WorkerRequestV1::FileExport {
                operation_ids,
                now_ms,
            }
            | WorkerRequestV1::FileReceive {
                operation_ids,
                now_ms,
            } => {
                let mut selected = Box::new([None; MAX_WORKER_RECEIVE_ITEMS_V1 as usize]);
                for (slot, id) in selected.iter_mut().zip(operation_ids) {
                    *slot = Some(*id);
                }
                file_ids = Some(selected);
                (*now_ms, operation_ids.len())
            }
            WorkerRequestV1::FileImport { candidates, now_ms } => (*now_ms, candidates.len()),
            _ => (0, 0),
        };
        Self {
            kind: request.kind(),
            operation: match request {
                WorkerRequestV1::Submit { submission, .. } => {
                    Some(submission.durable_operation_id())
                }
                WorkerRequestV1::Cancel(operation_id)
                | WorkerRequestV1::Reconcile { operation_id, .. } => Some(*operation_id),
                _ => None,
            },
            receive_limit: match request {
                WorkerRequestV1::Receive { max_items, .. } => usize::from(*max_items),
                _ => file_count,
            },
            file_ids,
            file_now,
        }
    }
    pub(super) const fn closes(&self) -> bool {
        self.kind == 8
    }
    pub(super) fn validate(&self, reply: &WorkerReplyV1) -> Result<(), WorkerIpcError> {
        let matches = match reply {
            WorkerReplyV1::Failed(_) => true,
            WorkerReplyV1::Submitted(receipt) => {
                self.kind == 1 && self.operation == Some(receipt.operation_id())
            }
            WorkerReplyV1::Cancelled(_) => self.kind == 2,
            WorkerReplyV1::Reconciled(result) => {
                self.kind == 3
                    && match result {
                        Reconciliation::Accepted(receipt) => {
                            self.receipt(*receipt, CarrierEvidence::Accepted)
                        }
                        Reconciliation::Stored(receipt) => {
                            self.receipt(*receipt, CarrierEvidence::Stored)
                        }
                        Reconciliation::Irreversible(receipt) => {
                            self.receipt(*receipt, CarrierEvidence::Irreversible)
                        }
                        _ => true,
                    }
            }
            WorkerReplyV1::Received(items) => {
                self.kind == 4
                    && items.len() <= self.receive_limit
                    && items.len() <= usize::from(MAX_WORKER_RECEIVE_ITEMS_V1)
            }
            WorkerReplyV1::Probed(_) => self.kind == 5,
            WorkerReplyV1::AckDeleted(_) => self.kind == 6,
            WorkerReplyV1::Health(_) => self.kind == 7,
            WorkerReplyV1::Closed => self.kind == 8,
            WorkerReplyV1::FileExported(items) => self.kind == 9 && self.selected_files(items),
            WorkerReplyV1::FileImported(items) => {
                self.kind == 10
                    && items.len() == self.receive_limit
                    && (1..=usize::from(MAX_WORKER_RECEIVE_ITEMS_V1)).contains(&items.len())
            }
            WorkerReplyV1::FileReceived(items) => self.kind == 11 && self.selected_files(items),
        };
        if matches { Ok(()) } else { Err(WorkerIpcError) }
    }
    fn receipt(&self, receipt: CarrierReceipt, evidence: CarrierEvidence) -> bool {
        self.operation == Some(receipt.operation_id()) && receipt.evidence() == evidence
    }
    fn selected_files(&self, items: &[SealedSubmission]) -> bool {
        items.len() == self.receive_limit
            && valid_file_items(items).is_ok()
            && self.file_ids.as_deref().is_some_and(|ids| {
                items.iter().zip(ids).all(|(item, id)| {
                    Some(item.durable_operation_id()) == *id
                        && !item.expiry().is_expired_at(self.file_now)
                })
            })
    }
}
impl WorkerRequestV1 {
    pub(super) const fn kind(&self) -> u8 {
        match self {
            Self::Submit { .. } => 1,
            Self::Cancel(_) => 2,
            Self::Reconcile { .. } => 3,
            Self::Receive { .. } => 4,
            Self::Probe { .. } => 5,
            Self::AckDelete(_) => 6,
            Self::Health => 7,
            Self::Close => 8,
            Self::FileExport { .. } => 9,
            Self::FileImport { .. } => 10,
            Self::FileReceive { .. } => 11,
        }
    }
    pub(super) const fn operation(&self) -> Option<CarrierOperation> {
        Some(match self {
            Self::Submit { .. } => CarrierOperation::Submit,
            Self::Cancel(_) => CarrierOperation::Cancel,
            Self::Reconcile { .. } => CarrierOperation::QueryReconcile,
            Self::Receive { .. } => CarrierOperation::Receive,
            Self::Probe { .. } => CarrierOperation::Probe,
            Self::AckDelete(_) => CarrierOperation::AckDelete,
            Self::Health => CarrierOperation::Health,
            Self::Close => CarrierOperation::Close,
            // File extensions have no generic adapter capability mapping.
            Self::FileExport { .. } | Self::FileImport { .. } | Self::FileReceive { .. } => {
                return None;
            }
        })
    }
}

pub(super) fn encode_request(request: &WorkerRequestV1) -> Result<Vec<u8>, WorkerIpcError> {
    let mut out = vec![request.kind()];
    match request {
        WorkerRequestV1::Submit { submission, now_ms } => {
            out.extend(now_ms.to_be_bytes());
            put_submission(&mut out, submission)?;
        }
        WorkerRequestV1::Cancel(id) => out.extend(id.as_bytes()),
        WorkerRequestV1::Reconcile {
            operation_id,
            now_ms,
        } => {
            out.extend(operation_id.as_bytes());
            out.extend(now_ms.to_be_bytes());
        }
        WorkerRequestV1::Receive { max_items, now_ms } => {
            receive_bound(*max_items)?;
            out.extend(max_items.to_be_bytes());
            out.extend(now_ms.to_be_bytes());
        }
        WorkerRequestV1::Probe { route, now_ms } => {
            out.extend(route.as_bytes());
            out.extend(now_ms.to_be_bytes());
        }
        WorkerRequestV1::AckDelete(value) => {
            out.extend(value.operation_id().as_bytes());
            out.extend(value.delete_capability().as_bytes());
        }
        WorkerRequestV1::Health | WorkerRequestV1::Close => {}
        WorkerRequestV1::FileExport {
            operation_ids,
            now_ms,
        }
        | WorkerRequestV1::FileReceive {
            operation_ids,
            now_ms,
        } => {
            valid_file_ids(operation_ids)?;
            out.extend(now_ms.to_be_bytes());
            out.extend(
                u16::try_from(operation_ids.len())
                    .map_err(|_| WorkerIpcError)?
                    .to_be_bytes(),
            );
            for id in operation_ids {
                out.extend(id.as_bytes());
            }
        }
        WorkerRequestV1::FileImport { candidates, now_ms } => {
            valid_file_items(candidates)?;
            out.extend(now_ms.to_be_bytes());
            out.extend(
                u16::try_from(candidates.len())
                    .map_err(|_| WorkerIpcError)?
                    .to_be_bytes(),
            );
            for item in candidates {
                put_submission(&mut out, item)?;
            }
        }
    }
    Ok(out)
}
pub(super) fn decode_request(bytes: &[u8]) -> Result<WorkerRequestV1, WorkerIpcError> {
    let mut input = Reader::new(bytes)?;
    let kind = input.byte()?;
    let request = match kind {
        1 => {
            let now_ms = input.u64()?;
            WorkerRequestV1::Submit {
                submission: input.submission()?,
                now_ms,
            }
        }
        2 => WorkerRequestV1::Cancel(input.operation()?),
        3 => WorkerRequestV1::Reconcile {
            operation_id: input.operation()?,
            now_ms: input.u64()?,
        },
        4 => {
            let max_items = u16::from_be_bytes(input.array()?);
            receive_bound(max_items)?;
            WorkerRequestV1::Receive {
                max_items,
                now_ms: input.u64()?,
            }
        }
        5 => WorkerRequestV1::Probe {
            route: OpaqueRouteHandle::from_opaque_bytes(input.array()?)
                .map_err(|_| WorkerIpcError)?,
            now_ms: input.u64()?,
        },
        6 => WorkerRequestV1::AckDelete(AckDeleteRequest::new(
            input.operation()?,
            OpaqueDeleteCapability::from_opaque_bytes(input.array()?)
                .map_err(|_| WorkerIpcError)?,
        )),
        7 => WorkerRequestV1::Health,
        8 => WorkerRequestV1::Close,
        9 | 11 => {
            let now_ms = input.u64()?;
            let count = input.file_count()?;
            let mut operation_ids = Vec::with_capacity(count);
            for _ in 0..count {
                operation_ids.push(input.operation()?);
            }
            valid_file_ids(&operation_ids)?;
            if kind == 9 {
                WorkerRequestV1::FileExport {
                    operation_ids,
                    now_ms,
                }
            } else {
                WorkerRequestV1::FileReceive {
                    operation_ids,
                    now_ms,
                }
            }
        }
        10 => {
            let now_ms = input.u64()?;
            let candidates = input.file_items()?;
            WorkerRequestV1::FileImport { candidates, now_ms }
        }
        _ => return Err(WorkerIpcError),
    };
    input.end()?;
    Ok(request)
}
fn receive_bound(count: u16) -> Result<(), WorkerIpcError> {
    if (1..=MAX_WORKER_RECEIVE_ITEMS_V1).contains(&count) {
        Ok(())
    } else {
        Err(WorkerIpcError)
    }
}

fn valid_file_ids(ids: &[DurableOperationId]) -> Result<(), WorkerIpcError> {
    receive_bound(u16::try_from(ids.len()).map_err(|_| WorkerIpcError)?)?;
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(WorkerIpcError);
    }
    Ok(())
}
fn valid_file_items(items: &[SealedSubmission]) -> Result<(), WorkerIpcError> {
    receive_bound(u16::try_from(items.len()).map_err(|_| WorkerIpcError)?)?;
    if items
        .windows(2)
        .any(|pair| pair[0].durable_operation_id() >= pair[1].durable_operation_id())
    {
        return Err(WorkerIpcError);
    }
    Ok(())
}

pub(super) fn encode_reply(
    expected: &Expected,
    reply: &WorkerReplyV1,
) -> Result<Vec<u8>, WorkerIpcError> {
    expected.validate(reply)?;
    let mut out = vec![expected.kind];
    if let WorkerReplyV1::Failed(error) = reply {
        out.extend([1, error_byte(*error)]);
        return Ok(out);
    }
    out.push(0);
    match reply {
        WorkerReplyV1::Submitted(receipt) => put_receipt(&mut out, *receipt),
        WorkerReplyV1::Cancelled(result) => out.push(match result {
            CancelOutcome::Cancelled => 0,
            CancelOutcome::AlreadyCancelled => 1,
            CancelOutcome::Unknown => 2,
            CancelOutcome::TooLateIrreversible => 3,
        }),
        WorkerReplyV1::Reconciled(result) => {
            let tag = match result {
                Reconciliation::Unknown => 0,
                Reconciliation::Pending => 1,
                Reconciliation::Accepted(_) => 2,
                Reconciliation::Stored(_) => 3,
                Reconciliation::Irreversible(_) => 4,
                Reconciliation::Rejected => 5,
                Reconciliation::Expired => 6,
                Reconciliation::Cancelled => 7,
                Reconciliation::CancellationTooLate => 8,
            };
            out.push(tag);
            if let Reconciliation::Accepted(receipt)
            | Reconciliation::Stored(receipt)
            | Reconciliation::Irreversible(receipt) = result
            {
                put_receipt(&mut out, *receipt);
            }
        }
        WorkerReplyV1::Received(items)
        | WorkerReplyV1::FileExported(items)
        | WorkerReplyV1::FileReceived(items) => {
            out.extend(
                u16::try_from(items.len())
                    .map_err(|_| WorkerIpcError)?
                    .to_be_bytes(),
            );
            for item in items {
                put_submission(&mut out, item)?;
            }
        }
        WorkerReplyV1::Probed(value) | WorkerReplyV1::AckDeleted(value) => {
            out.push(u8::from(*value));
        }
        WorkerReplyV1::Health(health) => out.push(match health {
            CarrierHealth::Closed => 0,
            CarrierHealth::Ready => 1,
            CarrierHealth::Degraded => 2,
        }),
        WorkerReplyV1::Closed => {}
        WorkerReplyV1::FileImported(items) => {
            out.extend(
                u16::try_from(items.len())
                    .map_err(|_| WorkerIpcError)?
                    .to_be_bytes(),
            );
            for item in items {
                out.push(match item {
                    ImportDisposition::Imported => 0,
                    ImportDisposition::ExactDuplicate => 1,
                });
            }
        }
        WorkerReplyV1::Failed(_) => return Err(WorkerIpcError),
    }
    Ok(out)
}
pub(super) fn decode_reply(
    expected: &Expected,
    bytes: &[u8],
) -> Result<WorkerReplyV1, WorkerIpcError> {
    let mut input = Reader::new(bytes)?;
    if input.byte()? != expected.kind {
        return Err(WorkerIpcError);
    }
    let reply = match input.byte()? {
        1 => WorkerReplyV1::Failed(byte_error(input.byte()?)?),
        0 => match expected.kind {
            1 => WorkerReplyV1::Submitted(input.receipt()?),
            2 => WorkerReplyV1::Cancelled(match input.byte()? {
                0 => CancelOutcome::Cancelled,
                1 => CancelOutcome::AlreadyCancelled,
                2 => CancelOutcome::Unknown,
                3 => CancelOutcome::TooLateIrreversible,
                _ => return Err(WorkerIpcError),
            }),
            3 => WorkerReplyV1::Reconciled(match input.byte()? {
                0 => Reconciliation::Unknown,
                1 => Reconciliation::Pending,
                2 => Reconciliation::Accepted(input.receipt()?),
                3 => Reconciliation::Stored(input.receipt()?),
                4 => Reconciliation::Irreversible(input.receipt()?),
                5 => Reconciliation::Rejected,
                6 => Reconciliation::Expired,
                7 => Reconciliation::Cancelled,
                8 => Reconciliation::CancellationTooLate,
                _ => return Err(WorkerIpcError),
            }),
            4 => {
                let count = usize::from(u16::from_be_bytes(input.array()?));
                if count > usize::from(MAX_WORKER_RECEIVE_ITEMS_V1)
                    || count > expected.receive_limit
                {
                    return Err(WorkerIpcError);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(input.submission()?);
                }
                WorkerReplyV1::Received(items)
            }
            5 => WorkerReplyV1::Probed(input.boolean()?),
            6 => WorkerReplyV1::AckDeleted(input.boolean()?),
            7 => WorkerReplyV1::Health(match input.byte()? {
                0 => CarrierHealth::Closed,
                1 => CarrierHealth::Ready,
                2 => CarrierHealth::Degraded,
                _ => return Err(WorkerIpcError),
            }),
            8 => WorkerReplyV1::Closed,
            9 => WorkerReplyV1::FileExported(input.file_items()?),
            10 => {
                let count = input.file_count()?;
                if count != expected.receive_limit {
                    return Err(WorkerIpcError);
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(match input.byte()? {
                        0 => ImportDisposition::Imported,
                        1 => ImportDisposition::ExactDuplicate,
                        _ => return Err(WorkerIpcError),
                    });
                }
                WorkerReplyV1::FileImported(items)
            }
            11 => WorkerReplyV1::FileReceived(input.file_items()?),
            _ => return Err(WorkerIpcError),
        },
        _ => return Err(WorkerIpcError),
    };
    input.end()?;
    expected.validate(&reply)?;
    Ok(reply)
}

fn put_submission(out: &mut Vec<u8>, value: &SealedSubmission) -> Result<(), WorkerIpcError> {
    if value.ciphertext().len() > MAX_WHOLE_WIRE_BYTES_V1 {
        return Err(WorkerIpcError);
    }
    out.extend(value.durable_operation_id().as_bytes());
    out.extend(value.opaque_route_handle().as_bytes());
    out.push(value.lane() as u8);
    out.extend(value.expiry().unix_ms_bucket().to_be_bytes());
    out.extend(
        u32::try_from(value.ciphertext().len())
            .map_err(|_| WorkerIpcError)?
            .to_be_bytes(),
    );
    out.extend(value.ciphertext().as_bytes());
    Ok(())
}
fn put_receipt(out: &mut Vec<u8>, value: CarrierReceipt) {
    out.extend(value.operation_id().as_bytes());
    out.extend(value.receipt_id().as_bytes());
    out.push(match value.evidence() {
        CarrierEvidence::Accepted => 0,
        CarrierEvidence::Stored => 1,
        CarrierEvidence::Irreversible => 2,
    });
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, WorkerIpcError> {
        if bytes.is_empty() || bytes.len() > MAX_BODY_BYTES {
            return Err(WorkerIpcError);
        }
        Ok(Self { bytes, position: 0 })
    }
    fn take(&mut self, size: usize) -> Result<&'a [u8], WorkerIpcError> {
        let end = self.position.checked_add(size).ok_or(WorkerIpcError)?;
        let value = self.bytes.get(self.position..end).ok_or(WorkerIpcError)?;
        self.position = end;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], WorkerIpcError> {
        self.take(N)?.try_into().map_err(|_| WorkerIpcError)
    }
    fn byte(&mut self) -> Result<u8, WorkerIpcError> {
        Ok(self.array::<1>()?[0])
    }
    fn u64(&mut self) -> Result<u64, WorkerIpcError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn boolean(&mut self) -> Result<bool, WorkerIpcError> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WorkerIpcError),
        }
    }
    fn operation(&mut self) -> Result<DurableOperationId, WorkerIpcError> {
        DurableOperationId::from_opaque_bytes(self.array()?).map_err(|_| WorkerIpcError)
    }
    fn file_count(&mut self) -> Result<usize, WorkerIpcError> {
        let count = u16::from_be_bytes(self.array()?);
        receive_bound(count)?;
        Ok(usize::from(count))
    }
    fn file_items(&mut self) -> Result<Vec<SealedSubmission>, WorkerIpcError> {
        let count = self.file_count()?;
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(self.submission()?);
        }
        valid_file_items(&items)?;
        Ok(items)
    }
    fn submission(&mut self) -> Result<SealedSubmission, WorkerIpcError> {
        let operation = self.operation()?;
        let route =
            OpaqueRouteHandle::from_opaque_bytes(self.array()?).map_err(|_| WorkerIpcError)?;
        if self.byte()? != 0 {
            return Err(WorkerIpcError);
        }
        let expiry = Expiry::from_unix_ms_bucket(self.u64()?).map_err(|_| WorkerIpcError)?;
        let size =
            usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| WorkerIpcError)?;
        if size > MAX_WHOLE_WIRE_BYTES_V1 {
            return Err(WorkerIpcError);
        }
        let ciphertext =
            ExactCiphertext::from_canonical_bytes(self.take(size)?).map_err(|_| WorkerIpcError)?;
        SealedSubmission::new(operation, route, Lane::Standard, expiry, ciphertext)
            .map_err(|_| WorkerIpcError)
    }
    fn receipt(&mut self) -> Result<CarrierReceipt, WorkerIpcError> {
        let operation = self.operation()?;
        let receipt =
            OpaqueReceiptId::from_opaque_bytes(self.array()?).map_err(|_| WorkerIpcError)?;
        let evidence = match self.byte()? {
            0 => CarrierEvidence::Accepted,
            1 => CarrierEvidence::Stored,
            2 => CarrierEvidence::Irreversible,
            _ => return Err(WorkerIpcError),
        };
        Ok(CarrierReceipt::new(operation, receipt, evidence))
    }
    fn end(&self) -> Result<(), WorkerIpcError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(WorkerIpcError)
        }
    }
}

const ERRORS: [CarrierError; 20] = [
    CarrierError::InvalidOperationId,
    CarrierError::InvalidRouteHandle,
    CarrierError::InvalidReceiptId,
    CarrierError::InvalidDeleteCapability,
    CarrierError::InvalidLane,
    CarrierError::InvalidExpiry,
    CarrierError::InvalidCapabilities,
    CarrierError::UnsupportedOperation,
    CarrierError::UnsupportedLane,
    CarrierError::LimitExceeded,
    CarrierError::Expired,
    CarrierError::Closed,
    CarrierError::OperationCollision,
    CarrierError::Ambiguous,
    CarrierError::AuthenticationFailed,
    CarrierError::Malformed,
    CarrierError::EnvelopeFieldMismatch,
    CarrierError::CapacityExceeded,
    CarrierError::SecureBackendUnavailable,
    CarrierError::InvariantViolation,
];
fn error_byte(error: CarrierError) -> u8 {
    // Fixed total vocabulary, not Rust discriminant serialization.
    match error {
        CarrierError::InvalidOperationId => 0,
        CarrierError::InvalidRouteHandle => 1,
        CarrierError::InvalidReceiptId => 2,
        CarrierError::InvalidDeleteCapability => 3,
        CarrierError::InvalidLane => 4,
        CarrierError::InvalidExpiry => 5,
        CarrierError::InvalidCapabilities => 6,
        CarrierError::UnsupportedOperation => 7,
        CarrierError::UnsupportedLane => 8,
        CarrierError::LimitExceeded => 9,
        CarrierError::Expired => 10,
        CarrierError::Closed => 11,
        CarrierError::OperationCollision => 12,
        CarrierError::Ambiguous => 13,
        CarrierError::AuthenticationFailed => 14,
        CarrierError::Malformed => 15,
        CarrierError::EnvelopeFieldMismatch => 16,
        CarrierError::CapacityExceeded => 17,
        CarrierError::SecureBackendUnavailable => 18,
        CarrierError::InvariantViolation => 19,
    }
}
fn byte_error(value: u8) -> Result<CarrierError, WorkerIpcError> {
    ERRORS
        .get(usize::from(value))
        .copied()
        .ok_or(WorkerIpcError)
}
