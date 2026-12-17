//! Authenticated encryption for a descriptor-bootstrapped, single-flight worker.
//! Bootstrap confidentiality/peer identity require a private inherited channel;
//! these bytes must never travel over an untrusted socket, argv, environment or log.

use super::worker_wire::{
    Expected, HEADER_BYTES, MAX_BODY_BYTES, MAX_WORKER_FRAME_BYTES_V1, MAX_WORKER_REQUESTS_V1,
    WorkerIpcError, WorkerReplyV1, WorkerRequestV1, decode_reply, decode_request, encode_reply,
    encode_request,
};
use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{Aead, KeyInit, Payload, array::Array},
};
use std::fmt::{Debug, Formatter};
use wobbegong_carrier_api::{CarrierAdapterV1, CarrierError, CarrierOperation};
use zeroize::Zeroizing;

/// Exact private descriptor-bootstrap length: magic, session id, two independent keys.
pub const WORKER_BOOTSTRAP_BYTES_V1: usize = 88;
const BOOTSTRAP_MAGIC: &[u8; 8] = b"WBGCIB01";
const FRAME_MAGIC: &[u8; 8] = b"WBGCIF01";

/// One-use private launch material. Not an endpoint key or carrier request.
///
/// Only a trusted launcher may deliver this over a fresh private inherited
/// descriptor. No remote authentication, executable authorization, sandbox or
/// quiescence is established by possessing these bytes.
pub struct WorkerBootstrapV1(Zeroizing<[u8; WORKER_BOOTSTRAP_BYTES_V1]>);
impl WorkerBootstrapV1 {
    /// Borrows secret bytes solely for private descriptor delivery.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }
}
impl Debug for WorkerBootstrapV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerBootstrapV1([REDACTED])")
    }
}

/// Bounded frame bytes. Construction alone does not authenticate a peer or payload.
#[derive(Clone)]
pub struct WorkerFrameV1(Vec<u8>);
impl WorkerFrameV1 {
    /// Borrows exact encrypted frame bytes including their length prefix.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    /// Applies coarse framing bounds; session validation remains mandatory.
    ///
    /// # Errors
    /// Rejects malformed length, magic, direction, or an over-limit frame.
    pub fn from_untrusted_bytes(bytes: &[u8]) -> Result<Self, WorkerIpcError> {
        frame_shape(bytes)?;
        Ok(Self(bytes.to_vec()))
    }
}
impl Debug for WorkerFrameV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerFrameV1([REDACTED])")
    }
}

struct Material {
    session: [u8; 16],
    transmit: Zeroizing<[u8; 32]>,
    receive: Zeroizing<[u8; 32]>,
    direction: u8,
}
impl Material {
    fn from_bootstrap(bytes: &[u8], direction: u8) -> Result<Self, WorkerIpcError> {
        if bytes.len() != WORKER_BOOTSTRAP_BYTES_V1 || &bytes[..8] != BOOTSTRAP_MAGIC {
            return Err(WorkerIpcError);
        }
        let session: [u8; 16] = bytes[8..24].try_into().map_err(|_| WorkerIpcError)?;
        let mut first = Zeroizing::new([0; 32]);
        first.copy_from_slice(&bytes[24..56]);
        let mut second = Zeroizing::new([0; 32]);
        second.copy_from_slice(&bytes[56..88]);
        if session == [0; 16] || *first == [0; 32] || *second == [0; 32] || first == second {
            return Err(WorkerIpcError);
        }
        let (transmit, receive) = if direction == 1 {
            (first, second)
        } else {
            (second, first)
        };
        Ok(Self {
            session,
            transmit,
            receive,
            direction,
        })
    }
    fn seal(&self, sequence: u64, body: &[u8]) -> Result<WorkerFrameV1, WorkerIpcError> {
        if body.is_empty() || body.len() > MAX_BODY_BYTES || sequence > MAX_WORKER_REQUESTS_V1 {
            return Err(WorkerIpcError);
        }
        let size = HEADER_BYTES + body.len() + 16;
        let mut frame = Vec::with_capacity(size);
        frame.extend(
            u32::try_from(size - 4)
                .map_err(|_| WorkerIpcError)?
                .to_be_bytes(),
        );
        frame.extend(FRAME_MAGIC);
        frame.push(self.direction);
        frame.extend(self.session);
        frame.extend(sequence.to_be_bytes());
        let nonce = nonce(self.direction, sequence);
        let sealed = Aes256GcmSiv::new((&*self.transmit).into())
            .encrypt(
                &Array(nonce),
                Payload {
                    msg: body,
                    aad: &frame,
                },
            )
            .map_err(|_| WorkerIpcError)?;
        frame.extend(sealed);
        Ok(WorkerFrameV1(frame))
    }
    fn open(&self, sequence: u64, frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, WorkerIpcError> {
        frame_shape(frame)?;
        let incoming = if self.direction == 1 { 2 } else { 1 };
        if frame[12] != incoming
            || frame[13..29] != self.session
            || frame[29..37] != sequence.to_be_bytes()
            || sequence > MAX_WORKER_REQUESTS_V1
        {
            return Err(WorkerIpcError);
        }
        Aes256GcmSiv::new((&*self.receive).into())
            .decrypt(
                &Array(nonce(incoming, sequence)),
                Payload {
                    msg: &frame[HEADER_BYTES..],
                    aad: &frame[..HEADER_BYTES],
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| WorkerIpcError)
    }
}
fn nonce(direction: u8, sequence: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[3] = direction;
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}
fn frame_shape(bytes: &[u8]) -> Result<(), WorkerIpcError> {
    if !(HEADER_BYTES + 17..=MAX_WORKER_FRAME_BYTES_V1).contains(&bytes.len()) {
        return Err(WorkerIpcError);
    }
    let size = usize::try_from(u32::from_be_bytes(
        bytes[..4].try_into().map_err(|_| WorkerIpcError)?,
    ))
    .map_err(|_| WorkerIpcError)?;
    if size != bytes.len() - 4 || &bytes[4..12] != FRAME_MAGIC || !matches!(bytes[12], 1 | 2) {
        return Err(WorkerIpcError);
    }
    Ok(())
}

enum ClientState {
    AwaitingReady,
    Ready,
    Pending { sequence: u64, expected: Expected },
    Closed,
}
/// Trusted-parent single-flight IPC state, separate from the encrypted journal.
///
/// Any framing/authentication/correlation failure is terminal. Dropping an I/O
/// future requires the caller to abort this session and supervise worker cleanup;
/// this synchronous codec neither detects a dropped future nor proves quiescence.
pub struct WorkerClientV1 {
    material: Option<Material>,
    state: ClientState,
    next: u64,
}
impl WorkerClientV1 {
    /// Generates fresh independent directional keys and a session id from the OS.
    ///
    /// # Errors
    /// Entropy failure or invalid reserved random output refuses startup.
    pub fn generate() -> Result<(Self, WorkerBootstrapV1), WorkerIpcError> {
        let mut bytes = Zeroizing::new([0; WORKER_BOOTSTRAP_BYTES_V1]);
        getrandom::fill(&mut bytes[8..]).map_err(|_| WorkerIpcError)?;
        bytes[..8].copy_from_slice(BOOTSTRAP_MAGIC);
        let material = Material::from_bootstrap(bytes.as_ref(), 1)?;
        Ok((
            Self {
                material: Some(material),
                state: ClientState::AwaitingReady,
                next: 1,
            },
            WorkerBootstrapV1(bytes),
        ))
    }
    /// Authenticates the unique worker-ready record before any request.
    ///
    /// # Errors
    /// Wrong state, key, session, direction, sequence or payload closes the session.
    pub fn accept_ready(&mut self, frame: &[u8]) -> Result<(), WorkerIpcError> {
        let previous = std::mem::replace(&mut self.state, ClientState::Closed);
        let material = self.material.take();
        let result = (|| {
            if !matches!(previous, ClientState::AwaitingReady) {
                return Err(WorkerIpcError);
            }
            let body = material.as_ref().ok_or(WorkerIpcError)?.open(0, frame)?;
            if body.as_slice() != [0] {
                return Err(WorkerIpcError);
            }
            Ok(())
        })();
        if result.is_ok() {
            self.material = material;
            self.state = ClientState::Ready;
        } else {
            self.abort();
        }
        result
    }
    /// Encodes exactly one request, retaining its expected response before I/O.
    ///
    /// # Errors
    /// A second pending request, invalid request or exhausted session is terminal.
    pub fn request(&mut self, request: &WorkerRequestV1) -> Result<WorkerFrameV1, WorkerIpcError> {
        let previous = std::mem::replace(&mut self.state, ClientState::Closed);
        let material = self.material.take();
        let result = (|| {
            if !matches!(previous, ClientState::Ready) || self.next > MAX_WORKER_REQUESTS_V1 {
                return Err(WorkerIpcError);
            }
            let body = Zeroizing::new(encode_request(request)?);
            material
                .as_ref()
                .ok_or(WorkerIpcError)?
                .seal(self.next, &body)
        })();
        if result.is_ok() {
            self.material = material;
            self.state = ClientState::Pending {
                sequence: self.next,
                expected: Expected::new(request),
            };
        } else {
            self.abort();
        }
        result
    }
    /// Authenticates and correlates the one pending reply before exposing it.
    ///
    /// # Errors
    /// Malformed/duplicate/reflected/foreign replies and contradictory receipts close.
    pub fn accept_reply(&mut self, frame: &[u8]) -> Result<WorkerReplyV1, WorkerIpcError> {
        let previous = std::mem::replace(&mut self.state, ClientState::Closed);
        let material = self.material.take();
        let result = (|| {
            let ClientState::Pending { sequence, expected } = previous else {
                return Err(WorkerIpcError);
            };
            let body = material
                .as_ref()
                .ok_or(WorkerIpcError)?
                .open(sequence, frame)?;
            let reply = decode_reply(&expected, &body)?;
            Ok((
                reply,
                expected.closes() || sequence == MAX_WORKER_REQUESTS_V1,
            ))
        })();
        match result {
            Ok((reply, closes)) => {
                if closes {
                    self.abort();
                } else {
                    self.material = material;
                    self.next += 1;
                    self.state = ClientState::Ready;
                }
                Ok(reply)
            }
            Err(error) => {
                self.abort();
                Err(error)
            }
        }
    }
    /// Irreversibly drops IPC keys. It does not stop or reap the external worker.
    pub fn abort(&mut self) {
        self.material = None;
        self.state = ClientState::Closed;
    }
    /// Reports terminal codec state, not process liveness.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.state, ClientState::Closed)
    }
}
impl Debug for WorkerClientV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerClientV1([REDACTED])")
    }
}

enum ServerState {
    Fresh,
    Ready,
    Closed,
}
/// Worker-side IPC engine. Adapter calls receive only sealed carrier fields.
pub struct WorkerServerV1 {
    material: Option<Material>,
    state: ServerState,
    next: u64,
}
impl WorkerServerV1 {
    /// Consumes a checked private descriptor bootstrap into zeroizing key storage.
    ///
    /// # Errors
    /// Rejects wrong length/version, zero session/keys and equal directional keys.
    /// The caller must authenticate and protect the descriptor, and erase its copy.
    pub fn from_bootstrap(bytes: &[u8]) -> Result<Self, WorkerIpcError> {
        Ok(Self {
            material: Some(Material::from_bootstrap(bytes, 2)?),
            state: ServerState::Fresh,
            next: 1,
        })
    }
    /// Opens the adapter and seals one unique ready record.
    ///
    /// # Errors
    /// Duplicate startup, missing open capability or failed open is terminal.
    pub fn ready(
        &mut self,
        adapter: &mut impl CarrierAdapterV1,
    ) -> Result<WorkerFrameV1, WorkerIpcError> {
        let previous = std::mem::replace(&mut self.state, ServerState::Closed);
        let material = self.material.take();
        let result = (|| {
            if !matches!(previous, ServerState::Fresh)
                || !adapter.capabilities().supports(CarrierOperation::Open)
            {
                return Err(WorkerIpcError);
            }
            adapter.open().map_err(|_| WorkerIpcError)?;
            material.as_ref().ok_or(WorkerIpcError)?.seal(0, &[0])
        })();
        if result.is_ok() {
            self.material = material;
            self.state = ServerState::Ready;
        }
        result
    }
    /// Authenticates one request before a capability-gated adapter invocation.
    ///
    /// # Errors
    /// Invalid channel state/frames or malformed adapter output closes with no
    /// unauthenticated error oracle. Adapter effects may have occurred before an
    /// output failure; the trusted journal must retain uncertainty.
    pub fn handle(
        &mut self,
        frame: &[u8],
        adapter: &mut impl CarrierAdapterV1,
    ) -> Result<WorkerFrameV1, WorkerIpcError> {
        self.handle_with(frame, adapter, invoke)
    }

    /// Handles the bounded file-handoff extension for a concrete keyless file
    /// adapter. Ordinary commands retain the same capability checks. This does
    /// not authenticate an imported endpoint message or confirm physical export.
    /// # Errors
    /// Has the same terminal IPC failure and uncertain-effect rules as `handle`.
    pub fn handle_file(
        &mut self,
        frame: &[u8],
        adapter: &mut wobbegong_carrier_file::FileBundleAdapter,
    ) -> Result<WorkerFrameV1, WorkerIpcError> {
        self.handle_with(frame, adapter, super::worker_file::invoke)
    }

    fn handle_with<A: CarrierAdapterV1>(
        &mut self,
        frame: &[u8],
        adapter: &mut A,
        invoke: fn(&mut A, WorkerRequestV1) -> WorkerReplyV1,
    ) -> Result<WorkerFrameV1, WorkerIpcError> {
        let previous = std::mem::replace(&mut self.state, ServerState::Closed);
        let material = self.material.take();
        let result = (|| {
            if !matches!(previous, ServerState::Ready) || self.next > MAX_WORKER_REQUESTS_V1 {
                return Err(WorkerIpcError);
            }
            let keys = material.as_ref().ok_or(WorkerIpcError)?;
            let body = keys.open(self.next, frame)?;
            let request = decode_request(&body)?;
            let expected = Expected::new(&request);
            let reply = invoke(adapter, request);
            let body = Zeroizing::new(encode_reply(&expected, &reply)?);
            let closes = expected.closes() || self.next == MAX_WORKER_REQUESTS_V1;
            if closes && !expected.closes() {
                adapter.close().map_err(|_| WorkerIpcError)?;
            }
            Ok((keys.seal(self.next, &body)?, closes))
        })();
        match result {
            Ok((frame, closes)) => {
                if !closes {
                    self.material = material;
                    self.next += 1;
                    self.state = ServerState::Ready;
                }
                Ok(frame)
            }
            Err(error) => {
                self.material = None;
                Err(error)
            }
        }
    }
    /// Reports terminal codec state only, not worker or descendant quiescence.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        matches!(self.state, ServerState::Closed)
    }
}
impl Debug for WorkerServerV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerServerV1([REDACTED])")
    }
}

pub(super) fn invoke(
    adapter: &mut impl CarrierAdapterV1,
    request: WorkerRequestV1,
) -> WorkerReplyV1 {
    let Some(operation) = request.operation() else {
        return WorkerReplyV1::Failed(CarrierError::UnsupportedOperation);
    };
    if !adapter.capabilities().supports(operation) {
        return WorkerReplyV1::Failed(CarrierError::UnsupportedOperation);
    }
    if let WorkerRequestV1::Submit { submission, now_ms } = &request {
        if !adapter.capabilities().supports_lane(submission.lane()) {
            return WorkerReplyV1::Failed(CarrierError::UnsupportedLane);
        }
        if submission.ciphertext().len() > adapter.capabilities().max_whole_wire_bytes() {
            return WorkerReplyV1::Failed(CarrierError::LimitExceeded);
        }
        if submission.expiry().is_expired_at(*now_ms) {
            return WorkerReplyV1::Failed(CarrierError::Expired);
        }
    }
    let result = match request {
        WorkerRequestV1::Submit { submission, now_ms } => adapter
            .submit(&submission, now_ms)
            .map(WorkerReplyV1::Submitted),
        WorkerRequestV1::Cancel(operation) => {
            adapter.cancel(operation).map(WorkerReplyV1::Cancelled)
        }
        WorkerRequestV1::Reconcile {
            operation_id,
            now_ms,
        } => adapter
            .query_reconcile(operation_id, now_ms)
            .map(WorkerReplyV1::Reconciled),
        WorkerRequestV1::Receive { max_items, now_ms } => adapter
            .receive(usize::from(max_items), now_ms)
            .map(WorkerReplyV1::Received),
        WorkerRequestV1::Probe { route, now_ms } => {
            adapter.probe(route, now_ms).map(WorkerReplyV1::Probed)
        }
        WorkerRequestV1::AckDelete(request) => {
            adapter.ack_delete(request).map(WorkerReplyV1::AckDeleted)
        }
        WorkerRequestV1::Health => Ok(WorkerReplyV1::Health(adapter.health())),
        WorkerRequestV1::Close => adapter.close().map(|()| WorkerReplyV1::Closed),
        WorkerRequestV1::FileExport { .. }
        | WorkerRequestV1::FileImport { .. }
        | WorkerRequestV1::FileReceive { .. } => Err(CarrierError::UnsupportedOperation),
    };
    result.unwrap_or_else(WorkerReplyV1::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use wobbegong_carrier_api::*;
    use wobbegong_carrier_file::FileBundleAdapter;
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    fn submission() -> SealedSubmission {
        let wire = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                10_000,
                [7; 32],
                vec![5; 60_000],
            )
            .unwrap(),
        )
        .unwrap();
        SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([6; 32]).unwrap(),
            OpaqueRouteHandle::from_opaque_bytes([7; 32]).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(10_000).unwrap(),
            ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
        )
        .unwrap()
    }
    struct BadAdapter {
        inner: FileBundleAdapter,
        capabilities: Option<CarrierCapabilities>,
        mode: u8,
        calls: Cell<u32>,
    }
    impl CarrierAdapterV1 for BadAdapter {
        fn capabilities(&self) -> &CarrierCapabilities {
            self.capabilities
                .as_ref()
                .unwrap_or(self.inner.capabilities())
        }
        fn probe(&self, route: OpaqueRouteHandle, now: u64) -> Result<bool, CarrierError> {
            self.inner.probe(route, now)
        }
        fn open(&mut self) -> Result<(), CarrierError> {
            self.inner.open()
        }
        fn submit(
            &mut self,
            item: &SealedSubmission,
            now: u64,
        ) -> Result<CarrierReceipt, CarrierError> {
            self.calls.set(self.calls.get() + 1);
            let receipt = self.inner.submit(item, now)?;
            Ok(CarrierReceipt::new(
                DurableOperationId::from_opaque_bytes([8; 32]).unwrap(),
                receipt.receipt_id(),
                receipt.evidence(),
            ))
        }
        fn receive(&mut self, _: usize, _: u64) -> Result<Vec<SealedSubmission>, CarrierError> {
            self.calls.set(self.calls.get() + 1);
            Ok(vec![submission(), submission()])
        }
        fn query_reconcile(
            &mut self,
            operation: DurableOperationId,
            _: u64,
        ) -> Result<Reconciliation, CarrierError> {
            self.calls.set(self.calls.get() + 1);
            Ok(Reconciliation::Accepted(CarrierReceipt::new(
                operation,
                OpaqueReceiptId::from_opaque_bytes([9; 32]).unwrap(),
                CarrierEvidence::Stored,
            )))
        }
        fn ack_delete(&mut self, request: AckDeleteRequest) -> Result<bool, CarrierError> {
            self.inner.ack_delete(request)
        }
        fn cancel(&mut self, operation: DurableOperationId) -> Result<CancelOutcome, CarrierError> {
            self.inner.cancel(operation)
        }
        fn health(&self) -> CarrierHealth {
            self.calls.set(self.calls.get() + 1);
            assert_ne!(self.mode, 3, "fixed adapter panic");
            self.inner.health()
        }
        fn close(&mut self) -> Result<(), CarrierError> {
            self.inner.close()
        }
    }

    #[test]
    fn hostile_adapter_output_and_panic_are_terminal_after_possible_effect() {
        for mode in 0..4 {
            let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
            let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
            let mut adapter = BadAdapter {
                inner: FileBundleAdapter::new().unwrap(),
                capabilities: None,
                mode,
                calls: Cell::new(0),
            };
            client
                .accept_ready(server.ready(&mut adapter).unwrap().as_bytes())
                .unwrap();
            let item = submission();
            let operation = item.durable_operation_id();
            let request = match mode {
                0 => WorkerRequestV1::Submit {
                    submission: item,
                    now_ms: 800,
                },
                1 => WorkerRequestV1::Reconcile {
                    operation_id: operation,
                    now_ms: 800,
                },
                2 => WorkerRequestV1::Receive {
                    max_items: 1,
                    now_ms: 800,
                },
                _ => WorkerRequestV1::Health,
            };
            let frame = client.request(&request).unwrap();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                server.handle(frame.as_bytes(), &mut adapter)
            }));
            if mode == 3 {
                assert!(result.is_err());
            } else {
                assert!(result.unwrap().is_err());
            }
            assert!(server.is_closed());
            assert!(server.material.is_none());
            assert_eq!(adapter.calls.get(), 1);
            assert!(server.handle(frame.as_bytes(), &mut adapter).is_err());
            assert_eq!(adapter.calls.get(), 1);
            if mode == 0 {
                // Failure cannot imply that the adapter had no effect.
                assert!(matches!(
                    adapter.inner.query_reconcile(operation, 800),
                    Ok(Reconciliation::Accepted(_))
                ));
            }
        }
    }

    #[test]
    fn full_bound_batch_frame_and_authenticated_malformed_reply_controls() {
        let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
        let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
        let mut adapter = FileBundleAdapter::new().unwrap();
        client
            .accept_ready(server.ready(&mut adapter).unwrap().as_bytes())
            .unwrap();
        let request = WorkerRequestV1::Receive {
            max_items: 8,
            now_ms: 800,
        };
        let _ = client.request(&request).unwrap();
        let reply = WorkerReplyV1::Received(vec![submission(); 8]);
        let body = encode_reply(&Expected::new(&request), &reply).unwrap();
        // The file-import request additionally carries an eight-byte clock;
        // its fixed prefix is seven bytes longer than a receive reply.
        assert_eq!(body.len() + 7, MAX_BODY_BYTES);
        let frame = server.material.as_ref().unwrap().seal(1, &body).unwrap();
        assert_eq!(frame.as_bytes().len() + 7, MAX_WORKER_FRAME_BYTES_V1);
        assert_eq!(client.accept_reply(frame.as_bytes()).unwrap(), reply);

        for body in [
            vec![4, 0, 0, 9],
            vec![7, 0, 1],
            vec![4, 2],
            vec![4, 1, 20],
            vec![4, 0, 0, 0, 0],
        ] {
            let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
            let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
            let mut adapter = FileBundleAdapter::new().unwrap();
            client
                .accept_ready(server.ready(&mut adapter).unwrap().as_bytes())
                .unwrap();
            let _ = client.request(&request).unwrap();
            let frame = server.material.as_ref().unwrap().seal(1, &body).unwrap();
            assert!(client.accept_reply(frame.as_bytes()).is_err());
            assert!(client.is_closed());
            assert!(client.material.is_none());
        }
    }

    #[test]
    fn worker_enforces_advertised_size_and_expiry_before_adapter_call() {
        for limited in [false, true] {
            let capabilities = if limited {
                Some(
                    CarrierCapabilities::new(
                        std::collections::BTreeSet::from([
                            CarrierOperation::Open,
                            CarrierOperation::Submit,
                        ]),
                        std::collections::BTreeSet::from([Lane::Standard]),
                        Directionality::HalfDuplex,
                        Ordering::PerRoute,
                        Reliability::IdempotentSubmit,
                        StoreForwardDurability::Physical,
                        4096,
                        FragmentSupport::None,
                        LatencyClass::Physical,
                        CarrierAcknowledgementLevel::Stored,
                        CancelSemantics::Unsupported,
                        true,
                    )
                    .unwrap(),
                )
            } else {
                None
            };
            let mut adapter = BadAdapter {
                inner: FileBundleAdapter::new().unwrap(),
                capabilities,
                mode: 0,
                calls: Cell::new(0),
            };
            let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
            let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
            client
                .accept_ready(server.ready(&mut adapter).unwrap().as_bytes())
                .unwrap();
            let request = WorkerRequestV1::Submit {
                submission: submission(),
                now_ms: if limited { 800 } else { 10_000 },
            };
            let frame = client.request(&request).unwrap();
            let reply = server.handle(frame.as_bytes(), &mut adapter).unwrap();
            assert_eq!(
                client.accept_reply(reply.as_bytes()).unwrap(),
                WorkerReplyV1::Failed(if limited {
                    CarrierError::LimitExceeded
                } else {
                    CarrierError::Expired
                })
            );
            assert_eq!(adapter.calls.get(), 0);
            assert!(!client.is_closed() && !server.is_closed());
        }
    }

    #[test]
    fn authenticated_noncanonical_request_does_not_reach_adapter() {
        let request = WorkerRequestV1::Submit {
            submission: submission(),
            now_ms: 800,
        };
        let canonical = encode_request(&request).unwrap();
        let mut malformed = vec![
            vec![0],
            vec![9],
            vec![7, 0],
            vec![4, 0, 9, 0, 0, 0, 0, 0, 0, 3, 32],
        ];
        for (offset, value) in [(73, 1), (74, 1), (82, 255)] {
            let mut bytes = canonical.clone();
            bytes[offset] = value;
            malformed.push(bytes);
        }
        for body in malformed {
            let (client, bootstrap) = WorkerClientV1::generate().unwrap();
            let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
            let mut adapter = FileBundleAdapter::new().unwrap();
            let _ = server.ready(&mut adapter).unwrap();
            let frame = client.material.as_ref().unwrap().seal(1, &body).unwrap();
            assert!(server.handle(frame.as_bytes(), &mut adapter).is_err());
            assert!(server.is_closed());
            assert!(server.material.is_none());
            assert_eq!(
                adapter
                    .query_reconcile(submission().durable_operation_id(), 800)
                    .unwrap(),
                Reconciliation::Unknown
            );
        }
    }
}
