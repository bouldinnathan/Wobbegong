#![cfg(feature = "worker-evidence")]
//! Synthetic sealed file handoff; neither recipient authentication nor durability.

use std::io::Write;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use wobbegong_carrier_api::{
    CancelOutcome, CarrierAdapterV1, CarrierError, CarrierEvidence, CarrierHealth,
    DurableOperationId, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle, Reconciliation,
    SealedSubmission,
};
use wobbegong_carrier_file::{
    BundleAuthenticationKey, FileBundleAdapter, ImportDisposition, decode_bundle, encode_bundle,
};
use wobbegong_carrier_host::{
    MAX_WORKER_FRAME_BYTES_V1, WorkerClientV1, WorkerReplyV1, WorkerRequestV1, WorkerServerV1,
    read_worker_frame_v1, write_worker_frame_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(value: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([value; 32]).unwrap()
}

fn submission(value: u8, payload: u8, route: u8, expiry: u64, bytes: usize) -> SealedSubmission {
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            expiry,
            [route; 32],
            vec![payload; bytes],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        operation(value),
        OpaqueRouteHandle::from_opaque_bytes([route; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(expiry).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn item(value: u8) -> SealedSubmission {
    submission(value, value, value + 1, 10_000, 16)
}

fn export(ids: &[u8], now_ms: u64) -> WorkerRequestV1 {
    WorkerRequestV1::FileExport {
        operation_ids: ids.iter().copied().map(operation).collect(),
        now_ms,
    }
}

fn import(candidates: Vec<SealedSubmission>, now_ms: u64) -> WorkerRequestV1 {
    WorkerRequestV1::FileImport { candidates, now_ms }
}

fn selected_receive(ids: &[u8], now_ms: u64) -> WorkerRequestV1 {
    WorkerRequestV1::FileReceive {
        operation_ids: ids.iter().copied().map(operation).collect(),
        now_ms,
    }
}

struct LocalWorker {
    client: WorkerClientV1,
    server: WorkerServerV1,
    adapter: FileBundleAdapter,
}

impl LocalWorker {
    fn new() -> Self {
        let (mut client, bootstrap) = WorkerClientV1::generate().unwrap();
        let mut server = WorkerServerV1::from_bootstrap(bootstrap.as_bytes()).unwrap();
        drop(bootstrap);
        let mut adapter = FileBundleAdapter::new().unwrap();
        let ready = server.ready(&mut adapter).unwrap();
        client.accept_ready(ready.as_bytes()).unwrap();
        Self {
            client,
            server,
            adapter,
        }
    }

    fn exchange(&mut self, request: &WorkerRequestV1, file_handler: bool) -> WorkerReplyV1 {
        let frame = self.client.request(request).unwrap();
        let response = if file_handler {
            self.server.handle_file(frame.as_bytes(), &mut self.adapter)
        } else {
            self.server.handle(frame.as_bytes(), &mut self.adapter)
        }
        .unwrap();
        self.client.accept_reply(response.as_bytes()).unwrap()
    }

    fn call(&mut self, request: &WorkerRequestV1) -> WorkerReplyV1 {
        self.exchange(request, true)
    }

    fn submit(&mut self, submission: &SealedSubmission) {
        let WorkerReplyV1::Submitted(receipt) = self.call(&WorkerRequestV1::Submit {
            submission: submission.clone(),
            now_ms: 1,
        }) else {
            panic!("synthetic worker submit refused");
        };
        assert_eq!(receipt.operation_id(), submission.durable_operation_id());
        assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
    }

    fn received(&mut self, now_ms: u64) -> Vec<SealedSubmission> {
        let WorkerReplyV1::Received(values) = self.call(&WorkerRequestV1::Receive {
            max_items: 8,
            now_ms,
        }) else {
            panic!("synthetic worker receive refused");
        };
        values
    }

    fn assert_accepted(&mut self, id: u8) {
        let WorkerReplyV1::Reconciled(Reconciliation::Accepted(receipt)) =
            self.call(&WorkerRequestV1::Reconcile {
                operation_id: operation(id),
                now_ms: 1,
            })
        else {
            panic!("read-only export promoted or changed carrier evidence");
        };
        assert_eq!(receipt.operation_id(), operation(id));
        assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
    }
}

#[test]
fn two_worker_sessions_preserve_endpoint_authenticated_bundle_and_exact_retries() {
    let mut source = LocalWorker::new();
    let mut target = LocalWorker::new();
    let selected = vec![item(2), item(3)];
    for value in [item(1), item(2), item(3)] {
        source.submit(&value);
    }
    let WorkerReplyV1::FileExported(exported) = source.call(&export(&[2, 3], 1)) else {
        panic!("exact export selection refused");
    };
    assert_eq!(exported, selected);
    // This synthetic endpoint-only key never enters either worker request.
    let key = BundleAuthenticationKey::from_secret_bytes([0xa5; 32]).unwrap();
    let bundle = encode_bundle(&exported, &key, 1).unwrap();
    let authenticated = decode_bundle(&bundle, &key, 1).unwrap();
    assert_eq!(authenticated.submissions(), selected);
    let request = import(authenticated.submissions().to_vec(), 1);
    assert_eq!(
        target.call(&request),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported; 2])
    );
    assert_eq!(target.received(1), selected);
    assert_eq!(
        target.call(&request),
        WorkerReplyV1::FileImported(vec![ImportDisposition::ExactDuplicate; 2])
    );
    assert_eq!(target.received(1), selected);
    assert_eq!(
        source.call(&export(&[2, 3], 1)),
        WorkerReplyV1::FileExported(selected)
    );
    for id in 1..=3 {
        source.assert_accepted(id);
    }
    assert_eq!(source.received(1), [] as [SealedSubmission; 0]);
    for worker in [&mut source, &mut target] {
        assert_eq!(worker.call(&WorkerRequestV1::Close), WorkerReplyV1::Closed);
        assert!(worker.client.is_closed() && worker.server.is_closed());
    }
}

#[test]
fn maximum_eight_full_wire_entries_cross_both_file_messages_exactly() {
    let mut source = LocalWorker::new();
    let mut target = LocalWorker::new();
    let expected: Vec<_> = (1..=8)
        .map(|id| submission(id, id, id + 1, 10_000, 60_000))
        .collect();
    assert!(
        expected
            .iter()
            .all(|value| value.ciphertext().len() == 65_536)
    );
    for value in &expected {
        source.submit(value);
    }
    assert_eq!(
        source.call(&export(&[1, 2, 3, 4, 5, 6, 7, 8], 1)),
        WorkerReplyV1::FileExported(expected.clone())
    );
    let request = target.client.request(&import(expected.clone(), 1)).unwrap();
    assert_eq!(MAX_WORKER_FRAME_BYTES_V1, 524_968);
    assert_eq!(request.as_bytes().len(), 524_968);
    let reply = target
        .server
        .handle_file(request.as_bytes(), &mut target.adapter)
        .unwrap();
    assert_eq!(
        target.client.accept_reply(reply.as_bytes()).unwrap(),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported; 8])
    );
    assert_eq!(target.received(1), expected);
    assert_eq!(
        target.call(&selected_receive(&[1, 2, 3, 4, 5, 6, 7, 8], 1)),
        WorkerReplyV1::FileReceived(expected)
    );
    for id in 1..=8 {
        source.assert_accepted(id);
    }
}

#[test]
fn generic_worker_refuses_both_file_extensions_without_changing_adapter() {
    let mut worker = LocalWorker::new();
    worker.submit(&item(1));
    for request in [export(&[1], 1), import(vec![item(2)], 1)] {
        assert_eq!(
            worker.exchange(&request, false),
            WorkerReplyV1::Failed(CarrierError::UnsupportedOperation)
        );
        assert!(!worker.client.is_closed() && !worker.server.is_closed());
        worker.assert_accepted(1);
        assert_eq!(worker.received(1), [] as [SealedSubmission; 0]);
    }
    assert_eq!(
        worker.call(&WorkerRequestV1::Health),
        WorkerReplyV1::Health(CarrierHealth::Ready)
    );
}

#[test]
fn empty_oversize_reordered_and_duplicate_file_requests_refuse_before_dispatch() {
    for ids in [vec![], vec![2, 1], vec![1, 1], (1..=9).collect()] {
        for request in [
            export(&ids, 1),
            import(ids.iter().copied().map(item).collect(), 1),
            selected_receive(&ids, 1),
        ] {
            let mut worker = LocalWorker::new();
            worker.submit(&item(1));
            assert!(worker.client.request(&request).is_err());
            assert!(worker.client.is_closed());
            assert_eq!(
                worker.adapter.receive(8, 1).unwrap(),
                [] as [SealedSubmission; 0]
            );
            assert!(matches!(
                worker.adapter.query_reconcile(operation(1), 1).unwrap(),
                Reconciliation::Accepted(_)
            ));
        }
    }
}

#[test]
fn missing_and_cancelled_export_selection_does_not_export_a_partial_batch() {
    let mut worker = LocalWorker::new();
    worker.submit(&item(1));
    assert_eq!(
        worker.call(&export(&[1, 2], 1)),
        WorkerReplyV1::Failed(CarrierError::Malformed)
    );
    worker.assert_accepted(1);
    worker.submit(&item(2));
    assert_eq!(
        worker.call(&WorkerRequestV1::Cancel(operation(2))),
        WorkerReplyV1::Cancelled(CancelOutcome::Cancelled)
    );
    assert_eq!(
        worker.call(&export(&[1, 2], 1)),
        WorkerReplyV1::Failed(CarrierError::Malformed)
    );
    worker.assert_accepted(1);
    assert_eq!(
        worker.call(&export(&[1], 1)),
        WorkerReplyV1::FileExported(vec![item(1)])
    );
    assert_eq!(
        worker.call(&WorkerRequestV1::Reconcile {
            operation_id: operation(2),
            now_ms: 1
        }),
        WorkerReplyV1::Reconciled(Reconciliation::Cancelled)
    );
}

#[test]
fn export_and_delayed_import_enforce_exact_expiry_without_partial_staging() {
    let expired = submission(2, 2, 3, 1_000, 16);
    let fresh = submission(1, 1, 2, 2_000, 16);
    let mut source = LocalWorker::new();
    source.submit(&expired);
    assert_eq!(
        source.call(&export(&[2], 999)),
        WorkerReplyV1::FileExported(vec![expired.clone()])
    );
    assert_eq!(
        source.call(&export(&[2], 1_000)),
        WorkerReplyV1::Failed(CarrierError::Expired)
    );
    source.assert_accepted(2);
    let mut target = LocalWorker::new();
    assert_eq!(
        target.call(&import(vec![fresh.clone(), expired], 1_000)),
        WorkerReplyV1::Failed(CarrierError::Expired)
    );
    assert_eq!(target.received(999), [] as [SealedSubmission; 0]);
    assert_eq!(
        target.call(&import(vec![fresh.clone()], 1_000)),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported])
    );
    assert_eq!(target.received(1_999), vec![fresh]);
    assert_eq!(target.received(2_000), [] as [SealedSubmission; 0]);
}

#[test]
fn late_collision_checks_all_submission_fields_and_preserves_dedup_state() {
    for changed in [
        submission(2, 9, 3, 10_000, 16),
        submission(2, 2, 9, 10_000, 16),
        submission(2, 2, 3, 10_001, 16),
    ] {
        let mut target = LocalWorker::new();
        assert_eq!(
            target.call(&import(vec![item(2)], 1)),
            WorkerReplyV1::FileImported(vec![ImportDisposition::Imported])
        );
        assert_eq!(
            target.call(&import(vec![item(1), changed], 1)),
            WorkerReplyV1::Failed(CarrierError::OperationCollision)
        );
        assert_eq!(target.received(1), vec![item(2)]);
        assert_eq!(
            target.call(&import(vec![item(1), item(2)], 1)),
            WorkerReplyV1::FileImported(vec![
                ImportDisposition::Imported,
                ImportDisposition::ExactDuplicate
            ])
        );
        assert_eq!(target.received(1), vec![item(1), item(2)]);
    }
}

#[test]
fn unauthenticated_changed_file_frame_never_stages_candidates() {
    let mut target = LocalWorker::new();
    let request = target.client.request(&import(vec![item(1)], 1)).unwrap();
    let mut corrupted = request.as_bytes().to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(
        target
            .server
            .handle_file(&corrupted, &mut target.adapter)
            .is_err()
    );
    assert!(target.server.is_closed());
    assert_eq!(
        target.adapter.receive(8, 1).unwrap(),
        [] as [SealedSubmission; 0]
    );
}

#[test]
fn new_file_command_and_reply_diagnostics_are_entirely_redacted() {
    for request in [
        export(&[1], 1),
        import(vec![item(1)], 1),
        selected_receive(&[1], 1),
    ] {
        assert_eq!(format!("{request:?}"), "WorkerRequestV1([REDACTED])");
    }
    for reply in [
        WorkerReplyV1::FileExported(vec![item(1)]),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported]),
        WorkerReplyV1::FileImported(vec![ImportDisposition::ExactDuplicate]),
        WorkerReplyV1::FileReceived(vec![item(1)]),
    ] {
        assert_eq!(format!("{reply:?}"), "WorkerReplyV1([REDACTED])");
    }
}

#[test]
fn capacity_failure_is_atomic_and_full_tracker_keeps_exact_retries() {
    fn indexed(index: u32) -> SealedSubmission {
        let template = item(1);
        let mut bytes = [0; 32];
        bytes[28..].copy_from_slice(&index.to_be_bytes());
        SealedSubmission::new(
            DurableOperationId::from_opaque_bytes(bytes).unwrap(),
            template.opaque_route_handle(),
            template.lane(),
            template.expiry(),
            template.ciphertext().clone(),
        )
        .unwrap()
    }
    let mut target = LocalWorker::new();
    // Fixture preparation uses bounded adapter batches; the last-capacity
    // decisions below traverse the actual encrypted file-worker protocol.
    let existing: Vec<_> = (1..4096).map(indexed).collect();
    for batch in existing.chunks(128) {
        target.adapter.stage_untrusted_inbound(batch, 1).unwrap();
    }
    assert_eq!(
        target.call(&import(vec![indexed(4096), indexed(4097)], 1)),
        WorkerReplyV1::Failed(CarrierError::CapacityExceeded)
    );
    assert_eq!(
        target.call(&import(vec![indexed(4096)], 1)),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported])
    );
    assert_eq!(
        target.call(&import(vec![indexed(1), indexed(4096)], 1)),
        WorkerReplyV1::FileImported(vec![ImportDisposition::ExactDuplicate; 2])
    );
    assert_eq!(
        target.call(&import(vec![indexed(4097)], 1)),
        WorkerReplyV1::Failed(CarrierError::CapacityExceeded)
    );
}

#[test]
fn selected_receive_finds_nonprefix_items_after_multiple_import_batches_without_consuming() {
    let mut target = LocalWorker::new();
    let all: Vec<_> = (1..=12).map(item).collect();
    for batch in all.chunks(8) {
        assert_eq!(
            target.call(&import(batch.to_vec(), 1)),
            WorkerReplyV1::FileImported(vec![ImportDisposition::Imported; batch.len()])
        );
    }
    let prefix = all[..8].to_vec();
    assert_eq!(target.received(1), prefix);
    let selected = vec![item(2), item(9), item(12)];
    // The generic adapter seam must refuse even though the exact inputs exist.
    assert_eq!(
        target.exchange(&selected_receive(&[2, 9, 12], 1), false),
        WorkerReplyV1::Failed(CarrierError::UnsupportedOperation)
    );
    assert!(!target.client.is_closed() && !target.server.is_closed());
    for _ in 0..2 {
        assert_eq!(
            target.call(&selected_receive(&[2, 9, 12], 1)),
            WorkerReplyV1::FileReceived(selected.clone())
        );
        assert_eq!(
            target.call(&selected_receive(&[12], 1)),
            WorkerReplyV1::FileReceived(vec![item(12)])
        );
        assert_eq!(target.received(1), prefix);
    }
    for batch in all.chunks(8) {
        assert_eq!(
            target.call(&import(batch.to_vec(), 1)),
            WorkerReplyV1::FileImported(vec![ImportDisposition::ExactDuplicate; batch.len()])
        );
    }
    for id in 1..=12 {
        assert_eq!(
            target.call(&WorkerRequestV1::Reconcile {
                operation_id: operation(id),
                now_ms: 1,
            }),
            WorkerReplyV1::Reconciled(Reconciliation::Unknown)
        );
    }
    // Reading inbound bytes does not create an outbound operation or receipt.
    assert_eq!(
        target.call(&export(&[12], 1)),
        WorkerReplyV1::Failed(CarrierError::Malformed)
    );
    target.submit(&item(13));
    assert_eq!(
        target.call(&selected_receive(&[13], 1)),
        WorkerReplyV1::Failed(CarrierError::Malformed)
    );
    target.assert_accepted(13);
    assert_eq!(
        target.call(&selected_receive(&[2, 9, 12], 1)),
        WorkerReplyV1::FileReceived(selected)
    );
}

#[test]
fn selected_receive_missing_or_expired_member_refuses_whole_selection_without_consumption() {
    let mut target = LocalWorker::new();
    let fresh = submission(1, 1, 2, 2_000, 16);
    let earlier = submission(2, 2, 3, 1_000, 16);
    let originals = vec![fresh.clone(), earlier];
    assert_eq!(
        target.call(&import(originals.clone(), 1)),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported; 2])
    );
    assert_eq!(
        target.call(&selected_receive(&[1, 2], 999)),
        WorkerReplyV1::FileReceived(originals.clone())
    );
    assert_eq!(
        target.call(&selected_receive(&[1, 3], 999)),
        WorkerReplyV1::Failed(CarrierError::Malformed)
    );
    assert_eq!(
        target.call(&selected_receive(&[1, 2], 1_000)),
        WorkerReplyV1::Failed(CarrierError::Expired)
    );
    assert_eq!(
        target.call(&selected_receive(&[1], 1_999)),
        WorkerReplyV1::FileReceived(vec![fresh])
    );
    assert_eq!(
        target.call(&selected_receive(&[1], 2_000)),
        WorkerReplyV1::Failed(CarrierError::Expired)
    );
    // A deliberately earlier synthetic clock proves the refused reads did not
    // consume or remove staged inputs. This is not a trusted-clock assertion.
    assert_eq!(
        target.call(&selected_receive(&[1, 2], 999)),
        WorkerReplyV1::FileReceived(originals.clone())
    );
    assert_eq!(
        target.call(&import(originals, 1)),
        WorkerReplyV1::FileImported(vec![ImportDisposition::ExactDuplicate; 2])
    );
}

#[test]
fn unauthenticated_selected_receive_frame_closes_ipc_without_consuming_staged_inputs() {
    let mut target = LocalWorker::new();
    let originals = vec![item(1), item(2)];
    assert_eq!(
        target.call(&import(originals.clone(), 1)),
        WorkerReplyV1::FileImported(vec![ImportDisposition::Imported; 2])
    );
    let request = target.client.request(&selected_receive(&[2], 1)).unwrap();
    let mut corrupted = request.as_bytes().to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(
        target
            .server
            .handle_file(&corrupted, &mut target.adapter)
            .is_err()
    );
    assert!(target.server.is_closed());
    assert_eq!(target.adapter.receive(8, 1).unwrap(), originals);
}

// The subprocess case uses only the Cargo-selected own-build executable and
// private pipes. It is not namespace confinement or native endpoint evidence.
const BINARY: &str = env!("CARGO_BIN_EXE_wobbegong-carrier-worker-evidence");
const PROCESS_BOUND: Duration = Duration::from_secs(15);

struct OwnedChild(Option<Child>);

impl OwnedChild {
    fn spawn() -> Self {
        Self(Some(
            Command::new(BINARY)
                .arg("--worker-v1")
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("fixed file worker starts"),
        ))
    }

    fn pipes(&mut self) -> (ChildStdin, ChildStdout) {
        let child = self.0.as_mut().unwrap();
        (child.stdin.take().unwrap(), child.stdout.take().unwrap())
    }

    fn kill(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
        }
    }

    fn reap(&mut self, deadline: Instant) -> bool {
        loop {
            let Some(child) = self.0.as_mut() else {
                return false;
            };
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.0.take();
                    return status.success();
                }
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                _ => return false,
            }
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            // Only this still-owned Child; no PID/group discovery or signaling.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Pipes {
    client: WorkerClientV1,
    input: ChildStdin,
    output: ChildStdout,
}

impl Pipes {
    fn start((mut input, mut output): (ChildStdin, ChildStdout)) -> Result<Self, ()> {
        let (mut client, bootstrap) = WorkerClientV1::generate().map_err(|_| ())?;
        input.write_all(bootstrap.as_bytes()).map_err(|_| ())?;
        input.flush().map_err(|_| ())?;
        drop(bootstrap);
        let ready = read_worker_frame_v1(&mut output)
            .map_err(|_| ())?
            .ok_or(())?;
        client.accept_ready(ready.as_bytes()).map_err(|_| ())?;
        Ok(Self {
            client,
            input,
            output,
        })
    }

    fn call(&mut self, request: &WorkerRequestV1) -> Result<WorkerReplyV1, ()> {
        let frame = self.client.request(request).map_err(|_| ())?;
        write_worker_frame_v1(&mut self.input, &frame).map_err(|_| ())?;
        let reply = read_worker_frame_v1(&mut self.output)
            .map_err(|_| ())?
            .ok_or(())?;
        self.client.accept_reply(reply.as_bytes()).map_err(|_| ())
    }
}

fn process_nonprefix_receive(
    source: &mut Pipes,
    target: &mut Pipes,
    previous: &[SealedSubmission],
) -> Result<(), ()> {
    let later: Vec<_> = (9..=12).map(item).collect();
    for value in &later {
        if !matches!(source.call(&WorkerRequestV1::Submit {
            submission: value.clone(),
            now_ms: 1,
        })?, WorkerReplyV1::Submitted(receipt)
            if receipt.operation_id() == value.durable_operation_id()
                && receipt.evidence() == CarrierEvidence::Accepted)
        {
            return Err(());
        }
    }
    let WorkerReplyV1::FileExported(exported) = source.call(&export(&[9, 10, 11, 12], 1))? else {
        return Err(());
    };
    if exported != later
        || target.call(&import(exported, 1))?
            != WorkerReplyV1::FileImported(vec![ImportDisposition::Imported; 4])
    {
        return Err(());
    }
    let selected = vec![previous.get(1).ok_or(())?.clone(), item(9), item(12)];
    for _ in 0..2 {
        if target.call(&selected_receive(&[2, 9, 12], 1))?
            != WorkerReplyV1::FileReceived(selected.clone())
            || target.call(&selected_receive(&[12], 1))?
                != WorkerReplyV1::FileReceived(vec![item(12)])
            || target.call(&WorkerRequestV1::Receive {
                max_items: 8,
                now_ms: 1,
            })? != WorkerReplyV1::Received(previous.to_vec())
        {
            return Err(());
        }
    }
    if target.call(&import(later, 1))?
        != WorkerReplyV1::FileImported(vec![ImportDisposition::ExactDuplicate; 4])
        || target.call(&WorkerRequestV1::Reconcile {
            operation_id: operation(12),
            now_ms: 1,
        })? != WorkerReplyV1::Reconciled(Reconciliation::Unknown)
    {
        return Err(());
    }
    Ok(())
}

fn process_handoff(
    source: (ChildStdin, ChildStdout),
    target: (ChildStdin, ChildStdout),
) -> Result<(), ()> {
    let mut source = Pipes::start(source)?;
    let mut target = Pipes::start(target)?;
    let expected: Vec<_> = (1..=8)
        .map(|id| submission(id, id, id + 1, 10_000, 60_000))
        .collect();
    for value in &expected {
        match source.call(&WorkerRequestV1::Submit {
            submission: value.clone(),
            now_ms: 1,
        })? {
            WorkerReplyV1::Submitted(receipt)
                if receipt.operation_id() == value.durable_operation_id()
                    && receipt.evidence() == CarrierEvidence::Accepted => {}
            _ => return Err(()),
        }
    }
    let WorkerReplyV1::FileExported(exported) =
        source.call(&export(&[1, 2, 3, 4, 5, 6, 7, 8], 1))?
    else {
        return Err(());
    };
    if exported != expected {
        return Err(());
    }
    // Both MAC operations run in this parent-side thread, not in either child.
    let key = BundleAuthenticationKey::from_secret_bytes([0x6b; 32]).map_err(|_| ())?;
    let bundle = encode_bundle(&exported, &key, 1).map_err(|_| ())?;
    let decoded = decode_bundle(&bundle, &key, 1).map_err(|_| ())?;
    let request = import(decoded.submissions().to_vec(), 1);
    for disposition in [
        ImportDisposition::Imported,
        ImportDisposition::ExactDuplicate,
    ] {
        if target.call(&request)? != WorkerReplyV1::FileImported(vec![disposition; 8]) {
            return Err(());
        }
        if target.call(&WorkerRequestV1::Receive {
            max_items: 8,
            now_ms: 1,
        })? != WorkerReplyV1::Received(expected.clone())
        {
            return Err(());
        }
    }
    process_nonprefix_receive(&mut source, &mut target, &expected)?;
    if source.call(&export(&[1, 2, 3, 4, 5, 6, 7, 8], 1))? != WorkerReplyV1::FileExported(expected)
    {
        return Err(());
    }
    for id in 1..=12 {
        match source.call(&WorkerRequestV1::Reconcile {
            operation_id: operation(id),
            now_ms: 1,
        })? {
            WorkerReplyV1::Reconciled(Reconciliation::Accepted(receipt))
                if receipt.operation_id() == operation(id)
                    && receipt.evidence() == CarrierEvidence::Accepted => {}
            _ => return Err(()),
        }
    }
    for worker in [&mut source, &mut target] {
        if worker.call(&WorkerRequestV1::Close)? != WorkerReplyV1::Closed
            || !worker.client.is_closed()
        {
            return Err(());
        }
    }
    Ok(())
}

#[test]
fn two_owned_worker_processes_export_import_and_close_without_promoting_receipts() {
    let mut source = OwnedChild::spawn();
    let mut target = OwnedChild::spawn();
    let source_pipes = source.pipes();
    let target_pipes = target.pipes();
    let (done, complete) = mpsc::sync_channel(1);
    let io = thread::spawn(move || {
        let result = std::panic::catch_unwind(|| process_handoff(source_pipes, target_pipes));
        let _ = done.send(matches!(result, Ok(Ok(()))));
    });
    let deadline = Instant::now() + PROCESS_BOUND;
    let exchanged = complete.recv_timeout(PROCESS_BOUND).ok() == Some(true);
    if !exchanged {
        source.kill();
        target.kill();
    }
    let source_ok = source.reap(deadline);
    let target_ok = target.reap(deadline);
    // Cleanup remains owned on every refusal, timeout, or assertion failure.
    drop(source);
    drop(target);
    let join_deadline = Instant::now() + Duration::from_secs(2);
    while !io.is_finished() && Instant::now() < join_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        io.is_finished(),
        "fixed file-worker pipe thread did not finish"
    );
    assert!(io.join().is_ok(), "fixed file-worker pipe thread failed");
    assert!(
        exchanged && source_ok && target_ok,
        "fixed file-worker exchange failed"
    );
}
