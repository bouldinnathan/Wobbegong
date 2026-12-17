//! Actual process death at managed native file-import cuts; no power-loss claim.
//! The subprocess receives fixed public authentication context and opaque sealed bytes only.

use super::super::super::super::crash_tests::{
    ProofError, absent, peer_invite, read_owned, write_new,
};
use super::super::super::carrier_dispatch_tests::managed_tests::runtime;
use super::*;
use futures_util::FutureExt;
use hpke::{Serializable, kem::Kem as KemTrait};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::time::Instant;
use wobbegong_secure_identity::IdentityRoot;
use zeroize::Zeroizing;

#[track_caller]
#[allow(clippy::match_wild_err_arm)] // Keep private fixture errors out of diagnostics.
fn checked<T, E>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("native file-import crash fixture refused"),
    }
}

const COMPLETION: &str = "native-file-import-crashes.ready";
const COMPLETION_BYTES: &[u8] = b"native-file-import-crashes-v1:8\n";
const PROGRESS_BYTES: &[u8] = b"native-file-import-progress-v1\n";
const WORKER_DIAGNOSTIC_BYTES: &[u8] = b"native-file-import-worker-diagnostic-v1\n";
const WORKER_DECODE_DIAGNOSTIC_BYTES: &[u8] = b"native-file-import-worker-decode-diagnostic-v1\n";
const WORKER_PROBE_DIAGNOSTIC_BYTES: &[u8] = b"native-file-import-worker-probe-v1\n";
const WORKER_PROBE_ERROR_DIAGNOSTIC_BYTES: &[u8] = b"native-file-import-worker-probe-error-v1\n";
const RETRY_DIAGNOSTIC_BYTES: &[u8] = b"native-file-import-retry-diagnostic-v1\n";
const WORKER_NAME: &str = "integration_evidence::first_device::native_custody::recovery_tests::owned_receive_tests::ack_queue_tests::received_ack_tests::file_import_tests::crash_tests::native_file_import_crash_worker";
const WORKER_ENV: &str = "WOBBEGONG_NATIVE_FILE_IMPORT_CRASH_WORKER";
const INDEX_ENV: &str = "WOBBEGONG_NATIVE_FILE_IMPORT_CRASH_INDEX";
const CASES: usize = 8;
const HEADER: usize = 239;
const READY_RECORD: usize = 55;
const MAX_CARRIER: usize = 64 * 1024 - 2;
const MAX_INPUT: usize = HEADER + MAX_CARRIER;
const READY_BOUND: Duration = Duration::from_secs(45);
const CASE_BOUND: Duration = Duration::from_secs(180);
const INVITE_MATERIAL: [u8; 16] = [0x71; 16];

fn mark_progress(directory: &Path, stage: u8) {
    checked(write_new(
        &directory.join(format!("progress-{stage:02}")),
        PROGRESS_BYTES,
    ));
}

fn worker_exit_class(status: std::process::ExitStatus) -> &'static str {
    if let Some(signal) = status.signal() {
        return match signal {
            6 => "signal-abort",
            7 => "signal-bus",
            9 => "signal-kill",
            13 => "signal-pipe",
            11 => "signal-segv",
            15 => "signal-term",
            _ => "signal-other",
        };
    }
    match status.code() {
        Some(101) => "test-failure",
        Some(1) => "exit-1",
        Some(2) => "exit-2",
        Some(3) => "exit-3",
        Some(_) | None => "exit-other",
    }
}

fn worker_panic_source_class(file: &str) -> &'static str {
    if file.ends_with("native_file_import_crash_tests.rs") {
        "test"
    } else if file.ends_with("native_owned_receive_crash_tests.rs") {
        "owned-receive"
    } else if file.contains("crates/secure-endpoint/src/") {
        "endpoint"
    } else if file.contains("crates/carrier-host/src/") {
        "carrier"
    } else {
        "other"
    }
}

fn install_worker_panic_marker(directory: &Path) {
    let directory = directory.to_path_buf();
    std::panic::set_hook(Box::new(move |information| {
        let name = information.location().map_or_else(
            || "worker-panic-no-location".to_owned(),
            |location| {
                format!(
                    "worker-panic-{}-line-{:06}",
                    worker_panic_source_class(location.file()),
                    location.line()
                )
            },
        );
        let _ = write_new(&directory.join(name), WORKER_DIAGNOSTIC_BYTES);
    }));
}

#[derive(Clone, Copy)]
struct Scenario {
    id: u16,
    receiver_id: u16,
    kind: Kind,
    source: Source,
    point: Point,
}

fn scenario(index: usize) -> Result<Scenario, ProofError> {
    if index >= CASES {
        return Err(ProofError::Invalid);
    }
    let kind = if index < 4 {
        Kind::First
    } else {
        Kind::Recovered
    };
    let id = 440_u16
        .checked_add(3 * u16::try_from(index).map_err(|_| ProofError::Invalid)?)
        .ok_or(ProofError::Invalid)?;
    Ok(Scenario {
        id,
        receiver_id: id + u16::from(matches!(kind, Kind::Recovered)),
        kind,
        source: if index.is_multiple_of(2) {
            Source::Dm
        } else {
            Source::Ack
        },
        point: if (index / 2).is_multiple_of(2) {
            Point::FileImportStaged
        } else {
            Point::FileImportCompared
        },
    })
}

fn parse_index(raw: &str) -> Result<usize, ProofError> {
    let index = raw.parse::<usize>().map_err(|_| ProofError::Invalid)?;
    scenario(index)?;
    if index.to_string() != raw {
        return Err(ProofError::Invalid);
    }
    Ok(index)
}

struct WorkerIntent {
    source: Source,
    peer: VerifiedContact,
    sender: DeviceId,
    route: RecipientRoute,
    operation: DurableOperationId,
    carrier: Zeroizing<Vec<u8>>,
}

// Isolate the admitted carrier worker from the lifecycle endpoint when
// diagnosing a failed import. The probe has its own worker and cleanup owner;
// it cannot stage data in the worker used by the crash cut.
async fn probe_import_worker(local: &LocalSet, intent: &WorkerIntent, directory: &Path) {
    let request = intent.request();
    let candidate = checked(crate::integration_evidence::carrier_submission(
        request.operation,
        request.route,
        request.carrier,
    ));
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (mut proxy, mut cleanup) =
        checked(ManagedCarrierProxyV1::spawn_in(local, runtime(), deadlines));
    checked(proxy.start().await);
    let result = timeout(
        Duration::from_secs(30),
        proxy.import_file_exact_v1(&candidate, 800),
    )
    .await;
    let (category, error_category) = match result {
        Ok(crate::integration_evidence::TrustedCarrierCallV1::Completed(Ok(()))) => {
            ("completed-ok", None)
        }
        Ok(crate::integration_evidence::TrustedCarrierCallV1::Completed(Err(error))) => {
            let category = match error {
                wobbegong_carrier_api::CarrierError::InvalidOperationId => "INVALID_OPERATION_ID",
                wobbegong_carrier_api::CarrierError::InvalidRouteHandle => "INVALID_ROUTE_HANDLE",
                wobbegong_carrier_api::CarrierError::InvalidReceiptId => "INVALID_RECEIPT_ID",
                wobbegong_carrier_api::CarrierError::InvalidDeleteCapability => {
                    "INVALID_DELETE_CAPABILITY"
                }
                wobbegong_carrier_api::CarrierError::InvalidLane => "INVALID_LANE",
                wobbegong_carrier_api::CarrierError::InvalidExpiry => "INVALID_EXPIRY",
                wobbegong_carrier_api::CarrierError::InvalidCapabilities => "INVALID_CAPABILITIES",
                wobbegong_carrier_api::CarrierError::UnsupportedOperation => {
                    "UNSUPPORTED_OPERATION"
                }
                wobbegong_carrier_api::CarrierError::UnsupportedLane => "UNSUPPORTED_LANE",
                wobbegong_carrier_api::CarrierError::LimitExceeded => "LIMIT_EXCEEDED",
                wobbegong_carrier_api::CarrierError::Expired => "EXPIRED",
                wobbegong_carrier_api::CarrierError::Closed => "CLOSED",
                wobbegong_carrier_api::CarrierError::OperationCollision => "OPERATION_COLLISION",
                wobbegong_carrier_api::CarrierError::Ambiguous => "AMBIGUOUS",
                wobbegong_carrier_api::CarrierError::AuthenticationFailed => {
                    "AUTHENTICATION_FAILED"
                }
                wobbegong_carrier_api::CarrierError::Malformed => "MALFORMED",
                wobbegong_carrier_api::CarrierError::EnvelopeFieldMismatch => {
                    "ENVELOPE_FIELD_MISMATCH"
                }
                wobbegong_carrier_api::CarrierError::CapacityExceeded => "CAPACITY_EXCEEDED",
                wobbegong_carrier_api::CarrierError::SecureBackendUnavailable => {
                    "SECURE_BACKEND_UNAVAILABLE"
                }
                wobbegong_carrier_api::CarrierError::InvariantViolation => "INVARIANT_VIOLATION",
            };
            ("completed-error", Some(category))
        }
        Ok(crate::integration_evidence::TrustedCarrierCallV1::Unresolved) => ("unresolved", None),
        Err(_) => ("timeout", None),
    };
    proxy.abort();
    reap(&mut cleanup).await;
    checked(write_new(
        &directory.join(format!("worker-probe-{category}")),
        WORKER_PROBE_DIAGNOSTIC_BYTES,
    ));
    if let Some(category) = error_category {
        checked(write_new(
            &directory.join(format!("worker-probe-error-{category}")),
            WORKER_PROBE_ERROR_DIAGNOSTIC_BYTES,
        ));
    }
}

impl WorkerIntent {
    fn request(&self) -> OwnedIncomingRequestV1<'_> {
        checked(OwnedIncomingRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            self.peer,
            self.sender,
            checked(ExpiryBucket::new(800)),
            &self.route,
            self.operation,
            &self.carrier,
        ))
    }

    async fn import(&self, controller: &Controller) -> Result<Outcome, NativeLifecycleErrorV1> {
        match self.source {
            Source::Dm => {
                let request = self.request();
                match controller {
                    Controller::First(owner) => owner.import_file_and_commit_dm_v1(&request).await,
                    Controller::Recovered(owner) => {
                        owner.import_file_and_commit_dm_v1(&request).await
                    }
                }
                .map(Outcome::Dm)
            }
            Source::Ack => {
                let request = self.request();
                let ack = checked(OwnedReceivedAckRequestV1::new(
                    request.conversation,
                    request.peer,
                    request.sender_device,
                    request.current,
                    request.route,
                    request.operation,
                    request.carrier,
                ));
                match controller {
                    Controller::First(owner) => owner.import_file_and_commit_ack_v1(&ack).await,
                    Controller::Recovered(owner) => owner.import_file_and_commit_ack_v1(&ack).await,
                }
                .map(Outcome::Ack)
            }
        }
    }
}

// Fixed header: domain/index/cut/source, signed public peer proof, sender and
// recipient devices, route prekey, opaque operation ID and sealed carrier bytes.
fn encode_intent(
    index: usize,
    request: &OwnedIncomingRequestV1<'_>,
    invite: &ContactInvite,
) -> Result<Zeroizing<Vec<u8>>, ProofError> {
    let case = scenario(index)?;
    if invite.material() != INVITE_MATERIAL
        || request.conversation != ConversationId::from_bytes([41; 32])
        || request.current != checked(ExpiryBucket::new(800))
        || request.peer
            != checked(verify_contact(
                invite.identity_root(),
                invite.identity_root().safety_code(),
                invite,
            ))
        || request.carrier.is_empty()
        || request.carrier.len() > MAX_CARRIER
        || request.route.route_epoch != 1
        || request.route.direction != RouteDirection::Outbound
        || request.route.lane != Lane::Standard
        || request.route.expiry != checked(ExpiryBucket::new(900))
        || request.route.route_handle.to_bytes() != incoming_route_bytes(case.receiver_id)
    {
        return Err(ProofError::Invalid);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER + request.carrier.len()));
    bytes.extend_from_slice(b"WBGFIC01");
    bytes.push(u8::try_from(index).map_err(|_| ProofError::Invalid)?);
    bytes.push(u8::from(matches!(case.point, Point::FileImportCompared)));
    bytes.push(u8::from(matches!(case.source, Source::Ack)));
    bytes.extend_from_slice(&invite.identity_root().to_bytes());
    bytes.extend_from_slice(&request.sender_device.to_bytes());
    bytes.extend_from_slice(&invite.signature());
    bytes.extend_from_slice(&request.route.recipient_prekey());
    bytes.extend_from_slice(&request.route.recipient_device().to_bytes());
    bytes.extend_from_slice(&request.operation.as_bytes());
    bytes.extend_from_slice(
        &u32::try_from(request.carrier.len())
            .map_err(|_| ProofError::Invalid)?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(request.carrier);
    let _ = decode_intent(&bytes, index)?;
    Ok(bytes)
}

fn decode_intent(bytes: &[u8], index: usize) -> Result<WorkerIntent, ProofError> {
    let case = scenario(index)?;
    if !(HEADER + 1..=MAX_INPUT).contains(&bytes.len())
        || &bytes[..8] != b"WBGFIC01"
        || usize::from(bytes[8]) != index
        || bytes[9] != u8::from(matches!(case.point, Point::FileImportCompared))
        || bytes[10] != u8::from(matches!(case.source, Source::Ack))
    {
        return Err(ProofError::Invalid);
    }
    let array = |start: usize| -> Result<[u8; 32], ProofError> {
        bytes[start..start + 32]
            .try_into()
            .map_err(|_| ProofError::Invalid)
    };
    let root = IdentityRoot::from_bytes(array(11)?).map_err(|_| ProofError::Invalid)?;
    let sender_bytes = array(43)?;
    let recipient_bytes = array(171)?;
    if sender_bytes == [0; 32] || recipient_bytes == [0; 32] {
        return Err(ProofError::Invalid);
    }
    let invite = ContactInvite::from_signed_parts(
        root,
        INVITE_MATERIAL.to_vec(),
        bytes[75..139].try_into().map_err(|_| ProofError::Invalid)?,
    )
    .map_err(|_| ProofError::Invalid)?;
    let peer =
        verify_contact(root, root.safety_code(), &invite).map_err(|_| ProofError::Invalid)?;
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes(recipient_bytes),
        array(139)?,
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.receiver_id)),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    )
    .map_err(|_| ProofError::Invalid)?;
    let operation =
        DurableOperationId::from_opaque_bytes(array(203)?).map_err(|_| ProofError::Invalid)?;
    let length = usize::try_from(u32::from_be_bytes(
        bytes[235..239]
            .try_into()
            .map_err(|_| ProofError::Invalid)?,
    ))
    .map_err(|_| ProofError::Invalid)?;
    if length == 0 || length > MAX_CARRIER || HEADER.checked_add(length) != Some(bytes.len()) {
        return Err(ProofError::Invalid);
    }
    Ok(WorkerIntent {
        source: case.source,
        peer,
        sender: DeviceId::from_bytes(sender_bytes),
        route,
        operation,
        carrier: Zeroizing::new(bytes[HEADER..].to_vec()),
    })
}

// Keep remote diagnostics content-free while identifying which fixed decoder
// validation rejects the child frame. This deliberately returns categories,
// never frame bytes or parser error details.
fn decode_failure_class(bytes: &[u8], index: usize) -> &'static str {
    let Ok(case) = scenario(index) else {
        return "SCENARIO";
    };
    if !(HEADER + 1..=MAX_INPUT).contains(&bytes.len()) {
        return "FRAME_SHAPE";
    }
    if &bytes[..8] != b"WBGFIC01" {
        return "MAGIC";
    }
    if usize::from(bytes[8]) != index {
        return "INDEX";
    }
    if bytes[9] != u8::from(matches!(case.point, Point::FileImportCompared)) {
        return "CUT";
    }
    if bytes[10] != u8::from(matches!(case.source, Source::Ack)) {
        return "SOURCE";
    }
    let Ok(root_bytes) = <[u8; 32]>::try_from(&bytes[11..43]) else {
        return "IDENTITY_ROOT";
    };
    let Ok(root) = IdentityRoot::from_bytes(root_bytes) else {
        return "IDENTITY_ROOT";
    };
    let sender = &bytes[43..75];
    let recipient = &bytes[171..203];
    if sender == [0; 32] || recipient == [0; 32] {
        return "IDENTITY_DEVICE";
    }
    let Ok(signature) = <[u8; 64]>::try_from(&bytes[75..139]) else {
        return "INVITE_SIGNATURE";
    };
    let Ok(invite) = ContactInvite::from_signed_parts(root, INVITE_MATERIAL.to_vec(), signature)
    else {
        return "INVITE_SIGNATURE";
    };
    if verify_contact(root, root.safety_code(), &invite).is_err() {
        return "INVITE_PROOF";
    }
    let Ok(recipient_bytes) = <[u8; 32]>::try_from(recipient) else {
        return "ROUTE_DEVICE";
    };
    let Ok(prekey) = <[u8; 32]>::try_from(&bytes[139..171]) else {
        return "ROUTE_PREKEY";
    };
    if RecipientRoute::from_parts(
        DeviceId::from_bytes(recipient_bytes),
        prekey,
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.receiver_id)),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    )
    .is_err()
    {
        return "ROUTE";
    }
    let Ok(operation_bytes) = <[u8; 32]>::try_from(&bytes[203..235]) else {
        return "OPERATION";
    };
    if DurableOperationId::from_opaque_bytes(operation_bytes).is_err() {
        return "OPERATION";
    }
    let Ok(length_bytes) = <[u8; 4]>::try_from(&bytes[235..239]) else {
        return "CARRIER_LENGTH";
    };
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_CARRIER || HEADER.checked_add(length) != Some(bytes.len()) {
        return "CARRIER_LENGTH";
    }
    "VALID"
}

fn managed_worker_identity() -> Result<(u32, u64), ProofError> {
    let pid = std::process::id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| ProofError::Io)?;
    let Some(end) = stat.rfind(')') else {
        return Err(ProofError::Invalid);
    };
    let fields: Vec<_> = stat[end + 1..].split_whitespace().collect();
    let process_group = fields
        .get(2)
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(ProofError::Invalid)?;
    let start_ticks = fields
        .get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(ProofError::Invalid)?;
    (process_group == pid)
        .then_some((pid, start_ticks))
        .ok_or(ProofError::Invalid)
}

fn readiness(
    index: usize,
    frame: &[u8],
    worker_pid: u32,
    worker_start_ticks: u64,
) -> Result<[u8; READY_RECORD], ProofError> {
    let case = scenario(index)?;
    let _ = decode_intent(frame, index)?;
    let mut record = [0; READY_RECORD];
    record[..8].copy_from_slice(b"WBGFIK01");
    record[8] = u8::try_from(index).map_err(|_| ProofError::Invalid)?;
    record[9] = u8::from(matches!(case.point, Point::FileImportCompared));
    record[10] = u8::from(matches!(case.source, Source::Ack));
    record[11..15].copy_from_slice(&worker_pid.to_be_bytes());
    record[15..23].copy_from_slice(&worker_start_ticks.to_be_bytes());
    record[23..].copy_from_slice(&Sha256::digest(frame));
    Ok(record)
}

fn readiness_matches(actual: &[u8], expected: &[u8]) -> bool {
    actual.len() == READY_RECORD
        && expected.len() == READY_RECORD
        && actual[..11] == expected[..11]
        && actual[23..] == expected[23..]
        && u32::from_be_bytes(actual[11..15].try_into().unwrap()) != 0
        && u64::from_be_bytes(actual[15..23].try_into().unwrap()) != 0
}

fn valid_control_frame(index: usize) -> Zeroizing<Vec<u8>> {
    use ed25519_dalek::Signer;
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let root = checked(IdentityRoot::from_bytes(signing.verifying_key().to_bytes()));
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(
        &u16::try_from(INVITE_MATERIAL.len())
            .expect("fixed invite length fits wire field")
            .to_be_bytes(),
    );
    statement.extend_from_slice(&INVITE_MATERIAL);
    let invite = checked(ContactInvite::from_signed_parts(
        root,
        INVITE_MATERIAL.to_vec(),
        signing.sign(&statement).to_bytes(),
    ));
    let case = checked(scenario(index));
    let route = checked(RecipientRoute::from_parts(
        DeviceId::from_bytes([0x22; 32]),
        {
            let (private, _) = RouteKem::gen_keypair();
            RouteKem::sk_to_pk(&private).to_bytes().into()
        },
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.receiver_id)),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    ));
    let carrier = [0x5a; 96];
    let request = checked(OwnedIncomingRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        checked(verify_contact(root, root.safety_code(), &invite)),
        DeviceId::from_bytes([0x11; 32]),
        checked(ExpiryBucket::new(800)),
        &route,
        checked(DurableOperationId::from_opaque_bytes([0x44; 32])),
        &carrier,
    ));
    checked(encode_intent(index, &request, &invite))
}

#[test]
fn native_file_import_crash_frame_controls() {
    assert_eq!(
        worker_panic_source_class(
            "crates/secure-endpoint/src/integration_evidence/native_owned_receive_crash_tests.rs"
        ),
        "owned-receive"
    );
    assert_eq!(
        worker_panic_source_class("crates/secure-endpoint/src/native_lifecycle_import.rs"),
        "endpoint"
    );
    for index in 0..CASES {
        let frame = valid_control_frame(index);
        let decoded = checked(decode_intent(&frame, index));
        assert_eq!(decoded.source as u8, scenario(index).unwrap().source as u8);
        let ready = checked(readiness(index, &frame, 1, 1));
        assert_eq!(ready[8], u8::try_from(index).unwrap());
        assert_eq!(ready[9], frame[9]);
        assert_eq!(ready[10], frame[10]);

        let mut bad = frame.to_vec();
        bad[0] ^= 1;
        assert_eq!(decode_intent(&bad, index).err(), Some(ProofError::Invalid));
        assert_eq!(
            decode_intent(&frame[..HEADER], index).err(),
            Some(ProofError::Invalid)
        );
        let mut trailing = frame.to_vec();
        trailing.push(0);
        assert_eq!(
            decode_intent(&trailing, index).err(),
            Some(ProofError::Invalid)
        );
        let other = (index + 1) % CASES;
        assert_eq!(
            decode_intent(&frame, other).err(),
            Some(ProofError::Invalid)
        );
    }
    assert_eq!(parse_index("08").err(), Some(ProofError::Invalid));
    assert_eq!(parse_index("8").err(), Some(ProofError::Invalid));
}

#[test]
#[ignore = "fixed private native file-import crash worker only"]
fn native_file_import_crash_worker() {
    assert_eq!(
        std::env::var_os(WORKER_ENV).as_deref(),
        Some(OsStr::new("1"))
    );
    let index = checked(parse_index(&checked(std::env::var(INDEX_ENV))));
    let root = test_root(COMPLETION).expect("private file-import crash root required");
    let directory = root.join(format!("native-file-import-crash-{index:02}"));
    let owner = checked(fs::symlink_metadata(&root)).uid();
    assert!(owned_directory(&directory, owner));
    install_worker_panic_marker(&directory);
    assert!(absent(&directory.join("reached")));
    let frame = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
    ));
    let Ok(intent) = decode_intent(&frame, index) else {
        let class = decode_failure_class(&frame, index);
        let _ = write_new(
            &directory.join(format!("worker-decode-failed-{class}")),
            WORKER_DECODE_DIAGNOSTIC_BYTES,
        );
        panic!("native file-import crash fixture decode refused");
    };
    let (worker_pid, worker_start_ticks) = checked(managed_worker_identity());
    let ready = checked(readiness(index, &frame, worker_pid, worker_start_ticks));
    let case = checked(scenario(index));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        if index == 0 {
            probe_import_worker(&local, &intent, &directory).await;
        }
        let (controller, observation) = Controller::new(&local, case.kind);
        observation.observe(NativeLifecycleObservationV1::Active);
        tokio::task::yield_now().await;
        let configuration = config(&root, case.receiver_id);
        match &controller {
            Controller::First(owner) => checked(owner.unlock(configuration).await),
            Controller::Recovered(owner) => checked(owner.unlock(configuration).await),
        }
        let deadlines = checked(WorkerDeadlinesV1::new(
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::from_secs(5),
        ));
        let (proxy, _cleanup) = checked(ManagedCarrierProxyV1::spawn_in(
            &local,
            runtime(),
            deadlines,
        ));
        checked(match &controller {
            Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
            Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
        });
        let (_guard, mut reached) = recovery_faults::arm(case.point);
        let mut operation = Box::pin(intent.import(&controller));
        tokio::select! {
            result = &mut reached => checked(result),
            result = &mut operation => {
                let category = import_result_category(&result);
                let _ = write_new(
                    &directory.join(format!("worker-import-returned-{category}")),
                    WORKER_DIAGNOSTIC_BYTES,
                );
                panic!("file-import crash worker missed fixed cut");
            },
            () = sleep(READY_BOUND) => panic!("file-import crash worker exceeded readiness bound"),
        }
        checked(write_new(&directory.join("reached"), &ready));
        loop {
            std::thread::park();
        }
    });
}

fn import_result_category(result: &Result<Outcome, NativeLifecycleErrorV1>) -> &'static str {
    match result {
        Ok(Outcome::Dm(_)) => "OK_DM",
        Ok(Outcome::Ack(_)) => "OK_ACK",
        Err(NativeLifecycleErrorV1::InvalidIdleTimeout) => "ERR_IDLE_TIMEOUT",
        Err(NativeLifecycleErrorV1::Busy) => "ERR_BUSY",
        Err(NativeLifecycleErrorV1::NotReady) => "ERR_NOT_READY",
        Err(NativeLifecycleErrorV1::Interrupted) => "ERR_INTERRUPTED",
        Err(NativeLifecycleErrorV1::Stopped) => "ERR_STOPPED",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::Unavailable,
        ))) => "ERR_FIRST_UNAVAILABLE",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::Fenced,
        ))) => "ERR_FIRST_FENCED",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::AlreadyInitialized,
        ))) => "ERR_FIRST_ALREADY_INITIALIZED",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::NotPristine,
        ))) => "ERR_FIRST_NOT_PRISTINE",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::EntropyUnavailable,
        ))) => "ERR_FIRST_ENTROPY",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::InvalidState,
        ))) => "ERR_FIRST_INVALID_STATE",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::CommitRejected,
        ))) => "ERR_FIRST_COMMIT_REJECTED",
        Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Storage(_))) => {
            "ERR_FIRST_STORAGE"
        }
        Err(NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Endpoint(
            RecoveredDeviceError::Unavailable,
        ))) => "ERR_RECOVERED_UNAVAILABLE",
        Err(NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Endpoint(
            RecoveredDeviceError::Fenced,
        ))) => "ERR_RECOVERED_FENCED",
        Err(NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Storage(_))) => {
            "ERR_RECOVERED_STORAGE"
        }
        Err(NativeLifecycleErrorV1::RoleDenied) => "ERR_ROLE_DENIED",
        Err(NativeLifecycleErrorV1::FileIo(_)) => "ERR_FILE_IO",
    }
}

struct Process {
    child: Child,
    reaped: bool,
}

impl Process {
    fn new(mut command: Command) -> Result<Self, ProofError> {
        command.process_group(0);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
            .spawn()
            .map(|child| Self {
                child,
                reaped: false,
            })
            .map_err(|_| ProofError::Io)
    }

    fn group_kill(pgid: u32) -> Result<(), ProofError> {
        let status = Command::new("/usr/bin/kill")
            .args(["-KILL", "--", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| ProofError::Io)?;
        status.success().then_some(()).ok_or(ProofError::Io)
    }

    fn kill_group_and_reap(&mut self) -> Result<u32, ProofError> {
        let pgid = self.child.id();
        Self::group_kill(pgid)?;
        let status = self.child.wait().map_err(|_| ProofError::Io)?;
        self.reaped = true;
        if status.signal() != Some(9) {
            return Err(ProofError::WrongSignal);
        }
        Ok(pgid)
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        let pgid = self.child.id();
        let _ = Self::group_kill(pgid);
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn group_exists(pgid: u32) -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return true;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let Some(proc_id) = name.to_str().and_then(|value| value.parse::<u32>().ok()) else {
            return false;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{proc_id}/stat")) else {
            return false;
        };
        let Some(end) = stat.rfind(')') else {
            return false;
        };
        stat[end + 1..]
            .split_whitespace()
            .nth(2)
            .and_then(|value| value.parse::<u32>().ok())
            == Some(pgid)
    })
}

fn worker_identity_present(pid: u32, start_ticks: u64) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(end) = stat.rfind(')') else {
        return true;
    };
    let fields: Vec<_> = stat[end + 1..].split_whitespace().collect();
    let process_group = fields.get(2).and_then(|value| value.parse::<u32>().ok());
    let observed_start = fields.get(19).and_then(|value| value.parse::<u64>().ok());
    process_group == Some(pid) && observed_start == Some(start_ticks)
}

async fn kill_at_cut(directory: &Path, index: usize, expected: &[u8]) -> u32 {
    assert!(absent(&directory.join("reached")));
    let owner = checked(fs::symlink_metadata(directory)).uid();
    let mut command = Command::new(checked(std::env::current_exe()));
    command
        .args(["--exact", WORKER_NAME, "--ignored", "--test-threads=1"])
        .env(WORKER_ENV, "1")
        .env(INDEX_ENV, index.to_string());
    let mut child = checked(Process::new(command));
    let pgid = child.child.id();
    let deadline = Instant::now() + READY_BOUND;
    loop {
        if let Some(status) = checked(child.child.try_wait()) {
            let category = worker_exit_class(status);
            let _ = write_new(
                &directory.join(format!("worker-exit-{category}")),
                WORKER_DIAGNOSTIC_BYTES,
            );
            panic!("file-import crash worker exited before fixed cut");
        }
        let reached = read_owned(&directory.join("reached"), owner, READY_RECORD).ok();
        if reached
            .as_deref()
            .is_some_and(|bytes| readiness_matches(bytes, expected))
        {
            let killed = checked(child.kill_group_and_reap());
            assert_eq!(killed, pgid);
            let reached = reached.unwrap();
            let worker_pid = u32::from_be_bytes(reached[11..15].try_into().unwrap());
            let worker_start_ticks = u64::from_be_bytes(reached[15..23].try_into().unwrap());
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline
                && (group_exists(pgid)
                    || group_exists(worker_pid)
                    || worker_identity_present(worker_pid, worker_start_ticks))
            {
                sleep(Duration::from_millis(10)).await;
            }
            if group_exists(worker_pid) && worker_identity_present(worker_pid, worker_start_ticks) {
                checked(Process::group_kill(worker_pid));
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline && group_exists(worker_pid) {
                    sleep(Duration::from_millis(10)).await;
                }
            }
            assert!(!group_exists(pgid), "test worker process group remains");
            assert!(
                !group_exists(worker_pid),
                "managed carrier process group remains"
            );
            assert!(
                !worker_identity_present(worker_pid, worker_start_ticks),
                "managed carrier worker remains after crash"
            );
            let observed = checked(read_owned(&directory.join("reached"), owner, READY_RECORD));
            assert!(
                readiness_matches(&observed, expected),
                "file-import readiness changed"
            );
            incoming_released(checked(scenario(index)).receiver_id).await;
            return pgid;
        }
        assert!(
            Instant::now() < deadline,
            "file-import crash worker readiness timed out"
        );
        sleep(Duration::from_millis(10)).await;
    }
}

#[derive(Clone, Copy)]
enum RetryPhase {
    Fresh,
    Reopened,
}

struct RetryCancellationDiagnostic<'a> {
    directory: &'a Path,
    phase: RetryPhase,
    completed: bool,
}

impl Drop for RetryCancellationDiagnostic<'_> {
    fn drop(&mut self) {
        if !self.completed && !std::thread::panicking() {
            let marker = match self.phase {
                RetryPhase::Fresh => "retry-fresh-cancelled",
                RetryPhase::Reopened => "retry-reopened-cancelled",
            };
            let _ = write_new(&self.directory.join(marker), RETRY_DIAGNOSTIC_BYTES);
        }
    }
}

fn mark_retry_checkpoint(directory: &Path, index: usize, source: Source, stage: u8) {
    let source = match source {
        Source::Dm => "dm",
        Source::Ack => "ack",
    };
    checked(write_new(
        &directory.join(format!(
            "retry-postcondition-case-{index:02}-{source}-{stage:02}"
        )),
        RETRY_DIAGNOSTIC_BYTES,
    ));
}

fn mark_ack_snapshot_equality(directory: &Path, field: &str, equal: bool) {
    let result = if equal { "equal" } else { "different" };
    checked(write_new(
        &directory.join(format!("retry-ack-{field}-{result}")),
        RETRY_DIAGNOSTIC_BYTES,
    ));
}

fn same_dm_state_after_ack_import(before: &Stored, after: &Stored) {
    assert_eq!(before.account, after.account);
    assert_eq!(before.identity, after.identity);
    assert_eq!(before.history, after.history);
    assert_eq!(before.receipt, after.receipt);
    assert_eq!(before.incoming_count, after.incoming_count);
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.anchor.writer_epoch(), before.anchor.writer_epoch());
    assert_ne!(after.anchor.tip(), before.anchor.tip());
}

fn same_ack_state_after_dm_import(before: &ReceivedStored, after: &ReceivedStored) {
    assert_eq!(before.preserved.account, after.preserved.account);
    assert_eq!(before.preserved.identity, after.preserved.identity);
    assert_eq!(before.preserved.history, after.preserved.history);
    assert_eq!(before.preserved.event, after.preserved.event);
    assert_eq!(before.preserved.context, after.preserved.context);
    assert_eq!(before.preserved.content, after.preserved.content);
    assert_eq!(before.preserved.outbox, after.preserved.outbox);
    assert_eq!(before.preserved.attempt, after.preserved.attempt);
    assert_eq!(
        after.preserved.incoming.len(),
        before.preserved.incoming.len() + 1
    );
    for (claim, commit, queued_ack) in &before.preserved.incoming {
        let retained = after
            .preserved
            .incoming
            .iter()
            .find(|(candidate, _, _)| candidate == claim);
        assert!(
            retained.is_some_and(|(_, current, ack)| current == commit && ack == queued_ack),
            "DM import changed a preexisting incoming commit"
        );
    }
    assert_eq!(before.ratchet, after.ratchet);
    assert_eq!(before.credit, after.credit);
    assert_eq!(before.receipts, after.receipts);
}

async fn retry_controller_case(
    local: &LocalSet,
    case: Rc<ImportCase>,
    source: Source,
    mode: Mode,
    directory: &Path,
    phase: RetryPhase,
) -> Outcome {
    let mut cancellation = RetryCancellationDiagnostic {
        directory,
        phase,
        completed: false,
    };
    let started = match phase {
        RetryPhase::Fresh => "retry-fresh-started",
        RetryPhase::Reopened => "retry-reopened-started",
    };
    checked(write_new(&directory.join(started), RETRY_DIAGNOSTIC_BYTES));
    let result = std::panic::AssertUnwindSafe(controller_case(local, case, source, mode))
        .catch_unwind()
        .await;
    cancellation.completed = true;
    match result {
        Ok(Some(outcome)) => {
            let marker = match phase {
                RetryPhase::Fresh => "retry-fresh-completed",
                RetryPhase::Reopened => "retry-reopened-completed",
            };
            checked(write_new(&directory.join(marker), RETRY_DIAGNOSTIC_BYTES));
            outcome
        }
        Ok(None) => {
            let marker = match phase {
                RetryPhase::Fresh => "retry-fresh-returned-none",
                RetryPhase::Reopened => "retry-reopened-returned-none",
            };
            checked(write_new(&directory.join(marker), RETRY_DIAGNOSTIC_BYTES));
            panic!("file-import crash retry controller returned no result");
        }
        Err(_) => {
            let marker = match phase {
                RetryPhase::Fresh => "retry-fresh-panicked",
                RetryPhase::Reopened => "retry-reopened-panicked",
            };
            checked(write_new(&directory.join(marker), RETRY_DIAGNOSTIC_BYTES));
            panic!("file-import crash retry controller terminated");
        }
    }
}

async fn verify_crash_retry(
    local: &LocalSet,
    case: &Rc<ImportCase>,
    directory: &Path,
    index: usize,
    before_ack: &ReceivedStored,
    before_dm: &Stored,
    retry: &Outcome,
) {
    let source = checked(scenario(index)).source;
    match (&source, retry) {
        (Source::Ack, Outcome::Ack(value)) => {
            assert!(!value.is_duplicate());
            mark_retry_checkpoint(directory, index, source, 1);
            let after = case.base.read(&case.base.ack).await;
            advanced_received(before_ack, &after);
            mark_retry_checkpoint(directory, index, source, 2);
            received_matches(value, &after, &case.base.ack);
            mark_retry_checkpoint(directory, index, source, 3);
            same_received_store(&after, &case.base.read(&case.base.ack).await);
            let reopened = retry_controller_case(
                local,
                Rc::clone(case),
                Source::Ack,
                Mode::Retry,
                directory,
                RetryPhase::Reopened,
            )
            .await;
            retry.same(&reopened);
            mark_retry_checkpoint(directory, index, source, 4);
            same_received_store(&after, &case.base.read(&case.base.ack).await);
            mark_retry_checkpoint(directory, index, source, 5);
            same_dm_state_after_ack_import(
                before_dm,
                &case.base.fixture.receiver.stored(&case.dm).await,
            );
            mark_retry_checkpoint(directory, index, source, 6);
        }
        (Source::Dm, Outcome::Dm(value)) => {
            assert!(!value.is_duplicate());
            mark_retry_checkpoint(directory, index, source, 1);
            let after = case.base.fixture.receiver.stored(&case.dm).await;
            advanced_once(before_dm, &after, false);
            mark_retry_checkpoint(directory, index, source, 2);
            receipt_matches(value, &after, &case.dm);
            mark_retry_checkpoint(directory, index, source, 3);
            let reopened = retry_controller_case(
                local,
                Rc::clone(case),
                Source::Dm,
                Mode::Retry,
                directory,
                RetryPhase::Reopened,
            )
            .await;
            retry.same(&reopened);
            mark_retry_checkpoint(directory, index, source, 4);
            unchanged(&after, &case.base.fixture.receiver.stored(&case.dm).await);
            mark_retry_checkpoint(directory, index, source, 5);
            let after_ack = case.base.read(&case.base.ack).await;
            mark_ack_snapshot_equality(directory, "bytes", before_ack.bytes == after_ack.bytes);
            mark_ack_snapshot_equality(directory, "anchor", before_ack.anchor == after_ack.anchor);
            mark_ack_snapshot_equality(
                directory,
                "version",
                before_ack.version == after_ack.version,
            );
            mark_ack_snapshot_equality(directory, "credit", before_ack.credit == after_ack.credit);
            same_ack_state_after_dm_import(before_ack, &after_ack);
            mark_retry_checkpoint(directory, index, source, 6);
        }
        _ => panic!("file-import crash retry changed operation kind"),
    }
}

async fn crash_case(root: &Path, index: usize, local: &LocalSet) {
    let scenario = checked(scenario(index));
    let directory = root.join(format!("native-file-import-crash-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    mark_progress(&directory, 0);
    let case = Rc::new(Box::pin(ImportCase::new(root, scenario.id, scenario.kind)).await);
    mark_progress(&directory, 1);
    assert_eq!(case.base.fixture.receiver.id, scenario.receiver_id);
    let before_ack = case.base.read(&case.base.ack).await;
    let before_dm = case.base.fixture.receiver.stored(&case.dm).await;
    let invite = peer_invite(&case.base.fixture.sender).await;
    let frame = match scenario.source {
        Source::Dm => {
            let request = case.dm.request();
            checked(encode_intent(index, &request, &invite))
        }
        Source::Ack => {
            let ack = case.base.ack.input.request();
            checked(encode_intent(index, ack.sealed_input(), &invite))
        }
    };
    let expected = checked(readiness(index, &frame, 0, 0));
    checked(write_new(&directory.join("sealed-intent"), &frame));
    let owner = checked(fs::symlink_metadata(&directory)).uid();
    assert!(
        checked(read_owned(
            &directory.join("sealed-intent"),
            owner,
            MAX_INPUT
        )) == frame,
        "file-import crash input changed before worker start"
    );
    case.base.fixture.released().await;
    mark_progress(&directory, 2);
    let _pgid = kill_at_cut(&directory, index, &expected).await;
    mark_progress(&directory, 3);
    let after_crash_ack = case.base.read(&case.base.ack).await;
    let after_crash_dm = case.base.fixture.receiver.stored(&case.dm).await;
    same_received_store(&before_ack, &after_crash_ack);
    unchanged(&before_dm, &after_crash_dm);
    mark_progress(&directory, 4);

    let retry = retry_controller_case(
        local,
        Rc::clone(&case),
        scenario.source,
        Mode::Fresh,
        &directory,
        RetryPhase::Fresh,
    )
    .await;
    verify_crash_retry(
        local,
        &case,
        &directory,
        index,
        &before_ack,
        &before_dm,
        &retry,
    )
    .await;
    checked(write_new(
        &directory.join("retry-postconditions-passed"),
        RETRY_DIAGNOSTIC_BYTES,
    ));
    mark_progress(&directory, 5);
    let frame_after = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
    ));
    assert!(
        frame_after == frame,
        "file-import crash input changed after retry"
    );
    case.base.fixture.released().await;
    mark_progress(&directory, 6);
    checked(write_new(
        &directory.join("complete"),
        b"file-import-crash-case-v1\n",
    ));
    mark_progress(&directory, 7);
}

#[test]
fn native_file_import_process_crash_campaign() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_CRASH_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let Some(root) = test_root(COMPLETION) else {
        return;
    };
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        for index in 0..CASES {
            checked(timeout(CASE_BOUND, Box::pin(crash_case(&root, index, &local))).await);
        }
        complete(&root, COMPLETION, COMPLETION_BYTES);
    });
}
