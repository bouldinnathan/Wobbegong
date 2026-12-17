//! Actual ACK process death at fixed phases; not cancellation or power-loss proof.
//! Input carries only bounded public fixture context; no private role or body.

use super::super::crash_tests::{
    INVITE_MATERIAL, OwnedChild, ProofError, absent, observe_and_kill, peer_invite, read_owned,
    write_new,
};
use super::*;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Command, Stdio};
use wobbegong_secure_identity::IdentityRoot;

#[path = "native_owned_incoming_ack_crash_validation_tests.rs"]
mod validation;

const COMPLETION: &str = "native-owned-incoming-ack-crashes.ready";
const COMPLETION_BYTES: &[u8] = b"native-owned-incoming-ack-crashes-v1:16\n";
const WORKER_NAME: &str = "integration_evidence::first_device::native_custody::recovery_tests::owned_receive_tests::ack_queue_tests::crash_tests::native_owned_incoming_ack_crash_worker";
const WORKER_ENV: &str = "WOBBEGONG_NATIVE_CRASH_ACK_WORKER";
const INDEX_ENV: &str = "WOBBEGONG_NATIVE_CRASH_ACK_INDEX";
const CASES: usize = 16;
const INPUT_BYTES: usize = 201;
const READY_BOUND: Duration = Duration::from_secs(45);
const CRASH_CASE_BOUND: Duration = Duration::from_secs(180);

struct Scenario {
    id: u16,
    receiver_id: u16,
    sender_id: u16,
    kind: Kind,
    mode: QueueMode,
    point: Point,
}

fn scenario(index: usize) -> Result<Scenario, ProofError> {
    if index >= CASES {
        return Err(ProofError::Invalid);
    }
    let kind = if index < 8 {
        Kind::First
    } else {
        Kind::Recovered
    };
    let id = 256 + 3 * u16::try_from(index).map_err(|_| ProofError::Invalid)?;
    Ok(Scenario {
        id,
        receiver_id: id + u16::from(matches!(kind, Kind::Recovered)),
        sender_id: id + 2,
        kind,
        mode: [QueueMode::New, QueueMode::Retained][(index / 4) % 2],
        point: [
            Point::IncomingAckBegun,
            Point::IncomingAckPrepared,
            Point::IncomingAckCommitResolved,
            Point::IncomingAckChecked,
        ][index % 4],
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
    incoming: OpaqueStateHandle,
    peer: VerifiedContact,
    route: RecipientRoute,
}

impl WorkerIntent {
    fn request(&self) -> OwnedIncomingAckRequestV1<'_> {
        checked(OwnedIncomingAckRequestV1::new(
            self.incoming,
            self.peer,
            checked(ExpiryBucket::new(800)),
            &self.route,
        ))
    }
}

// Fixed layout: magic/index, incoming claim, peer root/device, signed invite,
// return-route prekey. Every other route/time field is fixed by this test case.
fn encode_intent(
    index: usize,
    incoming: OpaqueStateHandle,
    invite: &ContactInvite,
    route: &RecipientRoute,
) -> Result<Zeroizing<Vec<u8>>, ProofError> {
    let case = scenario(index)?;
    if invite.material() != INVITE_MATERIAL
        || route.route_epoch != 1
        || route.direction != RouteDirection::Outbound
        || route.lane != Lane::Standard
        || route.expiry != checked(ExpiryBucket::new(900))
        || route.route_handle.to_bytes() != incoming_route_bytes(case.sender_id)
    {
        return Err(ProofError::Invalid);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(INPUT_BYTES));
    bytes.extend_from_slice(b"WBGACR01");
    bytes.push(u8::try_from(index).map_err(|_| ProofError::Invalid)?);
    bytes.extend_from_slice(&incoming.as_bytes());
    bytes.extend_from_slice(&invite.identity_root().to_bytes());
    bytes.extend_from_slice(&route.recipient_device().to_bytes());
    bytes.extend_from_slice(&invite.signature());
    bytes.extend_from_slice(&route.recipient_prekey());
    let _ = decode_intent(&bytes, index)?;
    Ok(bytes)
}

fn decode_intent(bytes: &[u8], index: usize) -> Result<WorkerIntent, ProofError> {
    let case = scenario(index)?;
    if bytes.len() != INPUT_BYTES || &bytes[..8] != b"WBGACR01" || usize::from(bytes[8]) != index {
        return Err(ProofError::Invalid);
    }
    let array = |start: usize| -> Result<[u8; 32], ProofError> {
        bytes[start..start + 32]
            .try_into()
            .map_err(|_| ProofError::Invalid)
    };
    let incoming =
        OpaqueStateHandle::from_opaque_bytes(array(9)?).map_err(|_| ProofError::Invalid)?;
    let root = IdentityRoot::from_bytes(array(41)?).map_err(|_| ProofError::Invalid)?;
    let device = array(73)?;
    if device == [0; 32] {
        return Err(ProofError::Invalid);
    }
    let invite = ContactInvite::from_signed_parts(
        root,
        INVITE_MATERIAL.to_vec(),
        bytes[105..169]
            .try_into()
            .map_err(|_| ProofError::Invalid)?,
    )
    .map_err(|_| ProofError::Invalid)?;
    let peer =
        verify_contact(root, root.safety_code(), &invite).map_err(|_| ProofError::Invalid)?;
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes(device),
        array(169)?,
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.sender_id)),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    )
    .map_err(|_| ProofError::Invalid)?;
    Ok(WorkerIntent {
        incoming,
        peer,
        route,
    })
}

// Readiness binds the exact header/case/phase and input digest, not an ACK or
// standalone authentication. The fixed worker validates the full intent first.
fn readiness(index: usize, frame: &[u8]) -> Result<[u8; 42], ProofError> {
    scenario(index)?;
    if frame.len() != INPUT_BYTES || &frame[..8] != b"WBGACR01" || usize::from(frame[8]) != index {
        return Err(ProofError::Invalid);
    }
    let mut record = [0; 42];
    record[..8].copy_from_slice(b"WBGACK01");
    record[8] = u8::try_from(index).map_err(|_| ProofError::Invalid)?;
    record[9] = u8::try_from(index % 4).map_err(|_| ProofError::Invalid)?;
    record[10..].copy_from_slice(&Sha256::digest(frame));
    Ok(record)
}

async fn blocked_worker(directory: &Path, index: usize, intent: &WorkerIntent, ready: &[u8]) {
    let case = checked(scenario(index));
    let mut owner = Owner::locked(case.kind);
    let configuration = config(directory, case.receiver_id);
    match &mut owner {
        Owner::First(owner) => checked(owner.unlock(configuration).await),
        Owner::Recovered(owner) => checked(owner.unlock(configuration).await),
    }
    let request = intent.request();
    let (_guard, reached) = recovery_faults::arm(case.point);
    let mut operation = Box::pin(owner_queue(&mut owner, &request));
    checked(
        timeout(READY_BOUND, async {
            tokio::select! { biased;
                result = reached => checked(result),
                _ = &mut operation => panic!("ACK crash worker missed fixed phase"),
            }
        })
        .await,
    );
    checked(write_new(&directory.join("reached"), ready));
    // The exact ACK future, owner and hook remain alive until SIGKILL. No
    // cancellation destructor is used to manufacture process-death evidence.
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "fixed private incoming ACK crash subprocess only"]
fn native_owned_incoming_ack_crash_worker() {
    assert!(
        std::env::var_os(WORKER_ENV).as_deref() == Some(OsStr::new("1")),
        "ACK crash worker opt-in required"
    );
    let index = checked(parse_index(&checked(std::env::var(INDEX_ENV))));
    let root = test_root(COMPLETION).expect("private ACK crash harness required");
    let directory = root.join(format!("native-incoming-ack-crash-{index:02}"));
    let owner = checked(fs::symlink_metadata(&root)).uid();
    assert!(
        owned_directory(&directory, owner),
        "ACK crash directory refused"
    );
    assert!(
        absent(&directory.join("reached")),
        "ACK crash stale readiness"
    );
    let bytes = checked(read_owned(
        &directory.join("public-intent"),
        owner,
        INPUT_BYTES,
    ));
    let intent = checked(decode_intent(&bytes, index));
    let ready = checked(readiness(index, &bytes));
    checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    )
    .block_on(blocked_worker(&directory, index, &intent, &ready));
}

async fn kill_at_phase(directory: &Path, index: usize, expected: &[u8]) {
    assert!(
        absent(&directory.join("reached")),
        "ACK crash stale readiness"
    );
    let owner = checked(fs::symlink_metadata(directory)).uid();
    let mut child = OwnedChild::new(checked(
        Command::new(checked(std::env::current_exe()))
            .args(["--exact", WORKER_NAME, "--ignored", "--test-threads=1"])
            .env(WORKER_ENV, "1")
            .env(INDEX_ENV, index.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Inherit the already isolated supervisor's process group.
            .spawn(),
    ));
    checked(
        observe_and_kill(
            &mut child,
            &directory.join("reached"),
            expected,
            owner,
            READY_BOUND,
        )
        .await,
    );
    assert!(child.is_reaped(), "ACK crash worker was not reaped");
    let observed = checked(read_owned(&directory.join("reached"), owner, 64));
    assert!(
        observed.as_slice() == expected,
        "ACK crash readiness changed"
    );
    incoming_released(checked(scenario(index)).receiver_id).await;
}

async fn crash_case(root: &Path, index: usize) {
    let scenario = checked(scenario(index));
    let directory = root.join(format!("native-incoming-ack-crash-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    let case = Box::pin(Case::new(&directory, scenario.id, scenario.kind)).await;
    assert_eq!(case.fixture.receiver.id, scenario.receiver_id);
    assert_eq!(case.fixture.sender.id, scenario.sender_id);
    let original = retained_setup(&case, scenario.mode).await;
    let before = case.stored().await;
    let invite = peer_invite(&case.fixture.sender).await;
    let frame = checked(encode_intent(
        index,
        case.intent.claim,
        &invite,
        &case.intent.route,
    ));
    let expected = checked(readiness(index, &frame));
    checked(write_new(&directory.join("public-intent"), &frame));
    let owner = checked(fs::symlink_metadata(&directory)).uid();
    let stored_frame = checked(read_owned(
        &directory.join("public-intent"),
        owner,
        INPUT_BYTES,
    ));
    assert!(
        stored_frame == frame,
        "ACK crash input changed before execution"
    );
    case.fixture.released().await;
    kill_at_phase(&directory, index, &expected).await;
    let after = case.stored().await;
    let committed = !scenario.mode.retained()
        && matches!(
            scenario.point,
            Point::IncomingAckCommitResolved | Point::IncomingAckChecked
        );
    if committed {
        advanced(&before, &after);
    } else {
        unchanged(&before.base, &after.base);
    }
    let retained = scenario.mode.retained() || committed;
    assert_eq!(after.queued.is_some(), retained);
    case.fixture.receiver.inventory(0).await;
    let retried = case.queue().await;
    assert_eq!(retried.is_duplicate(), retained);
    if let Some(original) = original {
        same_queue(&original, &retried);
    }
    if retained {
        matches_stored(&retried, &after);
    }
    let reconciled = case.stored().await;
    matches_stored(&retried, &reconciled);
    if retained {
        unchanged(&after.base, &reconciled.base);
    } else {
        advanced(&after, &reconciled);
    }
    verify_ack(&case, &retried, &reconciled).await;
    case.receive_retry(&reconciled).await;
    same_queue(&retried, &case.queue().await);
    unchanged(&reconciled.base, &case.stored().await.base);
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    let final_frame = checked(read_owned(
        &directory.join("public-intent"),
        owner,
        INPUT_BYTES,
    ));
    assert!(
        final_frame == frame,
        "ACK crash input changed after execution"
    );
    case.fixture.released().await;
    checked(write_new(
        &directory.join("complete"),
        b"ack-crash-case-v1\n",
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_incoming_ack_process_crash_campaign() {
    let Some(root) = test_root(COMPLETION) else {
        return;
    };
    for index in 0..CASES {
        checked(timeout(CRASH_CASE_BOUND, Box::pin(crash_case(&root, index))).await);
    }
    complete(&root, COMPLETION, COMPLETION_BYTES);
}
