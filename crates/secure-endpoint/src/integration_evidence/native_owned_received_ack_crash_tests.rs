//! Actual received-ACK process death, not cancellation, power loss or promotion.
//! Only public fixture context and opaque sealed carrier bytes cross to the child.

use super::super::super::crash_tests::{
    INVITE_MATERIAL, OwnedChild, ProofError, absent, observe_and_kill, peer_invite, read_owned,
    write_new,
};
use super::*;
use std::os::unix::fs::DirBuilderExt;
use std::process::{Command, Stdio};
use wobbegong_secure_identity::IdentityRoot;

#[path = "native_owned_received_ack_crash_validation_tests.rs"]
mod validation;

const COMPLETION: &str = "native-owned-received-ack-crashes.ready";
const COMPLETION_BYTES: &[u8] = b"native-owned-received-ack-crashes-v1:16\n";
const WORKER_NAME: &str = "integration_evidence::first_device::native_custody::recovery_tests::owned_receive_tests::ack_queue_tests::received_ack_tests::crash_tests::native_owned_received_ack_crash_worker";
const WORKER_ENV: &str = "WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_WORKER";
const INDEX_ENV: &str = "WOBBEGONG_NATIVE_CRASH_RECEIVED_ACK_INDEX";
const CASES: usize = 16;
const HEADER: usize = 237;
const MAX_CARRIER: usize = 64 * 1024;
const MAX_INPUT: usize = HEADER + MAX_CARRIER;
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
    let id = 386 + 3 * u16::try_from(index).map_err(|_| ProofError::Invalid)?;
    Ok(Scenario {
        id,
        receiver_id: id + u16::from(matches!(kind, Kind::Recovered)),
        sender_id: id + 2,
        kind,
        mode: [QueueMode::New, QueueMode::Retained][(index / 4) % 2],
        point: [
            Point::ReceivedAckBegun,
            Point::ReceivedAckPrepared,
            Point::ReceivedAckCommitResolved,
            Point::ReceivedAckChecked,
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
    peer: VerifiedContact,
    sender: DeviceId,
    route: RecipientRoute,
    operation: DurableOperationId,
    carrier: Zeroizing<Vec<u8>>,
}

impl WorkerIntent {
    fn request(&self) -> OwnedReceivedAckRequestV1<'_> {
        checked(OwnedReceivedAckRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            self.peer,
            self.sender,
            checked(ExpiryBucket::new(800)),
            &self.route,
            self.operation,
            &self.carrier,
        ))
    }

    async fn apply(
        &self,
        owner: &mut Owner,
    ) -> Result<OwnedReceivedAckOutcomeV1, NativeLifecycleErrorV1> {
        match owner {
            Owner::First(owner) => owner
                .receive_and_commit_ack_v1(&self.request())
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Owner::Recovered(owner) => owner
                .receive_and_commit_ack_v1(&self.request())
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }
}

// Fixed header: domain/index, peer root/device/proof, recipient route key/device,
// carrier operation and length. Conversation/time/route policy are fixed fixture
// context, never caller-provided paths or a production authentication shortcut.
fn encode_intent(
    index: usize,
    sender: DeviceId,
    invite: &ContactInvite,
    route: &RecipientRoute,
    operation: DurableOperationId,
    carrier: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProofError> {
    let case = scenario(index)?;
    if invite.material() != INVITE_MATERIAL
        || carrier.is_empty()
        || carrier.len() > MAX_CARRIER
        || route.route_epoch != 1
        || route.direction != RouteDirection::Outbound
        || route.lane != Lane::Standard
        || route.expiry != checked(ExpiryBucket::new(900))
        || route.route_handle.to_bytes() != incoming_route_bytes(case.receiver_id)
    {
        return Err(ProofError::Invalid);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER + carrier.len()));
    bytes.extend_from_slice(b"WBGRCR01");
    bytes.push(u8::try_from(index).map_err(|_| ProofError::Invalid)?);
    bytes.extend_from_slice(&invite.identity_root().to_bytes());
    bytes.extend_from_slice(&sender.to_bytes());
    bytes.extend_from_slice(&invite.signature());
    bytes.extend_from_slice(&route.recipient_prekey());
    bytes.extend_from_slice(&route.recipient_device().to_bytes());
    bytes.extend_from_slice(&operation.as_bytes());
    bytes.extend_from_slice(
        &u32::try_from(carrier.len())
            .map_err(|_| ProofError::Invalid)?
            .to_be_bytes(),
    );
    bytes.extend_from_slice(carrier);
    let _ = decode_intent(&bytes, index)?;
    Ok(bytes)
}

fn decode_intent(bytes: &[u8], index: usize) -> Result<WorkerIntent, ProofError> {
    let case = scenario(index)?;
    if !(HEADER + 1..=MAX_INPUT).contains(&bytes.len())
        || &bytes[..8] != b"WBGRCR01"
        || usize::from(bytes[8]) != index
    {
        return Err(ProofError::Invalid);
    }
    let array = |start: usize| -> Result<[u8; 32], ProofError> {
        bytes[start..start + 32]
            .try_into()
            .map_err(|_| ProofError::Invalid)
    };
    let root = IdentityRoot::from_bytes(array(9)?).map_err(|_| ProofError::Invalid)?;
    let sender_bytes = array(41)?;
    let recipient_bytes = array(169)?;
    if sender_bytes == [0; 32] || recipient_bytes == [0; 32] {
        return Err(ProofError::Invalid);
    }
    let invite = ContactInvite::from_signed_parts(
        root,
        INVITE_MATERIAL.to_vec(),
        bytes[73..137].try_into().map_err(|_| ProofError::Invalid)?,
    )
    .map_err(|_| ProofError::Invalid)?;
    let peer =
        verify_contact(root, root.safety_code(), &invite).map_err(|_| ProofError::Invalid)?;
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes(recipient_bytes),
        array(137)?,
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.receiver_id)),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    )
    .map_err(|_| ProofError::Invalid)?;
    let operation =
        DurableOperationId::from_opaque_bytes(array(201)?).map_err(|_| ProofError::Invalid)?;
    let length = usize::try_from(u32::from_be_bytes(
        bytes[233..237]
            .try_into()
            .map_err(|_| ProofError::Invalid)?,
    ))
    .map_err(|_| ProofError::Invalid)?;
    if length == 0 || length > MAX_CARRIER || HEADER.checked_add(length) != Some(bytes.len()) {
        return Err(ProofError::Invalid);
    }
    Ok(WorkerIntent {
        peer,
        sender: DeviceId::from_bytes(sender_bytes),
        route,
        operation,
        carrier: Zeroizing::new(bytes[HEADER..].to_vec()),
    })
}

fn readiness(index: usize, frame: &[u8]) -> Result<[u8; 42], ProofError> {
    // Validate the entire bounded frame before it can become worker readiness.
    // The digest binds fixture intent; it is not ACK authentication or authority.
    let _ = decode_intent(frame, index)?;
    let mut record = [0; 42];
    record[..8].copy_from_slice(b"WBGRCK01");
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
    let (_guard, reached) = recovery_faults::arm(case.point);
    let mut operation = Box::pin(intent.apply(&mut owner));
    checked(
        timeout(READY_BOUND, async {
            tokio::select! { biased;
                result = reached => checked(result),
                _ = &mut operation => panic!("received ACK crash worker missed fixed phase"),
            }
        })
        .await,
    );
    checked(write_new(&directory.join("reached"), ready));
    // Keep the actual ACK future, native owner and pending hook alive. Their
    // cancellation destructors must not manufacture the process-death result.
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "fixed private received ACK crash subprocess only"]
fn native_owned_received_ack_crash_worker() {
    assert!(
        std::env::var_os(WORKER_ENV).as_deref() == Some(OsStr::new("1")),
        "received ACK crash worker opt-in required"
    );
    let index = checked(parse_index(&checked(std::env::var(INDEX_ENV))));
    let root = test_root(COMPLETION).expect("private received ACK crash harness required");
    let directory = root.join(format!("native-received-ack-crash-{index:02}"));
    let owner = checked(fs::symlink_metadata(&root)).uid();
    assert!(
        owned_directory(&directory, owner),
        "received ACK crash directory refused"
    );
    assert!(
        absent(&directory.join("reached")),
        "received ACK crash stale readiness"
    );
    let bytes = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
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
        "received ACK crash stale readiness"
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
    assert!(
        child.is_reaped(),
        "received ACK crash worker was not reaped"
    );
    let observed = checked(read_owned(&directory.join("reached"), owner, 64));
    assert!(
        observed.as_slice() == expected,
        "received ACK readiness changed"
    );
    incoming_released(checked(scenario(index)).receiver_id).await;
}

async fn crash_case(root: &Path, index: usize) {
    let scenario = checked(scenario(index));
    let directory = root.join(format!("native-received-ack-crash-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    let case = Box::pin(ReceivedCase::new(&directory, scenario.id, scenario.kind)).await;
    assert_eq!(case.fixture.receiver.id, scenario.receiver_id);
    assert_eq!(case.fixture.sender.id, scenario.sender_id);
    let original = received_retained_setup(&case, scenario.mode).await;
    let before = case.read(&case.ack).await;
    let invite = peer_invite(&case.fixture.sender).await;
    let input = &case.ack.input;
    assert_eq!(input.conversation, ConversationId::from_bytes([41; 32]));
    let peer = checked(verify_contact(
        invite.identity_root(),
        invite.identity_root().safety_code(),
        &invite,
    ));
    assert!(input.peer == peer, "received ACK crash peer changed");
    let frame = checked(encode_intent(
        index,
        input.sender,
        &invite,
        &input.route,
        input.operation,
        &input.bytes,
    ));
    let expected = checked(readiness(index, &frame));
    checked(write_new(&directory.join("sealed-intent"), &frame));
    let owner = checked(fs::symlink_metadata(&directory)).uid();
    let stored_frame = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
    ));
    assert!(stored_frame == frame, "received ACK crash input changed");
    case.fixture.released().await;
    kill_at_phase(&directory, index, &expected).await;
    let after = case.read(&case.ack).await;
    let committed = !scenario.mode.retained()
        && matches!(
            scenario.point,
            Point::ReceivedAckCommitResolved | Point::ReceivedAckChecked
        );
    if committed {
        advanced_received(&before, &after);
    } else {
        same_received_store(&before, &after);
    }
    let retained = scenario.mode.retained() || committed;
    assert_eq!(after.credit, usize::from(retained));
    case.fixture.receiver.inventory(0).await;
    let retried = case.apply(&case.ack.input).await;
    assert_eq!(retried.is_duplicate(), retained);
    if let Some(original) = original {
        same_received(&original, &retried);
    }
    if retained {
        received_matches(&retried, &after, &case.ack);
    }
    let reconciled = case.read(&case.ack).await;
    if retained {
        same_received_store(&after, &reconciled);
    } else {
        advanced_received(&after, &reconciled);
    }
    received_matches(&retried, &reconciled, &case.ack);
    same_received(&retried, &case.apply(&case.ack.input).await);
    same_received_store(&reconciled, &case.read(&case.ack).await);
    case.assert_original_retries(&case.ack, &reconciled).await;
    case.fixture
        .receiver
        .prove_account(&case.fixture.bundles[0], true)
        .await;
    let final_frame = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
    ));
    assert!(
        final_frame == frame,
        "received ACK crash input changed after execution"
    );
    case.fixture.released().await;
    checked(write_new(
        &directory.join("complete"),
        b"received-ack-crash-case-v1\n",
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_received_ack_process_crash_campaign() {
    let Some(root) = test_root(COMPLETION) else {
        return;
    };
    for index in 0..CASES {
        checked(timeout(CRASH_CASE_BOUND, Box::pin(crash_case(&root, index))).await);
    }
    complete(&root, COMPLETION, COMPLETION_BYTES);
}
