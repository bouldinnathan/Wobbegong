//! Real process-death evidence at fixed receive phases, not power-loss proof.
//! Only the explicitly selected ignored worker can install its pending hook.

use super::*;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Instant;
use wobbegong_secure_identity::IdentityRoot;

#[path = "native_owned_receive_crash_validation_tests.rs"]
mod validation;

const COMPLETION: &str = "native-owned-incoming-crashes.ready";
const COMPLETION_BYTES: &[u8] = b"native-owned-incoming-crashes-v1:24\n";
const WORKER_NAME: &str = "integration_evidence::first_device::native_custody::recovery_tests::owned_receive_tests::crash_tests::native_owned_incoming_crash_worker";
const WORKER_ENV: &str = "WOBBEGONG_NATIVE_CRASH_INCOMING_WORKER";
const INDEX_ENV: &str = "WOBBEGONG_NATIVE_CRASH_INCOMING_INDEX";
const CASES: usize = 24;
const HEADER: usize = 237;
const MAX_CARRIER: usize = 64 * 1024;
const MAX_INPUT: usize = HEADER + MAX_CARRIER;
pub(super) const INVITE_MATERIAL: [u8; 16] = [0x71; 16];
const READY_BOUND: Duration = Duration::from_secs(45);
const CRASH_CASE_BOUND: Duration = Duration::from_secs(180);

#[derive(Debug, Eq, PartialEq)]
pub(super) enum ProofError {
    Io,
    Invalid,
    EarlyExit,
    Timeout,
    WrongSignal,
}

struct Scenario {
    id: u16,
    receiver_id: u16,
    kind: Kind,
    mode: Mode,
    point: Point,
}

fn scenario(index: usize) -> Result<Scenario, ProofError> {
    if index >= CASES {
        return Err(ProofError::Invalid);
    }
    let kind = if index < 12 {
        Kind::First
    } else {
        Kind::Recovered
    };
    let id = 120 + 3 * u16::try_from(index).map_err(|_| ProofError::Invalid)?;
    Ok(Scenario {
        id,
        receiver_id: id + u16::from(matches!(kind, Kind::Recovered)),
        kind,
        mode: [Mode::Initial, Mode::Subsequent, Mode::Retained][(index / 4) % 3],
        point: [
            Point::IncomingBegun,
            Point::IncomingPrepared,
            Point::IncomingCommitResolved,
            Point::IncomingChecked,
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

// Only public authentication context and opaque sealed carrier bytes are copied.
// The fixed plaintext body and every private role in the parent fixture stay out.
struct WorkerIntent {
    peer: VerifiedContact,
    sender: DeviceId,
    route: RecipientRoute,
    operation: DurableOperationId,
    carrier: Zeroizing<Vec<u8>>,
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
}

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
    bytes.extend_from_slice(b"WBGICR01");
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
    // Keep producer and consumer refusal rules aligned; no private state is read.
    let _ = decode_intent(&bytes, index)?;
    Ok(bytes)
}

fn decode_intent(bytes: &[u8], index: usize) -> Result<WorkerIntent, ProofError> {
    let case = scenario(index)?;
    if !(HEADER + 1..=MAX_INPUT).contains(&bytes.len())
        || &bytes[..8] != b"WBGICR01"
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
    scenario(index)?;
    if !(HEADER + 1..=MAX_INPUT).contains(&frame.len()) {
        return Err(ProofError::Invalid);
    }
    let mut record = [0; 42];
    record[..8].copy_from_slice(b"WBGICK01");
    record[8] = u8::try_from(index).map_err(|_| ProofError::Invalid)?;
    record[9] = u8::try_from(index % 4).map_err(|_| ProofError::Invalid)?;
    record[10..].copy_from_slice(&Sha256::digest(frame));
    Ok(record)
}

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    b.is_file()
        && (
            a.dev(),
            a.ino(),
            a.uid(),
            a.mode(),
            a.nlink(),
            a.len(),
            a.mtime(),
            a.mtime_nsec(),
            a.ctime(),
            a.ctime_nsec(),
        ) == (
            b.dev(),
            b.ino(),
            b.uid(),
            b.mode(),
            b.nlink(),
            b.len(),
            b.mtime(),
            b.mtime_nsec(),
            b.ctime(),
            b.ctime_nsec(),
        )
}

pub(super) fn read_owned(
    path: &Path,
    owner: u32,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ProofError> {
    if limit == 0 || limit > MAX_INPUT {
        return Err(ProofError::Invalid);
    }
    let before = fs::symlink_metadata(path).map_err(|_| ProofError::Io)?;
    if !before.is_file()
        || before.uid() != owner
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || before.len() == 0
        || usize::try_from(before.len()).map_err(|_| ProofError::Invalid)? > limit
    {
        return Err(ProofError::Invalid);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ProofError::Io)?;
    if !same_file(&before, &file.metadata().map_err(|_| ProofError::Io)?) {
        return Err(ProofError::Invalid);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    Read::by_ref(&mut file)
        .take(u64::try_from(limit + 1).map_err(|_| ProofError::Invalid)?)
        .read_to_end(&mut bytes)
        .map_err(|_| ProofError::Io)?;
    if bytes.len() > limit
        || u64::try_from(bytes.len()).ok() != Some(before.len())
        || !same_file(&before, &file.metadata().map_err(|_| ProofError::Io)?)
    {
        return Err(ProofError::Invalid);
    }
    Ok(bytes)
}

pub(super) fn write_new(path: &Path, bytes: &[u8]) -> Result<(), ProofError> {
    if bytes.is_empty() || bytes.len() > MAX_INPUT {
        return Err(ProofError::Invalid);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ProofError::Io)?;
    file.write_all(bytes).map_err(|_| ProofError::Io)?;
    file.sync_all().map_err(|_| ProofError::Io)
}

pub(super) fn absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
}

pub(super) trait CrashProcess {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}

impl CrashProcess for Child {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }
    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }
    fn wait(&mut self) -> io::Result<ExitStatus> {
        Child::wait(self)
    }
}

pub(super) struct OwnedChild<P: CrashProcess> {
    process: P,
    reaped: bool,
}

impl<P: CrashProcess> OwnedChild<P> {
    pub(super) fn new(process: P) -> Self {
        Self {
            process,
            reaped: false,
        }
    }

    pub(super) fn is_reaped(&self) -> bool {
        self.reaped
    }

    fn exited(&mut self) -> Result<bool, ProofError> {
        if self.reaped {
            return Ok(true);
        }
        self.reaped = self
            .process
            .try_wait()
            .map_err(|_| ProofError::Io)?
            .is_some();
        Ok(self.reaped)
    }

    fn kill_and_reap(&mut self) -> Result<(), ProofError> {
        if self.reaped {
            return Err(ProofError::EarlyExit);
        }
        self.process.kill().map_err(|_| ProofError::Io)?;
        let status = self.process.wait().map_err(|_| ProofError::Io)?;
        self.reaped = true;
        if status.signal() != Some(9) {
            return Err(ProofError::WrongSignal);
        }
        Ok(())
    }
}

impl<P: CrashProcess> Drop for OwnedChild<P> {
    fn drop(&mut self) {
        if self.reaped || self.exited() == Ok(true) {
            return;
        }
        // Never wait after a failed kill. The outer private process group remains
        // the final bounded cleanup boundary if this best-effort cleanup fails.
        if self.process.kill().is_ok() {
            let _ = self.process.wait();
        }
    }
}

pub(super) async fn observe_and_kill<P: CrashProcess>(
    child: &mut OwnedChild<P>,
    marker: &Path,
    expected: &[u8],
    owner: u32,
    bound: Duration,
) -> Result<(), ProofError> {
    if expected.is_empty() || expected.len() > 64 {
        return Err(ProofError::Invalid);
    }
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if child.exited()? {
            return Err(ProofError::EarlyExit);
        }
        if read_owned(marker, owner, 64).is_ok_and(|bytes| bytes.as_slice() == expected) {
            if Instant::now() >= deadline {
                return Err(ProofError::Timeout);
            }
            return child.kill_and_reap();
        }
        sleep(Duration::from_millis(10)).await;
    }
    Err(ProofError::Timeout)
}

pub(super) async fn peer_invite(sender: &Party) -> ContactInvite {
    // The sender already belongs to the synthetic parent setup. Transfer only
    // this public signed proof; the killed receiver never opens the sender store.
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(sender.config.clone()).await);
    let held = owner.roles.unlocked.as_ref().unwrap();
    let root = held.history.current_manifest().manifest().identity_root();
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&INVITE_MATERIAL);
    let invite = checked(ContactInvite::from_signed_parts(
        root,
        INVITE_MATERIAL.to_vec(),
        held.roles.root.sign(&statement).to_bytes(),
    ));
    let verified_peer = checked(verify_contact(root, root.safety_code(), &invite));
    assert!(
        verified_peer == sender.contact,
        "incoming crash invite changed peer"
    );
    owner.lock();
    incoming_released(sender.id).await;
    invite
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
    let mut operation = Box::pin(owner.receive(&request));
    checked(
        timeout(READY_BOUND, async {
            tokio::select! { biased;
                result = reached => checked(result),
                _ = &mut operation => panic!("incoming crash worker missed fixed phase"),
            }
        })
        .await,
    );
    checked(write_new(&directory.join("reached"), ready));
    // Keep the exact receive future and its guard/owner alive. Unlike the
    // cancellation suite, no destructor runs before the observed SIGKILL.
    loop {
        std::thread::park();
    }
}

#[test]
#[ignore = "fixed private incoming crash subprocess only"]
fn native_owned_incoming_crash_worker() {
    assert!(
        std::env::var_os(WORKER_ENV).as_deref() == Some(OsStr::new("1")),
        "incoming crash worker opt-in required"
    );
    let index = checked(parse_index(&checked(std::env::var(INDEX_ENV))));
    let root = test_root(COMPLETION).expect("private incoming crash harness required");
    let directory = root.join(format!("native-incoming-crash-{index:02}"));
    let owner = checked(fs::symlink_metadata(&root)).uid();
    assert!(
        owned_directory(&directory, owner),
        "incoming crash directory refused"
    );
    assert!(
        absent(&directory.join("reached")),
        "incoming crash stale readiness"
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
        "incoming crash stale readiness"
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
            // Deliberately inherit the private supervisor process group.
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
    assert!(child.reaped, "incoming crash worker was not reaped");
    let observed = checked(read_owned(&directory.join("reached"), owner, 64));
    assert!(
        observed.as_slice() == expected,
        "incoming crash readiness changed"
    );
    incoming_released(checked(scenario(index)).receiver_id).await;
}

async fn crash_case(root: &Path, index: usize) {
    let case = checked(scenario(index));
    let directory = root.join(format!("native-incoming-crash-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    let fixture = Box::pin(Fixture::new(&directory, case.id, case.kind)).await;
    assert_eq!(fixture.receiver.id, case.receiver_id);
    let (packet, original) = mode_packet(&fixture, case.mode).await;
    let before = fixture.receiver.stored(&packet).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], !case.mode.initial())
        .await;
    let invite = peer_invite(&fixture.sender).await;
    let frame = checked(encode_intent(
        index,
        packet.sender,
        &invite,
        &packet.route,
        packet.submission.durable_operation_id(),
        packet.submission.ciphertext().as_bytes(),
    ));
    let expected = checked(readiness(index, &frame));
    checked(write_new(&directory.join("sealed-intent"), &frame));
    let owner = checked(fs::symlink_metadata(&directory)).uid();
    let stored_frame = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
    ));
    assert!(
        stored_frame == frame,
        "incoming crash intent changed before execution"
    );
    fixture.released().await;
    kill_at_phase(&directory, index, &expected).await;
    let after = fixture.receiver.stored(&packet).await;
    let committed = !case.mode.retained()
        && matches!(
            case.point,
            Point::IncomingCommitResolved | Point::IncomingChecked
        );
    if committed {
        advanced_once(&before, &after, case.mode.initial());
    } else {
        unchanged(&before, &after);
    }
    let retained = case.mode.retained() || committed;
    assert_eq!(after.receipt.is_some(), retained);
    fixture
        .receiver
        .inventory(usize::from(case.mode.initial() && !committed))
        .await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], !case.mode.initial() || committed)
        .await;
    let retried = fixture.receiver.receive(&packet).await;
    assert_eq!(retried.is_duplicate(), retained);
    if let Some(original) = original {
        same_outcome(&original, &retried);
    }
    if retained {
        receipt_matches(&retried, &after, &packet);
    }
    let reconciled = fixture.receiver.stored(&packet).await;
    receipt_matches(&retried, &reconciled, &packet);
    receipt_kind(
        &fixture,
        &reconciled,
        !matches!(case.mode, Mode::Subsequent),
    );
    if retained {
        unchanged(&after, &reconciled);
    } else {
        advanced_once(&after, &reconciled, case.mode.initial());
    }
    fixture.receiver.inventory(0).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], true)
        .await;
    same_outcome(&retried, &fixture.receiver.receive(&packet).await);
    unchanged(&reconciled, &fixture.receiver.stored(&packet).await);
    let final_frame = checked(read_owned(
        &directory.join("sealed-intent"),
        owner,
        MAX_INPUT,
    ));
    assert!(
        final_frame == frame,
        "incoming crash intent changed after execution"
    );
    fixture.released().await;
    checked(write_new(
        &directory.join("complete"),
        b"incoming-crash-case-v1\n",
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_incoming_process_crash_campaign() {
    let Some(root) = test_root(COMPLETION) else {
        return;
    };
    for index in 0..CASES {
        checked(timeout(CRASH_CASE_BOUND, Box::pin(crash_case(&root, index))).await);
    }
    complete(&root, COMPLETION, COMPLETION_BYTES);
}
