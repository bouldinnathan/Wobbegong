//! Socket-free crash-proof validation, not native execution or real process killing.
//! Carrier bytes below are bounded opaque synthetic fixtures, never plaintext.

use super::*;
use ed25519_dalek::Signer;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const HEADER: usize = 237;
const CARRIER_BOUND: usize = 65_536;
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

fn invite_for(owner: &FirstDeviceUnlockV1, material: Vec<u8>) -> ContactInvite {
    let held = owner.unlocked.as_ref().unwrap();
    let root = held.history.current_manifest().manifest().identity_root();
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&u16::try_from(material.len()).unwrap().to_be_bytes());
    statement.extend_from_slice(&material);
    checked(ContactInvite::from_signed_parts(
        root,
        material,
        held.roles.root.sign(&statement).to_bytes(),
    ))
}

struct PublicIntent {
    sender: DeviceId,
    invite: ContactInvite,
    route: RecipientRoute,
    operation: DurableOperationId,
    carrier: Vec<u8>,
}

impl PublicIntent {
    fn new(index: usize) -> Self {
        let owner = portable_owner();
        let manifest = owner.manifest().unwrap();
        let device = owner.local_device().unwrap();
        let case = checked(scenario(index));
        Self {
            sender: device,
            invite: invite_for(&owner, vec![0x71; 16]),
            route: checked(RecipientRoute::from_parts(
                device,
                manifest
                    .device(device)
                    .unwrap()
                    .credential()
                    .keys()
                    .route_prekey_x25519(),
                1,
                RouteDirection::Outbound,
                OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.receiver_id)),
                Lane::Standard,
                checked(ExpiryBucket::new(900)),
            )),
            operation: checked(DurableOperationId::from_opaque_bytes([0x81; 32])),
            carrier: vec![0xa3; 32],
        }
    }

    fn encode(&self, index: usize) -> Result<Zeroizing<Vec<u8>>, ProofError> {
        encode_intent(
            index,
            self.sender,
            &self.invite,
            &self.route,
            self.operation,
            &self.carrier,
        )
    }
}

fn invalid_frame(bytes: &[u8], index: usize) {
    assert_eq!(decode_intent(bytes, index).err(), Some(ProofError::Invalid));
}

#[test]
fn crash_matrix_and_canonical_indices_are_exact_and_disjoint() {
    let points = [
        Point::IncomingBegun,
        Point::IncomingPrepared,
        Point::IncomingCommitResolved,
        Point::IncomingChecked,
    ];
    let mut ids = BTreeSet::new();
    let mut counts = [[0_usize; 3]; 2];
    for index in 0..24 {
        assert_eq!(parse_index(&index.to_string()), Ok(index));
        let case = checked(scenario(index));
        let id = u16::try_from(120 + 3 * index).unwrap();
        assert_eq!(case.id, id);
        assert_eq!(case.receiver_id, id + u16::from(index >= 12));
        assert_eq!(case.point, points[index % 4]);
        let owner = usize::from(index >= 12);
        let mode = (index % 12) / 4;
        let correct_kind = matches!((owner, case.kind), (0, Kind::First) | (1, Kind::Recovered));
        let correct_mode = matches!(
            (mode, case.mode),
            (0, Mode::Initial) | (1, Mode::Subsequent) | (2, Mode::Retained)
        );
        assert!(
            correct_kind && correct_mode,
            "crash matrix owner or mode changed"
        );
        counts[owner][mode] += 1;
        for offset in 0..3 {
            assert!(ids.insert(id.checked_add(offset).unwrap()));
        }
    }
    assert_eq!(counts, [[4; 3]; 2]);
    assert_eq!(ids.len(), 72);
    for index in [24, 25, 255, usize::MAX] {
        assert_eq!(scenario(index).err(), Some(ProofError::Invalid));
    }
    for index in [
        "",
        " ",
        "-1",
        "+1",
        "00",
        "01",
        " 1",
        "1 ",
        "1\n",
        "1\0",
        "1e0",
        "0x1",
        "24",
        "255",
        "9999999999999999999999999999999999999999",
    ] {
        assert_eq!(parse_index(index), Err(ProofError::Invalid));
    }
}

#[test]
fn genuine_public_intent_roundtrips_every_case_with_fixed_frame_layout() {
    for index in 0..24 {
        let input = PublicIntent::new(index);
        let frame = checked(input.encode(index));
        assert_eq!(frame.len(), HEADER + input.carrier.len());
        let layout = &frame[..8] == b"WBGICR01"
            && frame[9..41] == input.invite.identity_root().to_bytes()
            && frame[41..73] == input.sender.to_bytes()
            && frame[73..137] == input.invite.signature()
            && frame[137..169] == input.route.recipient_prekey()
            && frame[169..201] == input.route.recipient_device().to_bytes()
            && frame[201..233] == input.operation.as_bytes()
            && frame[233..237] == u32::try_from(input.carrier.len()).unwrap().to_be_bytes()
            && frame[237..] == input.carrier;
        assert!(layout, "public intent frame layout changed");
        assert_eq!(frame[8], u8::try_from(index).unwrap());
        let decoded = checked(decode_intent(&frame, index));
        assert_eq!(decoded.peer.identity_root(), input.invite.identity_root());
        assert_eq!(decoded.sender, input.sender);
        assert_eq!(decoded.operation, input.operation);
        assert_eq!(
            decoded.route.recipient_device(),
            input.route.recipient_device()
        );
        let public_key = decoded.route.recipient_prekey() == input.route.recipient_prekey();
        assert!(public_key, "public route key changed");
        assert_eq!(decoded.route.route_epoch(), 1);
        assert_eq!(decoded.route.direction(), RouteDirection::Outbound);
        assert_eq!(decoded.route.lane(), Lane::Standard);
        assert_eq!(decoded.route.expiry(), checked(ExpiryBucket::new(900)));
        assert_eq!(decoded.route.route_handle(), input.route.route_handle());
        let carrier = decoded.carrier.as_slice() == input.carrier;
        assert!(carrier, "intent changed opaque carrier bytes");
        let _request = decoded.request();
    }
}

#[test]
fn intent_rejects_every_prefix_trailing_bytes_and_inconsistent_lengths() {
    let input = PublicIntent::new(0);
    let frame = checked(input.encode(0));
    for length in 0..frame.len() {
        invalid_frame(&frame[..length], 0);
    }
    let mut trailing = frame.to_vec();
    trailing.push(0);
    invalid_frame(&trailing, 0);
    for length in [0_u32, 1, 31, 33, 65_536, 65_537, u32::MAX] {
        let mut altered = frame.to_vec();
        altered[233..237].copy_from_slice(&length.to_be_bytes());
        invalid_frame(&altered, 0);
    }
    invalid_frame(&frame, 1);
    invalid_frame(&frame, 24);
    invalid_frame(&frame, usize::MAX);
}

#[test]
fn intent_rejects_bad_magic_index_invite_operation_and_route_key() {
    let input = PublicIntent::new(0);
    let frame = checked(input.encode(0));
    for offset in [0, 8, 9, 73, 136] {
        let mut altered = frame.to_vec();
        altered[offset] ^= 1;
        invalid_frame(&altered, 0);
    }
    for range in [9..41, 41..73, 73..137, 137..169, 169..201, 201..233] {
        let mut altered = frame.to_vec();
        altered[range].fill(0);
        invalid_frame(&altered, 0);
    }
    let mut altered = frame.to_vec();
    altered[8] = 24;
    invalid_frame(&altered, 0);
    // Carrier authentication is the endpoint's job, not this opaque frame codec.
    let mut altered = frame.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    let decoded = checked(decode_intent(&altered, 0));
    let exact = decoded.carrier.as_slice() == &altered[HEADER..];
    assert!(exact, "codec reinterpreted opaque carrier bytes");
}

#[test]
fn encoder_enforces_carrier_bounds_and_fixed_route_context() {
    let mut input = PublicIntent::new(0);
    for size in [1, CARRIER_BOUND] {
        input.carrier = vec![0xa3; size];
        let frame = checked(input.encode(0));
        assert_eq!(frame.len(), HEADER + size);
        assert_eq!(checked(decode_intent(&frame, 0)).carrier.len(), size);
    }
    for size in [0, CARRIER_BOUND + 1] {
        input.carrier = vec![0xa3; size];
        assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    }
    input.carrier = vec![0xa3; 32];
    assert_eq!(input.encode(24).err(), Some(ProofError::Invalid));
    let original = input.route.clone();
    input.route.route_epoch = 2;
    assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    input.route = original.clone();
    input.route.direction = RouteDirection::Inbound;
    assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    input.route = original.clone();
    input.route.expiry = checked(ExpiryBucket::new(901));
    assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    input.route = original;
    input.route.route_handle = OpaqueRouteHandle::from_bytes([119; 32]);
    assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
}

#[test]
fn encoder_refuses_different_genuinely_signed_invite_material() {
    let owner = portable_owner();
    let mut input = PublicIntent::new(0);
    for material in [vec![0x72; 16], vec![0x71; 17]] {
        input.invite = invite_for(&owner, material);
        checked(verify_contact(
            input.invite.identity_root(),
            input.invite.identity_root().safety_code(),
            &input.invite,
        ));
        assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    }
}

#[test]
fn readiness_binds_exact_frame_case_and_phase_without_decoding_the_frame() {
    let input = PublicIntent::new(0);
    let frame = checked(input.encode(0));
    let ready = checked(readiness(0, &frame));
    let digest: [u8; 32] = Sha256::digest(frame.as_slice()).into();
    let layout =
        &ready[..8] == b"WBGICK01" && ready[8] == 0 && ready[9] == 0 && ready[10..] == digest;
    assert!(layout, "ready record layout or frame binding changed");
    let repeated = checked(readiness(0, &frame));
    let deterministic = ready == repeated;
    assert!(deterministic, "ready record is not deterministic");
    for index in 0..24 {
        let current = checked(readiness(index, &frame));
        assert_eq!(current[8], u8::try_from(index).unwrap());
        assert_eq!(current[9], u8::try_from(index % 4).unwrap());
    }
    let mut altered = frame.to_vec();
    altered[0] ^= 1;
    let changed = checked(readiness(0, &altered));
    let bound_bytes = ready != changed;
    assert!(
        bound_bytes,
        "ready record failed to bind opaque frame bytes"
    );
    invalid_frame(&altered, 0);
    for size in [0, HEADER, HEADER + CARRIER_BOUND + 1] {
        assert_eq!(readiness(0, &vec![0x91; size]), Err(ProofError::Invalid));
    }
    for size in [HEADER + 1, HEADER + CARRIER_BOUND] {
        assert!(readiness(0, &vec![0x91; size]).is_ok());
    }
    for index in [24, usize::MAX] {
        assert_eq!(readiness(index, &frame), Err(ProofError::Invalid));
    }
}

struct Records {
    root: PathBuf,
    owner: u32,
}

impl Records {
    fn new() -> Self {
        let stamp = checked(SystemTime::now().duration_since(UNIX_EPOCH)).as_nanos();
        let index = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "wobbegong-incoming-proof-{}-{stamp}-{index}",
            std::process::id(),
        ));
        checked(fs::DirBuilder::new().mode(0o700).create(&root));
        let owner = checked(fs::symlink_metadata(&root)).uid();
        Self { root, owner }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Records {
    fn drop(&mut self) {
        // Only entries in this freshly created, single-level test directory.
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = fs::remove_dir(&self.root);
    }
}

#[test]
fn owned_records_enforce_identity_type_mode_links_and_size_bounds() {
    let records = Records::new();
    let path = records.path("record");
    let expected = [0xa5; 42];
    checked(write_new(&path, &expected));
    let actual = checked(read_owned(&path, records.owner, expected.len()));
    let exact = actual.as_slice() == expected;
    assert!(exact, "owned record bytes changed");
    assert!(write_new(&path, &[0xa6; 42]).is_err());
    let actual = checked(read_owned(&path, records.owner, expected.len()));
    let unchanged = actual.as_slice() == expected;
    assert!(unchanged, "exclusive creation replaced a record");
    assert!(read_owned(&path, records.owner, expected.len() - 1).is_err());
    assert_eq!(
        read_owned(&path, records.owner, 0).err(),
        Some(ProofError::Invalid)
    );
    assert_eq!(
        read_owned(&path, records.owner, HEADER + CARRIER_BOUND + 1).err(),
        Some(ProofError::Invalid)
    );
    assert!(read_owned(&path, records.owner.wrapping_add(1), expected.len()).is_err());
    assert!(read_owned(&records.root, records.owner, 64).is_err());
    assert!(read_owned(&records.path("missing"), records.owner, 64).is_err());
    let link = records.path("symlink");
    checked(symlink(&path, &link));
    assert!(read_owned(&link, records.owner, 64).is_err());
    checked(fs::remove_file(&link));
    checked(symlink(records.path("missing"), &link));
    assert!(read_owned(&link, records.owner, 64).is_err());
    let hard = records.path("hardlink");
    checked(fs::hard_link(&path, &hard));
    assert!(read_owned(&path, records.owner, 64).is_err());
    checked(fs::remove_file(&hard));
    for mode in [0o400, 0o644, 0o660, 0o1600, 0o4600] {
        checked(fs::set_permissions(&path, fs::Permissions::from_mode(mode)));
        assert!(read_owned(&path, records.owner, 64).is_err());
    }
    checked(fs::set_permissions(
        &path,
        fs::Permissions::from_mode(0o600),
    ));
    assert!(read_owned(&path, records.owner, 64).is_ok());
    let fifo = records.path("fifo");
    checked(nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    ));
    assert!(read_owned(&fifo, records.owner, 64).is_err());
}

#[test]
fn truncated_owned_intent_stays_invalid_after_a_successful_bounded_file_read() {
    let records = Records::new();
    let path = records.path("intent");
    let input = PublicIntent::new(0);
    let frame = checked(input.encode(0));
    checked(write_new(&path, &frame));
    let initial = checked(read_owned(&path, records.owner, frame.len()));
    assert!(decode_intent(&initial, 0).is_ok());
    let file = checked(fs::OpenOptions::new().write(true).open(&path));
    checked(file.set_len(u64::try_from(frame.len() - 1).unwrap()));
    drop(file);
    let truncated = checked(read_owned(&path, records.owner, frame.len()));
    assert_eq!(truncated.len(), frame.len() - 1);
    invalid_frame(&truncated, 0);
}

#[test]
fn exclusive_record_creation_refuses_invalid_bounds_without_creating_a_file() {
    let records = Records::new();
    let path = records.path("new-record");
    for size in [0, HEADER + CARRIER_BOUND + 1] {
        assert_eq!(
            write_new(&path, &vec![0xa2; size]),
            Err(ProofError::Invalid)
        );
        assert!(absent(&path));
    }
    let bytes = vec![0xa2; HEADER + CARRIER_BOUND];
    checked(write_new(&path, &bytes));
    let actual = checked(read_owned(&path, records.owner, bytes.len()));
    let exact = actual.as_slice() == bytes;
    assert!(exact, "maximum bounded record failed to roundtrip");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Poll,
    Kill,
    Wait,
}

#[derive(Clone, Copy)]
enum PollResult {
    Running,
    Exited(i32),
    Failed,
}

struct FakeProcess {
    events: Rc<RefCell<Vec<Event>>>,
    poll: PollResult,
    kill_fails: bool,
    wait_status: i32,
}

impl FakeProcess {
    fn new() -> Self {
        Self {
            events: Rc::new(RefCell::new(Vec::new())),
            poll: PollResult::Running,
            kill_fails: false,
            wait_status: 9,
        }
    }
}

impl CrashProcess for FakeProcess {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.events.borrow_mut().push(Event::Poll);
        match self.poll {
            PollResult::Running => Ok(None),
            PollResult::Exited(status) => Ok(Some(ExitStatus::from_raw(status))),
            PollResult::Failed => Err(io::Error::other("fixed fake-process poll failure")),
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        self.events.borrow_mut().push(Event::Kill);
        if self.kill_fails {
            Err(io::Error::other("fixed fake-process kill failure"))
        } else {
            Ok(())
        }
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        self.events.borrow_mut().push(Event::Wait);
        Ok(ExitStatus::from_raw(self.wait_status))
    }
}

fn expected_ready() -> [u8; 42] {
    checked(readiness(0, &[0xa7; HEADER + 1]))
}

#[tokio::test(flavor = "current_thread")]
async fn exact_ready_authorizes_one_kill_and_reap_without_drop_resignal() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    let process = FakeProcess::new();
    let events = Rc::clone(&process.events);
    let mut child = OwnedChild::new(process);
    assert_eq!(
        observe_and_kill(
            &mut child,
            &marker,
            &expected,
            records.owner,
            Duration::from_secs(1),
        )
        .await,
        Ok(())
    );
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    drop(child);
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
}

#[tokio::test(flavor = "current_thread")]
async fn exited_worker_is_never_signalled_even_with_an_exact_ready_record() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    for status in [0, 1 << 8, 9] {
        let mut process = FakeProcess::new();
        process.poll = PollResult::Exited(status);
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        assert_eq!(
            observe_and_kill(
                &mut child,
                &marker,
                &expected,
                records.owner,
                Duration::from_secs(1),
            )
            .await,
            Err(ProofError::EarlyExit)
        );
        assert_eq!(*events.borrow(), [Event::Poll]);
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn wrong_wait_signal_refuses_crash_evidence_without_drop_resignal() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    for status in [0, 1 << 8, 7, 15] {
        let mut process = FakeProcess::new();
        process.wait_status = status;
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        assert_eq!(
            observe_and_kill(
                &mut child,
                &marker,
                &expected,
                records.owner,
                Duration::from_secs(1),
            )
            .await,
            Err(ProofError::WrongSignal)
        );
        assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn failed_kill_never_waits_even_when_drop_retries_owned_child_cleanup() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    let mut process = FakeProcess::new();
    process.kill_fails = true;
    let events = Rc::clone(&process.events);
    let mut child = OwnedChild::new(process);
    assert_eq!(
        observe_and_kill(
            &mut child,
            &marker,
            &expected,
            records.owner,
            Duration::from_secs(1),
        )
        .await,
        Err(ProofError::Io)
    );
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill]);
    drop(child);
    assert_eq!(
        *events.borrow(),
        [Event::Poll, Event::Kill, Event::Poll, Event::Kill]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn zero_bound_times_out_before_phase_kill_then_drop_cleans_only_owned_child() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    let process = FakeProcess::new();
    let events = Rc::clone(&process.events);
    let mut child = OwnedChild::new(process);
    assert_eq!(
        observe_and_kill(
            &mut child,
            &marker,
            &expected,
            records.owner,
            Duration::ZERO,
        )
        .await,
        Err(ProofError::Timeout)
    );
    assert!(events.borrow().is_empty());
    drop(child);
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
}

#[derive(Clone, Copy)]
enum BadReady {
    Missing,
    WrongBytes,
    Truncated,
    Trailing,
    Oversized,
    Empty,
    WrongMode,
    Symlink,
    Hardlink,
    Fifo,
    WrongOwner,
}

fn bad_ready(records: &Records, fault: BadReady, expected: &[u8]) -> (PathBuf, u32) {
    let marker = records.path("ready");
    let owner = records.owner;
    match fault {
        BadReady::Missing => {}
        BadReady::WrongBytes => checked(write_new(&marker, &[0xa8; 42])),
        BadReady::Truncated => checked(write_new(&marker, &expected[..expected.len() - 1])),
        BadReady::Trailing => {
            let mut bytes = expected.to_vec();
            bytes.push(0);
            checked(write_new(&marker, &bytes));
        }
        BadReady::Oversized => checked(write_new(&marker, &[0xa8; 65])),
        BadReady::Empty => {
            checked(write_new(&marker, expected));
            let file = checked(fs::OpenOptions::new().write(true).open(&marker));
            checked(file.set_len(0));
        }
        BadReady::WrongMode => {
            checked(write_new(&marker, expected));
            checked(fs::set_permissions(
                &marker,
                fs::Permissions::from_mode(0o644),
            ));
        }
        BadReady::Symlink => {
            let original = records.path("original");
            checked(write_new(&original, expected));
            checked(symlink(&original, &marker));
        }
        BadReady::Hardlink => {
            checked(write_new(&marker, expected));
            checked(fs::hard_link(&marker, records.path("hardlink")));
        }
        BadReady::Fifo => checked(nix::unistd::mkfifo(
            &marker,
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )),
        BadReady::WrongOwner => {
            checked(write_new(&marker, expected));
            return (marker, owner.wrapping_add(1));
        }
    }
    (marker, owner)
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_records_never_authorize_a_phase_kill_before_timeout_cleanup() {
    let expected = expected_ready();
    for fault in [
        BadReady::Missing,
        BadReady::WrongBytes,
        BadReady::Truncated,
        BadReady::Trailing,
        BadReady::Oversized,
        BadReady::Empty,
        BadReady::WrongMode,
        BadReady::Symlink,
        BadReady::Hardlink,
        BadReady::Fifo,
        BadReady::WrongOwner,
    ] {
        let records = Records::new();
        let (marker, owner) = bad_ready(&records, fault, &expected);
        let process = FakeProcess::new();
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        assert_eq!(
            observe_and_kill(
                &mut child,
                &marker,
                &expected,
                owner,
                Duration::from_millis(100),
            )
            .await,
            Err(ProofError::Timeout)
        );
        assert!(!events.borrow().is_empty(), "record was never polled");
        assert!(events.borrow().iter().all(|event| *event == Event::Poll));
        drop(child);
        let final_events = events.borrow();
        assert_eq!(
            final_events
                .iter()
                .filter(|event| **event == Event::Kill)
                .count(),
            1
        );
        assert_eq!(
            final_events
                .iter()
                .filter(|event| **event == Event::Wait)
                .count(),
            1
        );
        assert!(final_events.ends_with(&[Event::Poll, Event::Kill, Event::Wait]));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_expected_record_refuses_before_polling_or_phase_kill() {
    let records = Records::new();
    let marker = records.path("ready");
    checked(write_new(&marker, &expected_ready()));
    for size in [0, 65] {
        let process = FakeProcess::new();
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        assert_eq!(
            observe_and_kill(
                &mut child,
                &marker,
                &vec![0xa9; size],
                records.owner,
                Duration::from_secs(1),
            )
            .await,
            Err(ProofError::Invalid)
        );
        assert!(events.borrow().is_empty());
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn poll_error_refuses_phase_authorization_and_preserves_owned_cleanup() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    let mut process = FakeProcess::new();
    process.poll = PollResult::Failed;
    let events = Rc::clone(&process.events);
    let mut child = OwnedChild::new(process);
    assert_eq!(
        observe_and_kill(
            &mut child,
            &marker,
            &expected,
            records.owner,
            Duration::from_secs(1),
        )
        .await,
        Err(ProofError::Io)
    );
    assert_eq!(*events.borrow(), [Event::Poll]);
    drop(child);
    assert_eq!(
        *events.borrow(),
        [Event::Poll, Event::Poll, Event::Kill, Event::Wait]
    );
}
