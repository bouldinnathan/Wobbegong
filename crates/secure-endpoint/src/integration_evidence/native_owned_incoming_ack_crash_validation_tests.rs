//! Socket-free ACK crash-proof validation, not native execution or real killing.
//! Only public fixture inputs and owned-child mocks are exercised here.

use super::super::super::crash_tests::CrashProcess;
use super::*;
use ed25519_dalek::Signer;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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

struct PublicInput {
    claim: OpaqueStateHandle,
    invite: ContactInvite,
    route: RecipientRoute,
}

impl PublicInput {
    fn new(index: usize) -> Self {
        let owner = portable_owner();
        let manifest = owner.manifest().unwrap();
        let device = owner.local_device().unwrap();
        let case = checked(scenario(index));
        Self {
            claim: checked(OpaqueStateHandle::from_opaque_bytes([0x91; 32])),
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
                OpaqueRouteHandle::from_bytes(incoming_route_bytes(case.sender_id)),
                Lane::Standard,
                checked(ExpiryBucket::new(900)),
            )),
        }
    }

    fn encode(&self, index: usize) -> Result<Zeroizing<Vec<u8>>, ProofError> {
        encode_intent(index, self.claim, &self.invite, &self.route)
    }
}

fn invalid_frame(bytes: &[u8], index: usize) {
    assert_eq!(decode_intent(bytes, index).err(), Some(ProofError::Invalid));
}

#[test]
fn every_original_byte_id_preserves_exact_custody_handle_and_route() {
    for id in 0..=u8::MAX {
        let mut expected = [0xa6; 32];
        let prefix = b"native-incoming-v1";
        expected[..prefix.len()].copy_from_slice(prefix);
        expected[31] = id;
        let same_handle = incoming_handle_bytes(u16::from(id)) == expected;
        assert!(same_handle, "widening changed an original custody handle");
        let same_route = incoming_route_bytes(u16::from(id)) == [id; 32];
        assert!(
            same_route,
            "widening changed an original repeated-byte route"
        );
    }
}

#[test]
fn widened_custody_and_route_mappings_are_injective_over_the_entire_u16_domain() {
    let mut handles = BTreeSet::new();
    let mut routes = BTreeSet::new();
    for id in 0..=u16::MAX {
        assert!(
            handles.insert(incoming_handle_bytes(id)),
            "custody ID collision"
        );
        assert!(
            routes.insert(incoming_route_bytes(id)),
            "route ID collision"
        );
    }
    assert_eq!(handles.len(), 65_536);
    assert_eq!(routes.len(), 65_536);
}

#[test]
fn ack_matrix_has_sixteen_exact_cases_and_forty_eight_new_disjoint_ids() {
    let points = [
        Point::IncomingAckBegun,
        Point::IncomingAckPrepared,
        Point::IncomingAckCommitResolved,
        Point::IncomingAckChecked,
    ];
    let old_handles: BTreeSet<_> = (0..=u8::MAX)
        .map(|id| incoming_handle_bytes(u16::from(id)))
        .collect();
    let old_routes: BTreeSet<_> = (0..=u8::MAX)
        .map(|id| incoming_route_bytes(u16::from(id)))
        .collect();
    let mut ids = BTreeSet::new();
    let mut counts = [[0_usize; 2]; 2];
    for index in 0..16 {
        assert_eq!(parse_index(&index.to_string()), Ok(index));
        let case = checked(scenario(index));
        let id = u16::try_from(256 + 3 * index).unwrap();
        let owner = usize::from(index >= 8);
        let mode = (index / 4) % 2;
        assert_eq!(case.id, id);
        assert_eq!(case.receiver_id, id + u16::from(index >= 8));
        assert_eq!(case.sender_id, id + 2);
        assert_eq!(case.point, points[index % 4]);
        let correct_kind = matches!((owner, case.kind), (0, Kind::First) | (1, Kind::Recovered));
        let correct_mode = matches!(
            (mode, case.mode),
            (0, QueueMode::New) | (1, QueueMode::Retained)
        );
        assert!(
            correct_kind && correct_mode,
            "ACK crash owner or mode changed"
        );
        counts[owner][mode] += 1;
        for offset in 0..3 {
            let allocated = id.checked_add(offset).unwrap();
            assert!((256..=303).contains(&allocated));
            assert!(ids.insert(allocated));
            assert!(!old_handles.contains(&incoming_handle_bytes(allocated)));
            assert!(!old_routes.contains(&incoming_route_bytes(allocated)));
        }
    }
    assert_eq!(counts, [[4; 2]; 2]);
    assert_eq!(ids.len(), 48);
    for index in [16, 17, 255, usize::MAX] {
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
        "16",
        "255",
        "9999999999999999999999999999999",
    ] {
        assert_eq!(parse_index(index), Err(ProofError::Invalid));
    }
}

#[test]
fn genuine_ack_input_roundtrips_all_cases_with_only_the_fixed_public_fields() {
    for index in 0..16 {
        let input = PublicInput::new(index);
        let frame = checked(input.encode(index));
        assert_eq!(frame.len(), 201);
        assert_eq!(INPUT_BYTES, 201);
        let layout = &frame[..8] == b"WBGACR01"
            && frame[8] == u8::try_from(index).unwrap()
            && frame[9..41] == input.claim.as_bytes()
            && frame[41..73] == input.invite.identity_root().to_bytes()
            && frame[73..105] == input.route.recipient_device().to_bytes()
            && frame[105..169] == input.invite.signature()
            && frame[169..201] == input.route.recipient_prekey();
        assert!(layout, "ACK crash public frame layout changed");
        let decoded = checked(decode_intent(&frame, index));
        assert_eq!(decoded.incoming, input.claim);
        let root = input.invite.identity_root();
        let peer = checked(verify_contact(root, root.safety_code(), &input.invite));
        assert!(decoded.peer == peer, "ACK crash peer proof changed");
        let same_route = decoded.route == input.route;
        assert!(same_route, "ACK crash return route changed");
        let _request = decoded.request();
    }
}

#[test]
fn ack_input_and_readiness_refuse_every_prefix_trailing_bytes_and_wrong_index() {
    let input = PublicInput::new(0);
    let frame = checked(input.encode(0));
    for size in 0..frame.len() {
        invalid_frame(&frame[..size], 0);
        assert_eq!(readiness(0, &frame[..size]), Err(ProofError::Invalid));
    }
    for extra in [1, 201, 1024] {
        let mut extended = frame.to_vec();
        extended.resize(frame.len() + extra, 0);
        invalid_frame(&extended, 0);
        assert_eq!(readiness(0, &extended), Err(ProofError::Invalid));
    }
    for index in [1, 15, 16, usize::MAX] {
        invalid_frame(&frame, index);
        assert_eq!(readiness(index, &frame), Err(ProofError::Invalid));
    }
    assert_eq!(input.encode(16).err(), Some(ProofError::Invalid));
    for offset in 0..9 {
        let mut changed = frame.to_vec();
        changed[offset] ^= 1;
        invalid_frame(&changed, 0);
        assert_eq!(readiness(0, &changed), Err(ProofError::Invalid));
    }
}

#[test]
fn ack_input_refuses_invalid_proof_and_zero_required_fields() {
    let input = PublicInput::new(0);
    let frame = checked(input.encode(0));
    for range in [9..41, 41..73, 73..105, 105..169, 169..201] {
        let mut changed = frame.to_vec();
        changed[range].fill(0);
        invalid_frame(&changed, 0);
    }
    for offset in [41, 72, 105, 168] {
        let mut changed = frame.to_vec();
        changed[offset] ^= 1;
        invalid_frame(&changed, 0);
    }
    let other = PublicInput::new(0);
    let mut changed = frame.to_vec();
    changed[41..73].copy_from_slice(&other.invite.identity_root().to_bytes());
    invalid_frame(&changed, 0);
}

#[test]
fn changed_nonzero_context_is_parsed_but_changes_readiness_not_endpoint_authority() {
    let input = PublicInput::new(0);
    let alternative = PublicInput::new(0);
    let frame = checked(input.encode(0));
    let original_ready = checked(readiness(0, &frame));
    let replacements = [
        (9..41, [0x92; 32]),
        (73..105, alternative.route.recipient_device().to_bytes()),
        (169..201, alternative.route.recipient_prekey()),
    ];
    for (range, replacement) in replacements {
        let mut changed = frame.to_vec();
        let differs = changed[range.clone()] != replacement;
        assert!(differs, "alternative public fixture context did not differ");
        changed[range].copy_from_slice(&replacement);
        // The frame parser has no repository/pinned history. These nonzero
        // values are authenticated against the actual incoming receipt later.
        let _parsed = checked(decode_intent(&changed, 0));
        let differs = checked(readiness(0, &changed)) != original_ready;
        assert!(differs, "ACK readiness did not bind changed public context");
    }
}

#[test]
fn encoder_refuses_changed_fixed_route_context_and_genuine_nonfixed_invite_material() {
    let mut input = PublicInput::new(0);
    let original = input.route.clone();
    for fault in 0..5 {
        input.route = original.clone();
        match fault {
            0 => input.route.route_epoch = 2,
            1 => input.route.direction = RouteDirection::Inbound,
            2 => input.route.expiry = checked(ExpiryBucket::new(901)),
            3 => input.route.route_handle = OpaqueRouteHandle::from_bytes([1; 32]),
            4 => {
                input.route.route_handle = OpaqueRouteHandle::from_bytes(incoming_route_bytes(256));
            }
            _ => unreachable!(),
        }
        assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    }
    input.route = original;
    let owner = portable_owner();
    for material in [vec![0x72; 16], vec![0x71; 17]] {
        input.invite = invite_for(&owner, material);
        assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    }
}

#[test]
fn ack_readiness_binds_full_frame_case_and_phase_but_is_not_signature_authentication() {
    let mut records = BTreeSet::new();
    for index in 0..16 {
        let input = PublicInput::new(index);
        let frame = checked(input.encode(index));
        let record = checked(readiness(index, &frame));
        let digest: [u8; 32] = Sha256::digest(&frame).into();
        let exact = &record[..8] == b"WBGACK01"
            && record[8] == u8::try_from(index).unwrap()
            && record[9] == u8::try_from(index % 4).unwrap()
            && record[10..] == digest;
        assert!(exact, "ACK readiness layout or full-frame digest changed");
        assert!(records.insert(record));
        let mut invalid = frame.to_vec();
        invalid[105] ^= 1;
        invalid_frame(&invalid, index);
        let changed = checked(readiness(index, &invalid)) != record;
        assert!(changed, "readiness did not bind an invalid-signature frame");
    }
    assert_eq!(records.len(), 16);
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
            "wobbegong-ack-proof-{}-{stamp}-{index}",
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
        // Only disposable entries in this freshly created single-level root.
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = fs::remove_dir(&self.root);
    }
}

#[test]
fn public_intent_files_are_exact_exclusive_private_and_bounded() {
    let records = Records::new();
    let path = records.path("public-intent");
    let frame = checked(PublicInput::new(0).encode(0));
    checked(write_new(&path, &frame));
    let bytes = checked(read_owned(&path, records.owner, 201));
    let same = bytes == frame;
    assert!(same, "owned ACK intent bytes changed");
    assert!(decode_intent(&bytes, 0).is_ok());
    assert!(write_new(&path, &[1; 201]).is_err());
    let same = checked(read_owned(&path, records.owner, 201)) == frame;
    assert!(same, "exclusive write replaced an ACK intent");
    for limit in [0, 200, usize::MAX] {
        assert!(read_owned(&path, records.owner, limit).is_err());
    }
    assert!(read_owned(&path, records.owner.wrapping_add(1), 201).is_err());
    assert!(read_owned(&records.root, records.owner, 201).is_err());
    assert!(read_owned(&records.path("missing"), records.owner, 201).is_err());
    let link = records.path("symlink");
    checked(symlink(&path, &link));
    assert!(read_owned(&link, records.owner, 201).is_err());
    let hard = records.path("hardlink");
    checked(fs::hard_link(&path, &hard));
    assert!(read_owned(&path, records.owner, 201).is_err());
    checked(fs::remove_file(&hard));
    for mode in [0o400, 0o644, 0o1600, 0o4600] {
        checked(fs::set_permissions(&path, fs::Permissions::from_mode(mode)));
        assert!(read_owned(&path, records.owner, 201).is_err());
    }
    checked(fs::set_permissions(
        &path,
        fs::Permissions::from_mode(0o600),
    ));
    assert!(read_owned(&path, records.owner, 201).is_ok());
    let fifo = records.path("fifo");
    checked(nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    ));
    assert!(read_owned(&fifo, records.owner, 201).is_err());
}

#[test]
fn truncated_public_intent_remains_invalid_after_read_and_empty_creation_is_refused() {
    let records = Records::new();
    let path = records.path("public-intent");
    assert_eq!(write_new(&path, &[]), Err(ProofError::Invalid));
    assert!(absent(&path));
    let frame = checked(PublicInput::new(0).encode(0));
    checked(write_new(&path, &frame));
    let file = checked(OpenOptions::new().write(true).open(&path));
    checked(file.set_len(200));
    drop(file);
    let truncated = checked(read_owned(&path, records.owner, 201));
    assert_eq!(truncated.len(), 200);
    invalid_frame(&truncated, 0);
    assert_eq!(readiness(0, &truncated), Err(ProofError::Invalid));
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
            PollResult::Failed => Err(io::Error::other("fixed ACK mock poll failure")),
        }
    }
    fn kill(&mut self) -> io::Result<()> {
        self.events.borrow_mut().push(Event::Kill);
        if self.kill_fails {
            Err(io::Error::other("fixed ACK mock kill failure"))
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
    let frame = checked(PublicInput::new(0).encode(0));
    checked(readiness(0, &frame))
}

#[tokio::test(flavor = "current_thread")]
async fn exact_ack_ready_authorizes_one_kill_and_reap_without_drop_resignal() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    let process = FakeProcess::new();
    let events = Rc::clone(&process.events);
    let mut child = OwnedChild::new(process);
    assert!(!child.is_reaped());
    assert_eq!(
        observe_and_kill(
            &mut child,
            &marker,
            &expected,
            records.owner,
            Duration::from_secs(1)
        )
        .await,
        Ok(())
    );
    assert!(child.is_reaped());
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    drop(child);
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
}

#[tokio::test(flavor = "current_thread")]
async fn exited_ack_worker_is_never_signalled_even_with_exact_readiness() {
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
                Duration::from_secs(1)
            )
            .await,
            Err(ProofError::EarlyExit)
        );
        assert!(child.is_reaped());
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn ack_wait_requires_sigkill_and_never_resignals_a_reaped_worker() {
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
                Duration::from_secs(1)
            )
            .await,
            Err(ProofError::WrongSignal)
        );
        assert!(child.is_reaped());
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn persistent_ack_kill_failure_never_performs_a_blocking_wait() {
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
            Duration::from_secs(1)
        )
        .await,
        Err(ProofError::Io)
    );
    assert!(!child.is_reaped());
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill]);
    drop(child);
    assert_eq!(
        *events.borrow(),
        [Event::Poll, Event::Kill, Event::Poll, Event::Kill]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn zero_ack_observation_bound_times_out_then_drop_cleans_owned_child_only() {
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
            Duration::ZERO
        )
        .await,
        Err(ProofError::Timeout)
    );
    assert!(events.borrow().is_empty());
    drop(child);
    assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
}

fn bad_ready(records: &Records, fault: u8, expected: &[u8]) -> (PathBuf, u32) {
    let path = records.path("ready");
    match fault {
        0 => {}
        1 => checked(write_new(&path, &[0xa8; 42])),
        2 => checked(write_new(&path, &expected[..41])),
        3 => {
            let mut bytes = expected.to_vec();
            bytes.push(0);
            checked(write_new(&path, &bytes));
        }
        4 => checked(write_new(&path, &[0xa8; 65])),
        5 => {
            checked(write_new(&path, expected));
            checked(checked(OpenOptions::new().write(true).open(&path)).set_len(0));
        }
        6 => {
            checked(write_new(&path, expected));
            checked(fs::set_permissions(
                &path,
                fs::Permissions::from_mode(0o644),
            ));
        }
        7 => {
            let original = records.path("original");
            checked(write_new(&original, expected));
            checked(symlink(&original, &path));
        }
        8 => {
            checked(write_new(&path, expected));
            checked(fs::hard_link(&path, records.path("alias")));
        }
        9 => checked(nix::unistd::mkfifo(
            &path,
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )),
        10 => {
            checked(write_new(&path, expected));
            return (path, records.owner.wrapping_add(1));
        }
        _ => unreachable!(),
    }
    (path, records.owner)
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_ack_records_never_authorize_phase_kill_before_timeout_cleanup() {
    let expected = expected_ready();
    for fault in 0..11 {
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
                Duration::from_millis(100)
            )
            .await,
            Err(ProofError::Timeout)
        );
        assert!(!events.borrow().is_empty(), "ACK readiness was not polled");
        assert!(events.borrow().iter().all(|event| *event == Event::Poll));
        drop(child);
        let events = events.borrow();
        assert_eq!(
            events.iter().filter(|event| **event == Event::Kill).count(),
            1
        );
        assert_eq!(
            events.iter().filter(|event| **event == Event::Wait).count(),
            1
        );
        assert!(events.ends_with(&[Event::Poll, Event::Kill, Event::Wait]));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_ack_expected_record_refuses_before_polling_or_phase_kill() {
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
                Duration::from_secs(1)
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
async fn ack_poll_failure_refuses_phase_authorization_and_preserves_cleanup() {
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
            Duration::from_secs(1)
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
