//! Socket-free received-ACK crash-input and owned-child validation only.
//! Carrier samples are synthetic opaque bytes; no native service or real kill.

use super::super::super::super::crash_tests::CrashProcess;
use super::*;
use ed25519_dalek::Signer;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::ExitStatusExt;
use std::process::ExitStatus;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const EXPECTED_HEADER: usize = 237;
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

struct PublicInput {
    sender: DeviceId,
    invite: ContactInvite,
    route: RecipientRoute,
    operation: DurableOperationId,
    carrier: Vec<u8>,
}

impl PublicInput {
    fn new(index: usize) -> Self {
        let sender = portable_owner();
        let receiver = portable_owner();
        let device = receiver.local_device().unwrap();
        let case = checked(scenario(index));
        Self {
            sender: sender.local_device().unwrap(),
            invite: invite_for(&sender, vec![0x71; 16]),
            route: checked(RecipientRoute::from_parts(
                device,
                receiver
                    .manifest()
                    .unwrap()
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
            operation: checked(DurableOperationId::from_opaque_bytes([0x91; 32])),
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
    assert_eq!(readiness(index, bytes), Err(ProofError::Invalid));
}

#[test]
fn received_ack_matrix_has_sixteen_cases_and_forty_eight_disjoint_ids() {
    assert_eq!(CASES, 16);
    assert_eq!(HEADER, EXPECTED_HEADER);
    assert_eq!(MAX_CARRIER, CARRIER_BOUND);
    assert_eq!(MAX_INPUT, 65_773);
    let points = [
        Point::ReceivedAckBegun,
        Point::ReceivedAckPrepared,
        Point::ReceivedAckCommitResolved,
        Point::ReceivedAckChecked,
    ];
    let mut ids = BTreeSet::new();
    let mut counts = [[0_usize; 2]; 2];
    for index in 0..16 {
        let case = checked(scenario(index));
        let id = u16::try_from(386 + 3 * index).unwrap();
        assert_eq!(parse_index(&index.to_string()), Ok(index));
        assert_eq!(case.id, id);
        assert_eq!(case.receiver_id, id + u16::from(index >= 8));
        assert_eq!(case.sender_id, id + 2);
        assert_eq!(case.point, points[index % 4]);
        let owner = usize::from(index >= 8);
        let mode = (index / 4) % 2;
        let kind = matches!((owner, case.kind), (0, Kind::First) | (1, Kind::Recovered));
        let mode_matches = matches!(
            (mode, case.mode),
            (0, QueueMode::New) | (1, QueueMode::Retained)
        );
        assert!(kind && mode_matches, "received ACK crash matrix changed");
        counts[owner][mode] += 1;
        for offset in 0..3 {
            assert!(ids.insert(id.checked_add(offset).unwrap()));
        }
    }
    assert_eq!(counts, [[4; 2]; 2]);
    assert_eq!(ids, (386_u16..=433).collect::<BTreeSet<_>>());
    let old_handles: BTreeSet<_> = (0..=385).map(incoming_handle_bytes).collect();
    let old_routes: BTreeSet<_> = (0..=385).map(incoming_route_bytes).collect();
    let new_handles: BTreeSet<_> = ids.iter().copied().map(incoming_handle_bytes).collect();
    let new_routes: BTreeSet<_> = ids.iter().copied().map(incoming_route_bytes).collect();
    assert_eq!(new_handles.len(), 48);
    assert_eq!(new_routes.len(), 48);
    assert!(old_handles.is_disjoint(&new_handles));
    assert!(old_routes.is_disjoint(&new_routes));
}

#[test]
fn received_ack_indices_require_canonical_bounded_decimal() {
    for index in [16, 17, 255, usize::MAX] {
        assert_eq!(scenario(index).err(), Some(ProofError::Invalid));
    }
    for raw in [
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
        "9999999999999999999999999999999999999999",
    ] {
        assert_eq!(parse_index(raw), Err(ProofError::Invalid));
    }
}

#[test]
fn received_ack_public_context_and_opaque_carrier_have_the_exact_layout() {
    for index in 0..16 {
        let input = PublicInput::new(index);
        let frame = checked(input.encode(index));
        let layout = frame.len() == EXPECTED_HEADER + input.carrier.len()
            && &frame[..8] == b"WBGRCR01"
            && frame[8] == u8::try_from(index).unwrap()
            && frame[9..41] == input.invite.identity_root().to_bytes()
            && frame[41..73] == input.sender.to_bytes()
            && frame[73..137] == input.invite.signature()
            && frame[137..169] == input.route.recipient_prekey()
            && frame[169..201] == input.route.recipient_device().to_bytes()
            && frame[201..233] == input.operation.as_bytes()
            && frame[233..237] == 32_u32.to_be_bytes()
            && frame[237..] == input.carrier;
        assert!(layout, "received ACK crash input layout changed");
        let decoded = checked(decode_intent(&frame, index));
        assert_eq!(decoded.peer.identity_root(), input.invite.identity_root());
        assert_eq!(decoded.sender, input.sender);
        assert_eq!(decoded.operation, input.operation);
        let route = decoded.route.recipient_device() == input.route.recipient_device()
            && decoded.route.recipient_prekey() == input.route.recipient_prekey()
            && decoded.route.route_handle() == input.route.route_handle();
        assert!(route, "received ACK crash input changed its held route");
        assert_eq!(decoded.route.route_epoch(), 1);
        assert_eq!(decoded.route.direction(), RouteDirection::Outbound);
        assert_eq!(decoded.route.lane(), Lane::Standard);
        assert_eq!(decoded.route.expiry(), checked(ExpiryBucket::new(900)));
        let carrier = decoded.carrier.as_slice() == input.carrier;
        assert!(carrier, "received ACK crash input changed sealed bytes");
        let _request = decoded.request();
        let ready = checked(readiness(index, &frame));
        let digest: [u8; 32] = Sha256::digest(frame.as_slice()).into();
        let bound = &ready[..8] == b"WBGRCK01"
            && ready[8] == u8::try_from(index).unwrap()
            && ready[9] == u8::try_from(index % 4).unwrap()
            && ready[10..] == digest;
        assert!(bound, "received ACK crash readiness binding changed");
        let repeat = ready == checked(readiness(index, &frame));
        assert!(repeat, "received ACK crash readiness is not deterministic");
    }
}

#[test]
fn received_ack_decode_and_readiness_refuse_every_prefix_trailing_byte_and_length_error() {
    let input = PublicInput::new(0);
    let frame = checked(input.encode(0));
    for length in 0..frame.len() {
        invalid_frame(&frame[..length], 0);
    }
    let mut trailing = frame.to_vec();
    trailing.push(0);
    invalid_frame(&trailing, 0);
    for length in [0_u32, 1, 31, 33, 65_536, 65_537, u32::MAX] {
        let mut changed = frame.to_vec();
        changed[233..237].copy_from_slice(&length.to_be_bytes());
        invalid_frame(&changed, 0);
    }
    for index in [1, 15, 16, usize::MAX] {
        invalid_frame(&frame, index);
    }
}

#[test]
fn received_ack_readiness_requires_the_full_signed_proof_and_nonzero_fields() {
    let frame = checked(PublicInput::new(0).encode(0));
    for offset in [0, 7, 8, 9, 73, 136] {
        let mut changed = frame.to_vec();
        changed[offset] ^= 1;
        invalid_frame(&changed, 0);
    }
    for range in [9..41, 41..73, 73..137, 137..169, 169..201, 201..233] {
        let mut changed = frame.to_vec();
        changed[range].fill(0);
        invalid_frame(&changed, 0);
    }
    for old_magic in [b"WBGICR01", b"WBGACR01"] {
        let mut changed = frame.to_vec();
        changed[..8].copy_from_slice(old_magic);
        invalid_frame(&changed, 0);
    }
    let other = PublicInput::new(0);
    let mut changed = frame.to_vec();
    changed[73..137].copy_from_slice(&other.invite.signature());
    invalid_frame(&changed, 0);
    changed[9..41].copy_from_slice(&other.invite.identity_root().to_bytes());
    let decoded = checked(decode_intent(&changed, 0));
    assert_eq!(decoded.peer.identity_root(), other.invite.identity_root());
    // A different genuine root proof changes public expected context. Only the
    // endpoint can check it against the retained event/session being applied.
    let changed_ready = checked(readiness(0, &changed)) != checked(readiness(0, &frame));
    assert!(changed_ready, "substituted genuine peer was not bound");
}

#[test]
fn changed_nonzero_context_and_carrier_are_not_mistaken_for_endpoint_authentication() {
    let frame = checked(PublicInput::new(0).encode(0));
    let ready = checked(readiness(0, &frame));
    let other = PublicInput::new(0);
    for fault in 0..5 {
        let mut changed = frame.to_vec();
        match fault {
            0 => changed[41..73].copy_from_slice(&other.sender.to_bytes()),
            1 => changed[137..169].copy_from_slice(&other.route.recipient_prekey()),
            2 => changed[169..201].copy_from_slice(&other.route.recipient_device().to_bytes()),
            3 => changed[201..233].copy_from_slice(&[0x92; 32]),
            _ => changed[237] ^= 1,
        }
        let decoded = checked(decode_intent(&changed, 0));
        let _request = decoded.request();
        let different = ready != checked(readiness(0, &changed));
        assert!(
            different,
            "received ACK readiness omitted a public input field"
        );
    }
}

#[test]
fn received_ack_encoder_enforces_carrier_bounds_and_fixed_route_context() {
    let mut input = PublicInput::new(0);
    for size in [1, CARRIER_BOUND] {
        input.carrier = vec![0xa3; size];
        let frame = checked(input.encode(0));
        assert_eq!(frame.len(), EXPECTED_HEADER + size);
        assert_eq!(checked(decode_intent(&frame, 0)).carrier.len(), size);
        assert!(readiness(0, &frame).is_ok());
        if size == CARRIER_BOUND {
            let mut oversized = frame.to_vec();
            oversized.push(0);
            invalid_frame(&oversized, 0);
        }
    }
    for size in [0, CARRIER_BOUND + 1] {
        input.carrier = vec![0xa3; size];
        assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    }
    input.carrier = vec![0xa3; 32];
    assert_eq!(input.encode(16).err(), Some(ProofError::Invalid));
    let original = input.route.clone();
    for fault in 0..4 {
        input.route = original.clone();
        match fault {
            0 => input.route.route_epoch = 2,
            1 => input.route.direction = RouteDirection::Inbound,
            2 => input.route.expiry = checked(ExpiryBucket::new(901)),
            _ => {
                input.route.route_handle = OpaqueRouteHandle::from_bytes(incoming_route_bytes(
                    checked(scenario(0)).sender_id,
                ));
            }
        }
        assert_eq!(input.encode(0).err(), Some(ProofError::Invalid));
    }
    input.route = original;
    assert!(input.encode(0).is_ok());
}

#[test]
fn received_ack_encoder_refuses_other_genuinely_signed_invite_material() {
    let owner = portable_owner();
    let mut input = PublicInput::new(0);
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

struct Records {
    root: PathBuf,
    owner: u32,
}

impl Records {
    fn new() -> Self {
        let stamp = checked(SystemTime::now().duration_since(UNIX_EPOCH)).as_nanos();
        let index = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "wobbegong-received-ack-proof-{}-{stamp}-{index}",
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
        // Only disposable entries in this newly created single-level directory.
        if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let _ = fs::remove_file(entry.path());
            }
        }
        let _ = fs::remove_dir(&self.root);
    }
}

#[test]
fn sealed_intent_files_require_exact_private_exclusive_bounded_nonlinked_storage() {
    let records = Records::new();
    let path = records.path("sealed-intent");
    let frame = checked(PublicInput::new(0).encode(0));
    checked(write_new(&path, &frame));
    let bytes = checked(read_owned(&path, records.owner, MAX_INPUT));
    let exact = bytes == frame;
    assert!(exact, "received ACK sealed intent changed on disk");
    assert!(readiness(0, &bytes).is_ok());
    assert!(write_new(&path, &[0x91; 32]).is_err());
    let unchanged = checked(read_owned(&path, records.owner, MAX_INPUT)) == frame;
    assert!(unchanged, "exclusive write replaced received ACK intent");
    for limit in [0, frame.len() - 1, MAX_INPUT + 1, usize::MAX] {
        assert!(read_owned(&path, records.owner, limit).is_err());
    }
    assert!(read_owned(&path, records.owner.wrapping_add(1), MAX_INPUT).is_err());
    assert!(read_owned(&records.root, records.owner, MAX_INPUT).is_err());
    assert!(read_owned(&records.path("missing"), records.owner, MAX_INPUT).is_err());
    let link = records.path("symlink");
    checked(symlink(&path, &link));
    assert!(read_owned(&link, records.owner, MAX_INPUT).is_err());
    assert!(write_new(&link, &[1]).is_err());
    let dangling = records.path("dangling");
    checked(symlink(records.path("absent-target"), &dangling));
    assert!(read_owned(&dangling, records.owner, MAX_INPUT).is_err());
    assert!(write_new(&dangling, &[1]).is_err());
    assert!(!absent(&dangling));
    let hard = records.path("hardlink");
    checked(fs::hard_link(&path, &hard));
    assert!(read_owned(&path, records.owner, MAX_INPUT).is_err());
    checked(fs::remove_file(&hard));
    for mode in [0o400, 0o644, 0o1600, 0o4600] {
        checked(fs::set_permissions(&path, fs::Permissions::from_mode(mode)));
        assert!(read_owned(&path, records.owner, MAX_INPUT).is_err());
    }
    checked(fs::set_permissions(
        &path,
        fs::Permissions::from_mode(0o600),
    ));
    assert!(read_owned(&path, records.owner, MAX_INPUT).is_ok());
    let fifo = records.path("fifo");
    checked(nix::unistd::mkfifo(
        &fifo,
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    ));
    assert!(read_owned(&fifo, records.owner, MAX_INPUT).is_err());
    assert!(write_new(&fifo, &[1]).is_err());
}

#[test]
fn read_truncation_and_oversize_never_become_valid_received_ack_readiness() {
    let records = Records::new();
    let path = records.path("sealed-intent");
    for bytes in [&[][..], &vec![0xa3; MAX_INPUT + 1]] {
        assert_eq!(write_new(&path, bytes), Err(ProofError::Invalid));
        assert!(absent(&path));
    }
    let frame = checked(PublicInput::new(0).encode(0));
    checked(write_new(&path, &frame));
    let file = checked(OpenOptions::new().write(true).open(&path));
    checked(file.set_len(u64::try_from(frame.len() - 1).unwrap()));
    drop(file);
    let truncated = checked(read_owned(&path, records.owner, MAX_INPUT));
    invalid_frame(&truncated, 0);
    let file = checked(OpenOptions::new().write(true).open(&path));
    checked(file.set_len(u64::try_from(MAX_INPUT + 1).unwrap()));
    drop(file);
    assert!(read_owned(&path, records.owner, MAX_INPUT).is_err());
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
            PollResult::Failed => Err(io::Error::other("fixed received ACK mock poll failure")),
        }
    }

    fn kill(&mut self) -> io::Result<()> {
        self.events.borrow_mut().push(Event::Kill);
        if self.kill_fails {
            Err(io::Error::other("fixed received ACK mock kill failure"))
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
    checked(readiness(0, &checked(PublicInput::new(0).encode(0))))
}

#[tokio::test(flavor = "current_thread")]
async fn exact_received_ack_readiness_requires_sigkill_reaping_and_no_second_signal() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    for status in [9, 0, 1 << 8, 7, 15] {
        let mut process = FakeProcess::new();
        process.wait_status = status;
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        let result = observe_and_kill(
            &mut child,
            &marker,
            &expected,
            records.owner,
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(
            result,
            if status == 9 {
                Ok(())
            } else {
                Err(ProofError::WrongSignal)
            }
        );
        assert!(child.is_reaped());
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn exited_received_ack_child_is_never_signalled_despite_exact_ready_record() {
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
async fn failed_received_ack_kill_never_waits_and_poll_error_has_only_cleanup_authority() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    for poll_fails in [false, true] {
        let mut process = FakeProcess::new();
        process.kill_fails = !poll_fails;
        if poll_fails {
            process.poll = PollResult::Failed;
        }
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
        if poll_fails {
            assert_eq!(*events.borrow(), [Event::Poll]);
        } else {
            assert_eq!(*events.borrow(), [Event::Poll, Event::Kill]);
        }
        drop(child);
        if poll_fails {
            assert_eq!(
                *events.borrow(),
                [Event::Poll, Event::Poll, Event::Kill, Event::Wait]
            );
        } else {
            assert_eq!(
                *events.borrow(),
                [Event::Poll, Event::Kill, Event::Poll, Event::Kill]
            );
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn zero_bound_or_invalid_expected_record_never_authorizes_received_ack_phase_kill() {
    let records = Records::new();
    let marker = records.path("ready");
    let expected = expected_ready();
    checked(write_new(&marker, &expected));
    for size in [0, 42, 65] {
        let supplied = if size == 42 {
            expected.to_vec()
        } else {
            vec![0xa3; size]
        };
        let process = FakeProcess::new();
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        let bound = if size == 42 {
            Duration::ZERO
        } else {
            Duration::from_secs(1)
        };
        assert_eq!(
            observe_and_kill(&mut child, &marker, &supplied, records.owner, bound).await,
            Err(if size == 42 {
                ProofError::Timeout
            } else {
                ProofError::Invalid
            })
        );
        assert!(events.borrow().is_empty());
        drop(child);
        assert_eq!(*events.borrow(), [Event::Poll, Event::Kill, Event::Wait]);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn altered_received_ack_ready_fields_never_authorize_kill_before_timeout_cleanup() {
    let expected = expected_ready();
    for offset in [0, 8, 9, 10, 41] {
        let records = Records::new();
        let marker = records.path("ready");
        let mut wrong = expected;
        wrong[offset] ^= 1;
        checked(write_new(&marker, &wrong));
        let process = FakeProcess::new();
        let events = Rc::clone(&process.events);
        let mut child = OwnedChild::new(process);
        assert_eq!(
            observe_and_kill(
                &mut child,
                &marker,
                &expected,
                records.owner,
                Duration::from_millis(100)
            )
            .await,
            Err(ProofError::Timeout)
        );
        assert!(
            !events.borrow().is_empty(),
            "received ACK readiness was not polled"
        );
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
