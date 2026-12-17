use super::*;
use rustix::{
    fd::{AsFd, BorrowedFd},
    net::{SendAncillaryBuffer, SendAncillaryMessage, SocketAddrUnix, SocketFlags},
    process::{Gid, Pid, Uid},
};
use std::{
    collections::HashMap,
    fs::{self as stdfs, Permissions},
    io::IoSlice,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn credentials() -> UCred {
    UCred {
        pid: Pid::from_raw(42).unwrap(),
        uid: Uid::from_raw(1001),
        gid: Gid::from_raw(1002),
    }
}
fn good_status() -> &'static [u8] {
    b"Name:\tfixture\nPid:\t42\nTgid:\t42\nNSpid:\t42\nUid:\t1001 1001 1001 1001\nGid:\t1002 1002 1002 1002\nTracerPid:\t0\n"
}
#[test]
fn status_requires_unambiguous_full_credentials_and_pid_namespace() {
    assert_eq!(status(good_status(), credentials()), Ok(()));
    let text = std::str::from_utf8(good_status()).unwrap();
    for (old, new) in [
        ("Pid:\t42", "Pid:\t43"),
        ("Tgid:\t42", "Tgid:\t41"),
        ("NSpid:\t42", "NSpid:\t42 1"),
        ("NSpid:\t42", "NSpid:\t+42"),
        ("1001 1001 1001 1001", "1001 0 1001 1001"),
        ("1002 1002 1002 1002", "1002 1002 0 1002"),
        ("TracerPid:\t0", "TracerPid:\t1"),
        ("Uid:", "Other:"),
        ("Pid:\t42", "Pid:\t42\nPid:\t42"),
        ("NSpid:\t42", "NSpid:\t4294967296"),
    ] {
        assert_eq!(
            status(text.replace(old, new).as_bytes(), credentials()),
            Err(REFUSED)
        );
    }
    assert_eq!(status(b"\xff", credentials()), Err(REFUSED));
    assert_eq!(status(&vec![b' '; 16_385], credentials()), Err(REFUSED));
}
#[test]
fn public_bootstrap_is_fixed_width_version_role_and_nonce_bound() {
    let first = packet(1, &[1; 32]);
    assert_eq!(&first[..DOMAIN.len()], DOMAIN);
    assert_eq!(first[DOMAIN.len()], 1);
    assert_ne!(first, packet(2, &[1; 32]));
    assert_ne!(packet(2, &[1; 32]), packet(2, &[2; 32]));
    assert_eq!(first.len(), PACKET);
    for uid in [0, 65534, u32::MAX] {
        assert!(!uid_valid(uid));
    }
    assert!(uid_valid(1001));
}
#[test]
fn socket_shape_requires_cloexec_nonblocking_seqpacket_and_credentials() {
    for (kind, flags) in [
        (
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        ),
        (
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        ),
        (SocketType::SEQPACKET, SocketFlags::CLOEXEC),
        (SocketType::SEQPACKET, SocketFlags::NONBLOCK),
        (
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        ),
    ] {
        let (fd, _other) = net::socketpair(AddressFamily::UNIX, kind, flags, None).unwrap();
        let expected = sockopt::socket_peercred(&fd).unwrap();
        assert!(socket_check(&fd, expected).is_err());
        sockopt::set_socket_passcred(&fd, true).unwrap();
        assert_eq!(
            socket_check(&fd, expected).is_ok(),
            kind == SocketType::SEQPACKET && flags == SocketFlags::CLOEXEC | SocketFlags::NONBLOCK
        );
    }
}

pub(super) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn namespace_ids() -> (u32, u32) {
    super::super::root_process().expect("synthetic namespace root only");
    let mut ids = [0; 2];
    for (index, name) in ["uid", "gid"].iter().enumerate() {
        let text = stdfs::read_to_string(format!("/proc/self/{name}_map")).unwrap();
        let rows: Vec<[u32; 3]> = text.lines().map(|line| numbers(line).unwrap()).collect();
        assert!(
            (2..=3).contains(&rows.len()),
            "refuse host root or single mapping"
        );
        assert!(rows.iter().all(|row| row[1] != 0 && row[2] != 0));
        assert_eq!(rows.iter().filter(|row| row[0] == 0).count(), 1);
        let mapped: Vec<_> = rows
            .iter()
            .filter(|row| row[0] == row[1] && row[2] == 1)
            .collect();
        assert_eq!(mapped.len(), 1);
        ids[index] = mapped[0][0];
        assert!(uid_valid(ids[index]));
    }
    (ids[0], ids[1])
}
pub(super) struct Fixture {
    pub(super) root: PathBuf,
    pub(super) uid: u32,
    pub(super) gid: u32,
    listener: OwnedFd,
    child_phase: AtomicUsize,
}
impl Fixture {
    pub(super) fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let (uid, gid) = namespace_ids();
        let base = PathBuf::from(
            std::env::var_os("WOBBEGONG_ATTEMPT_PEER_FIXTURE_ROOT").expect("fresh test root"),
        );
        let root = base.join(format!(
            "peer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        stdfs::create_dir(&root).unwrap();
        stdfs::set_permissions(&root, Permissions::from_mode(0o711)).unwrap();
        stdfs::create_dir(root.join("ledger")).unwrap();
        stdfs::set_permissions(root.join("ledger"), Permissions::from_mode(0o700)).unwrap();
        let listener = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        net::bind(
            &listener,
            &SocketAddrUnix::new(root.join("socket")).unwrap(),
        )
        .unwrap();
        // Only the separately mapped synthetic account may connect to this fixture.
        stdfs::set_permissions(root.join("socket"), Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::chown(root.join("socket"), Some(uid), Some(gid)).unwrap();
        net::listen(&listener, 8).unwrap();
        Self {
            root,
            uid,
            gid,
            listener,
            child_phase: AtomicUsize::new(0),
        }
    }
    pub(super) fn ledger(&self) -> NativeAuthenticationAttemptLedgerV1 {
        NativeAuthenticationAttemptLedgerV1::open(File::open(self.root.join("ledger")).unwrap())
            .unwrap()
    }
    pub(super) fn bytes(&self) -> Vec<u8> {
        stdfs::read(
            self.root
                .join("ledger")
                .join(format!("account-{}.v1", self.uid)),
        )
        .unwrap()
    }
    fn child(&self, fault: &str) -> OwnedChild {
        self.child_with_helper(
            fault,
            "integration_evidence::native_authentication_attempts::peer::tests::helper_child",
        )
    }
    pub(super) fn child_with_helper(&self, fault: &str, helper: &str) -> OwnedChild {
        let phase_path = self.root.join(format!(
            "peer-phase-{}",
            self.child_phase.fetch_add(1, Ordering::Relaxed)
        ));
        stdfs::write(&phase_path, b"parent-spawned").unwrap();
        std::os::unix::fs::chown(&phase_path, Some(self.uid), Some(self.gid)).unwrap();
        stdfs::set_permissions(&phase_path, Permissions::from_mode(0o600)).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", helper])
            .env_clear()
            .env("WBG_PEER_SOCKET", self.root.join("socket"))
            .env("WBG_PEER_FAULT", fault)
            .env("WBG_PEER_PHASE_FILE", &phase_path)
            .uid(self.uid)
            .gid(self.gid)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        CHILD_PHASE_PATHS
            .get_or_init(Default::default)
            .lock()
            .unwrap()
            .insert(child.id(), phase_path);
        OwnedChild(child)
    }
    pub(super) fn accept(&self, child: &mut OwnedChild) -> OwnedFd {
        let end = deadline();
        loop {
            match net::accept_with(&self.listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK) {
                Ok(fd) => return fd,
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(error) => panic!("fixture accept failed: {error:?}"),
            }
            let running = child.0.try_wait().unwrap().is_none();
            if !running {
                eprintln!(
                    "native-peer-helper-stage={}",
                    child.phase_label().unwrap_or("phase-unavailable")
                );
            }
            assert!(running, "fixture child ended before connection");
            let before_deadline = Instant::now() < end;
            if !before_deadline {
                eprintln!(
                    "native-peer-helper-stage={}",
                    child.phase_label().unwrap_or("phase-unavailable")
                );
            }
            assert!(before_deadline, "fixture accept deadline");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    #[cfg(feature = "native-linux-core-attempt-composition-tests")]
    pub(super) fn assert_no_connection(&self) {
        assert!(matches!(
            net::accept_with(&self.listener, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK),
            Err(Errno::AGAIN)
        ));
    }
}
const PEER_HELPER_PHASES: &[&str] = &[
    "parent-spawned",
    "helper-entered",
    "socket-created",
    "socket-path-loaded",
    "address-validated",
    "connect-begin",
    "connected",
    "challenge-received",
    "response-sent",
    "forwarded-child-retired",
];

static CHILD_PHASE_PATHS: OnceLock<Mutex<HashMap<u32, PathBuf>>> = OnceLock::new();

pub(super) struct OwnedChild(pub(super) Child);
impl OwnedChild {
    fn phase_label(&self) -> Option<&'static str> {
        let path = CHILD_PHASE_PATHS
            .get_or_init(Default::default)
            .lock()
            .ok()?
            .get(&self.0.id())?
            .clone();
        let bytes = stdfs::read(path).ok()?;
        PEER_HELPER_PHASES
            .iter()
            .copied()
            .find(|phase| bytes.as_slice() == phase.as_bytes())
    }

    pub(super) fn kill_reap(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
    pub(super) fn wait(&mut self) {
        let end = deadline();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success());
                return;
            }
            assert!(Instant::now() < end, "fixture retirement deadline");
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if let Some(paths) = CHILD_PHASE_PATHS.get()
            && let Ok(mut paths) = paths.lock()
        {
            paths.remove(&self.0.id());
        }
    }
}
fn drive(
    peer: &mut NativeAuthenticationAttemptPeerV1,
    ledger: &mut NativeAuthenticationAttemptLedgerV1,
) -> Result<bool> {
    let end = deadline();
    loop {
        let result = peer.poll_debit(ledger);
        if result != Ok(false) {
            return result;
        }
        assert!(Instant::now() < end, "bounded fixture peer");
        std::thread::sleep(Duration::from_millis(2));
    }
}
#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_charges_kernel_account_once_and_restart_does_not_refund() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    let mut child = fixture.child("none");
    let mut peer = ledger
        .begin_peer_debit(fixture.accept(&mut child), deadline())
        .unwrap();
    assert_eq!(peer.expected.uid.as_raw(), fixture.uid);
    assert_eq!(
        format!("{peer:?}"),
        "NativeAuthenticationAttemptPeerV1([REDACTED])"
    );
    assert_eq!(drive(&mut peer, &mut ledger), Ok(true));
    let charged = fixture.bytes();
    assert_ne!(charged, before);
    assert_eq!(peer.poll_debit(&mut ledger), Err(REFUSED));
    child.wait();
    drop(ledger);
    let mut ledger = fixture.ledger();
    let mut child = fixture.child("none");
    let mut peer = ledger
        .begin_peer_debit(fixture.accept(&mut child), deadline())
        .unwrap();
    assert_eq!(drive(&mut peer, &mut ledger), Err(REFUSED));
    assert_eq!(fixture.bytes(), charged);
    child.wait();
}
#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_rejects_wrong_extra_truncated_or_rights_records_before_charge() {
    for fault in [
        "nonce",
        "role",
        "version",
        "short",
        "extra",
        "truncated",
        "empty",
        "duplicate",
        "rights",
        "many-rights",
        "forward",
    ] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut child = fixture.child(fault);
        let mut peer = ledger
            .begin_peer_debit(fixture.accept(&mut child), deadline())
            .unwrap();
        let descriptors = stdfs::read_dir("/proc/self/fd").unwrap().count();
        assert_eq!(drive(&mut peer, &mut ledger), Err(REFUSED), "{fault}");
        // Refusal closes exactly the owned socket. An equal total could hide
        // one leaked received descriptor behind that expected close.
        assert_eq!(
            stdfs::read_dir("/proc/self/fd").unwrap().count() + 1,
            descriptors
        );
        assert_eq!(fixture.bytes(), before, "{fault}");
        assert_eq!(peer.poll_debit(&mut ledger), Err(REFUSED));
        child.wait();
    }
}
#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_rejects_dead_process_cancelled_deadline_and_other_ledger() {
    for fault in ["dead", "deadline", "boottime", "ledger", "namespace"] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut child = fixture.child("withhold");
        let mut peer = ledger
            .begin_peer_debit(fixture.accept(&mut child), deadline())
            .unwrap();
        assert_eq!(peer.poll_debit(&mut ledger), Ok(false));
        match fault {
            "dead" => child.kill_reap(),
            "deadline" => peer.deadline.original = Instant::now(),
            "boottime" => peer.deadline.end = 0,
            "namespace" => peer.namespaces[0].1 ^= 1,
            "ledger" => {
                let other = Fixture::new();
                ledger = other.ledger();
                ledger.provision(other.uid, deadline()).unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(peer.poll_debit(&mut ledger), Err(REFUSED));
        assert_eq!(fixture.bytes(), before);
        if fault != "dead" {
            child.wait();
        }
    }
}
#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_missing_record_and_unproved_connection_never_create_or_charge() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    let mut child = fixture.child("none");
    let mut peer = ledger
        .begin_peer_debit(fixture.accept(&mut child), deadline())
        .unwrap();
    assert_eq!(drive(&mut peer, &mut ledger), Err(REFUSED));
    assert_eq!(
        stdfs::read_dir(fixture.root.join("ledger"))
            .unwrap()
            .count(),
        0
    );
    child.wait();
    let (root, _other) = net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    assert!(ledger.begin_peer_debit(root, deadline()).is_err());
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    let mut child = fixture.child("withhold");
    let mut peer = ledger
        .begin_peer_debit(fixture.accept(&mut child), deadline())
        .unwrap();
    assert_eq!(peer.poll_debit(&mut ledger), Ok(false));
    assert_eq!(peer.poll_debit(&mut ledger), Ok(false));
    assert_eq!(fixture.bytes(), before);
    drop(peer);
    child.wait();
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_original_elapsed_deadline_is_not_renewed_while_waiting() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    let mut child = fixture.child("withhold");
    let socket = fixture.accept(&mut child);
    let original = Instant::now() + Duration::from_millis(200);
    let mut peer = ledger.begin_peer_debit(socket, original).unwrap();
    assert_eq!(peer.poll_debit(&mut ledger), Ok(false));
    assert_eq!(drive(&mut peer, &mut ledger), Err(REFUSED));
    assert!(Instant::now() >= original);
    assert_eq!(peer.deadline.original, original);
    assert_eq!(fixture.bytes(), before);
    child.wait();
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_independent_connectors_share_one_account_budget() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let mut attempts = Vec::new();
    for _ in 0..8 {
        let mut child = fixture.child("none");
        let mut peer = ledger
            .begin_peer_debit(fixture.accept(&mut child), deadline())
            .unwrap();
        assert!(attempts.iter().all(
            |(_, previous): &(OwnedChild, NativeAuthenticationAttemptPeerV1)| previous.challenge
                != peer.challenge
        ));
        assert_eq!(peer.poll_debit(&mut ledger), Ok(false));
        attempts.push((child, peer));
    }
    let mut charged = 0;
    for (child, peer) in &mut attempts {
        if drive(peer, &mut ledger) == Ok(true) {
            charged += 1;
        }
        assert_eq!(peer.poll_debit(&mut ledger), Err(REFUSED));
        child.wait();
    }
    assert_eq!(charged, 1);
    let record = super::super::Record::parse(&fixture.bytes(), fixture.uid).unwrap();
    assert_ne!(record.last, 0);
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_peer_changed_socket_options_refuse_before_mutation() {
    for fault in ["passcred", "nonblocking", "cloexec"] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut child = fixture.child("withhold");
        let mut peer = ledger
            .begin_peer_debit(fixture.accept(&mut child), deadline())
            .unwrap();
        assert_eq!(peer.poll_debit(&mut ledger), Ok(false));
        let socket = peer.socket.as_ref().unwrap();
        match fault {
            "passcred" => sockopt::set_socket_passcred(socket, false).unwrap(),
            "nonblocking" => fs::fcntl_setfl(socket, OFlags::empty()).unwrap(),
            "cloexec" => rustix::io::fcntl_setfd(socket, FdFlags::empty()).unwrap(),
            _ => unreachable!(),
        }
        assert_eq!(peer.poll_debit(&mut ledger), Err(REFUSED));
        assert_eq!(fixture.bytes(), before);
        child.wait();
    }
}

fn receive_challenge(socket: BorrowedFd<'_>) -> [u8; PACKET] {
    let end = deadline();
    let mut bytes = [0; PACKET];
    loop {
        match net::recv(socket, &mut bytes, RecvFlags::DONTWAIT) {
            Ok((PACKET, PACKET)) => {
                assert_eq!(&bytes[..DOMAIN.len()], DOMAIN);
                assert_eq!(bytes[DOMAIN.len()], 1);
                return bytes;
            }
            Err(Errno::AGAIN | Errno::INTR) => {}
            _ => panic!("fixture challenge refused"),
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn wait_for_close(socket: BorrowedFd<'_>) {
    let end = deadline();
    loop {
        let mut byte = [0];
        match net::recv(socket, &mut byte, RecvFlags::DONTWAIT) {
            Ok((0, 0)) | Err(Errno::CONNRESET) => return,
            Err(Errno::AGAIN | Errno::INTR) => {}
            _ => panic!("unexpected fixture response"),
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }
}
#[test]
#[ignore = "exact owned subprocess only"]
fn helper_child() {
    let phase_path = std::env::var_os("WBG_PEER_PHASE_FILE").map(PathBuf::from);
    mark_peer_phase(phase_path.as_deref(), "helper-entered");
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    if fault == "forwarded" {
        let stdin = std::io::stdin();
        let mut bytes = receive_challenge(stdin.as_fd());
        mark_peer_phase(phase_path.as_deref(), "challenge-received");
        bytes[DOMAIN.len()] = 2;
        assert_eq!(
            net::send(stdin.as_fd(), &bytes, SendFlags::NOSIGNAL).unwrap(),
            PACKET
        );
        mark_peer_phase(phase_path.as_deref(), "response-sent");
        return;
    }
    let socket = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    mark_peer_phase(phase_path.as_deref(), "socket-created");
    let path = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    mark_peer_phase(phase_path.as_deref(), "socket-path-loaded");
    let address = SocketAddrUnix::new(path).unwrap();
    mark_peer_phase(phase_path.as_deref(), "address-validated");
    mark_peer_phase(phase_path.as_deref(), "connect-begin");
    net::connect(&socket, &address).unwrap();
    mark_peer_phase(phase_path.as_deref(), "connected");
    if fault == "forward" {
        let copy = rustix::io::fcntl_dupfd_cloexec(&socket, 3).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "integration_evidence::native_authentication_attempts::peer::tests::helper_child",
            ])
            .env_clear()
            .env("WBG_PEER_FAULT", "forwarded")
            .stdin(Stdio::from(copy))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        OwnedChild(child).wait();
        wait_for_close(socket.as_fd());
        mark_peer_phase(phase_path.as_deref(), "forwarded-child-retired");
        return;
    }
    let mut bytes = receive_challenge(socket.as_fd()).to_vec();
    mark_peer_phase(phase_path.as_deref(), "challenge-received");
    bytes[DOMAIN.len()] = 2;
    match fault.as_str() {
        "withhold" => {
            wait_for_close(socket.as_fd());
            return;
        }
        "nonce" => *bytes.last_mut().unwrap() ^= 1,
        "role" => bytes[DOMAIN.len()] = 1,
        "version" => bytes[DOMAIN.len() - 2] = b'2',
        "short" => {
            bytes.pop();
        }
        "extra" => bytes.push(0),
        "truncated" => bytes.resize(PACKET + 64, 0),
        "empty" => bytes.clear(),
        "none" | "duplicate" | "rights" | "many-rights" => {}
        _ => panic!("unknown fixture case"),
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    let file = File::open("/dev/null").unwrap();
    let rights = [file.as_fd(); 8];
    if matches!(fault.as_str(), "rights" | "many-rights") {
        let count = if fault == "rights" { 1 } else { 8 };
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&rights[..count])));
    }
    assert_eq!(
        net::sendmsg(
            &socket,
            &[IoSlice::new(&bytes)],
            &mut ancillary,
            SendFlags::NOSIGNAL
        )
        .unwrap(),
        bytes.len()
    );
    mark_peer_phase(phase_path.as_deref(), "response-sent");
    if fault == "duplicate" {
        assert_eq!(
            net::send(&socket, &bytes, SendFlags::NOSIGNAL).unwrap(),
            bytes.len()
        );
    }
    wait_for_close(socket.as_fd());
}

fn mark_peer_phase(path: Option<&Path>, phase: &'static str) {
    assert!(PEER_HELPER_PHASES.contains(&phase));
    if let Some(path) = path {
        stdfs::write(path, phase.as_bytes()).unwrap();
    }
}
