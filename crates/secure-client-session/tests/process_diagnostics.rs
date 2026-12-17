//! Actual own-build child evidence, not an admitted launcher or native GUI.
//! Only public certificate metadata and pipe descriptions cross the private
//! test bootstrap. Private keys are generated independently after exec; every
//! application command, view and retirement control uses the existing TLS lanes.
#![cfg(all(target_os = "linux", feature = "linux-process-tests"))]
#![forbid(unsafe_code)]

#[path = "support/closure-notice-tests.rs"]
pub(crate) mod closure_notice_tests;

use channel::{LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsPublicIdentityV1};
use contract::{
    command::{CommandKindV1, UntrustedCommandV1, UntrustedRequestV1},
    response::{
        CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1, RefusalV1,
        UntrustedViewV1, ViewKindV1,
    },
};
use rustix::{
    fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    fs::{MemfdFlags, fcntl_getfl, fstat, memfd_create},
    io::{Errno, FdFlags, fcntl_getfd},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, UCred,
        recvmsg, sendmsg, socketpair,
    },
    pipe::{PipeFlags, pipe_with},
    process::{Pid, Uid, getgid, getpid, getppid, getuid},
};
use sha2::{Digest, Sha256};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{IoSlice, IoSliceMut, Read, Write},
    mem::MaybeUninit,
    os::unix::{
        fs::{DirBuilderExt, FileExt, OpenOptionsExt},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::ExitStatus,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{
    ClientAttachmentProgressV1, ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1,
    LinuxClientExecutableV1, LinuxCoreSessionV1, LinuxProtocolOwnerV1, LinuxRequestClientV1,
    MAX_CLIENT_EXECUTABLE_BYTES_V1, PeerRequestEventV1, PeerViewEventV1, ProtocolQueueResultV1,
    StoragePoolV1, TerminalRetirementV1, ViewControlResultV1,
};

type Result<T> = std::result::Result<T, ()>;
const DOMAIN: &[u8] = b"org.wobbegong.client.public-bootstrap.v1";
const MAX_PACKET: usize = DOMAIN.len() + 1 + 16 + 2 + 4096 + 2 + 4096;
const BOOTSTRAP_LIMIT: Duration = Duration::from_secs(5);
const RUN_LIMIT: Duration = Duration::from_secs(12);
static CORE_TEST_LOCK: Mutex<()> = Mutex::new(());

fn pause() {
    thread::sleep(Duration::from_millis(1));
}
fn live(started: Instant, budget: Duration) -> Result<()> {
    if started.elapsed() >= budget {
        Err(())
    } else {
        Ok(())
    }
}
fn credentials(pid: Pid) -> UCred {
    UCred {
        pid,
        uid: getuid(),
        gid: getgid(),
    }
}

// Test-only framing. No production schema, capability, key or application body.
fn public_packet(role: u8, attachment: [u8; 16], public: &TlsPublicIdentityV1) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MAX_PACKET);
    bytes.extend_from_slice(DOMAIN);
    bytes.push(role);
    bytes.extend_from_slice(&attachment);
    for cert in [public.root_der(), public.leaf_der()] {
        bytes.extend_from_slice(&u16::try_from(cert.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(cert);
    }
    bytes
}
fn parse_public(bytes: &[u8], role: u8) -> Result<([u8; 16], TlsPublicIdentityV1)> {
    fn certificate<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
        let prefix: [u8; 2] = rest.get(..2).ok_or(())?.try_into().map_err(|_| ())?;
        let count = usize::from(u16::from_be_bytes(prefix));
        if !(1..=4096).contains(&count) {
            return Err(());
        }
        let cert = rest.get(2..2 + count).ok_or(())?;
        *rest = &rest[2 + count..];
        Ok(cert)
    }
    if bytes.len() > MAX_PACKET || !bytes.starts_with(DOMAIN) {
        return Err(());
    }
    let mut rest = &bytes[DOMAIN.len()..];
    if rest.first() != Some(&role) || !matches!(role, 1 | 2) {
        return Err(());
    }
    rest = &rest[1..];
    let attachment: [u8; 16] = rest.get(..16).ok_or(())?.try_into().map_err(|_| ())?;
    rest = &rest[16..];
    if attachment == [0; 16] {
        return Err(());
    }
    let root = certificate(&mut rest)?;
    let leaf = certificate(&mut rest)?;
    if !rest.is_empty() {
        return Err(());
    }
    Ok((
        attachment,
        TlsPublicIdentityV1::new(root, leaf).map_err(|_| ())?,
    ))
}

fn send_packet(socket: impl AsFd, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(());
    }
    // SOCK_SEQPACKET preserves this single message. Never retry a partial
    // successful rights transfer: that could duplicate descriptors.
    let sent = sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    )
    .map_err(|_| ())?;
    if sent != bytes.len() {
        return Err(());
    }
    Ok(())
}

fn receive_packet(
    socket: impl AsFd,
    expected: UCred,
    fd_count: usize,
) -> Result<(Vec<u8>, Vec<OwnedFd>)> {
    let began = Instant::now();
    loop {
        live(began, BOOTSTRAP_LIMIT)?;
        let mut bytes = [0; MAX_PACKET];
        let mut space =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4), ScmCredentials(1))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut space);
        let result = match recvmsg(
            socket.as_fd(),
            &mut [IoSliceMut::new(&mut bytes)],
            &mut ancillary,
            RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
        ) {
            Ok(result) => result,
            Err(Errno::AGAIN | Errno::INTR) => {
                pause();
                continue;
            }
            Err(_) => return Err(()),
        };
        let mut fds = Vec::with_capacity(4);
        let mut saw_credentials = false;
        let mut saw_rights = false;
        let mut valid = result.bytes != 0
            && !result
                .flags
                .intersects(ReturnFlags::CTRUNC | ReturnFlags::TRUNC);
        for message in ancillary.drain() {
            match message {
                RecvAncillaryMessage::ScmCredentials(actual) => {
                    valid &= !saw_credentials && actual == expected;
                    saw_credentials = true;
                }
                RecvAncillaryMessage::ScmRights(received) => {
                    valid &= !saw_rights;
                    saw_rights = true;
                    for fd in received {
                        if fds.len() == 4 {
                            valid = false;
                            drop(fd);
                        } else {
                            valid &= fcntl_getfd(&fd).is_ok_and(|v| v.contains(FdFlags::CLOEXEC));
                            fds.push(fd);
                        }
                    }
                }
                _ => valid = false,
            }
        }
        if !valid || !saw_credentials || fds.len() != fd_count || saw_rights != (fd_count != 0) {
            return Err(());
        }
        return Ok((bytes[..result.bytes].to_vec(), fds));
    }
}

fn pipe_set() -> (LinuxPipeDescriptorsV1, [OwnedFd; 4]) {
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (ci, go) = pipe_with(flags).unwrap();
    let (gi, co) = pipe_with(flags).unwrap();
    let (di, gdo) = pipe_with(flags).unwrap();
    let (gdi, d_o) = pipe_with(flags).unwrap();
    (
        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap(),
        [gi, go, gdi, gdo],
    )
}
// Child-only fixture functions are shared with the standalone helper target.
#[cfg_attr(test, allow(dead_code))]
fn adopt(fds: Vec<OwnedFd>) -> Result<LinuxPipeDescriptorsV1> {
    let [ci, co, di, d_o]: [OwnedFd; 4] = fds.try_into().map_err(|_| ())?;
    LinuxPipeDescriptorsV1::new(ci, co, di, d_o).map_err(|_| ())
}

type OwnedChild = LinuxClientChildV1;

fn reap(child: &mut OwnedChild) -> Result<ExitStatus> {
    let began = Instant::now();
    loop {
        if let Some(status) = child.poll_exit().map_err(|_| ())? {
            return Ok(status);
        }
        live(began, Duration::from_secs(2))?;
        pause();
    }
}

fn launch() -> std::result::Result<OwnedChild, &'static str> {
    let (source, expected) = own_build()?;
    let executable = LinuxClientExecutableV1::stage_authorized_local_build(source, expected)
        .map_err(|_| "test executable staging refused")?;
    launch_staged(executable)
}

// Test authority is the user's own current Cargo build, not a digest downloaded
// alongside a release. This helper must not become a runtime authorization path.
fn own_build() -> std::result::Result<(File, [u8; 32]), &'static str> {
    let path = option_env!("CARGO_BIN_EXE_wobbegong-client-launcher-peer-fixture")
        .ok_or("test executable unavailable")?;
    opened_build(path)
}

fn trampoline_build() -> std::result::Result<(File, [u8; 32]), &'static str> {
    let path = option_env!("CARGO_BIN_EXE_wobbegong-client-exec-evidence")
        .ok_or("test trampoline unavailable")?;
    opened_build(path)
}

fn opened_build(path: &str) -> std::result::Result<(File, [u8; 32]), &'static str> {
    let mut source = File::open(path).map_err(|_| "test executable open refused")?;
    let metadata = source
        .metadata()
        .map_err(|_| "test executable metadata refused")?;
    if !metadata.is_file() || !(64..=MAX_CLIENT_EXECUTABLE_BYTES_V1).contains(&metadata.len()) {
        return Err("test executable outside bounds");
    }
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let count = source
            .read(&mut buffer)
            .map_err(|_| "test executable read refused")?;
        if count == 0 {
            break;
        }
        total += u64::try_from(count).map_err(|_| "test executable count refused")?;
        if total > metadata.len() {
            return Err("test executable growth refused");
        }
        digest.update(&buffer[..count]);
    }
    if total != metadata.len() {
        return Err("test executable truncation refused");
    }
    Ok((source, digest.finalize().into()))
}

fn launch_staged(
    executable: LinuxClientExecutableV1,
) -> std::result::Result<OwnedChild, &'static str> {
    LinuxClientChildV1::spawn_authorized_local_peer(executable)
        .map_err(|_| "test child spawn refused")
}

fn launch_confined_staged(
    peer: LinuxClientExecutableV1,
) -> std::result::Result<OwnedChild, &'static str> {
    let (source, expected) = trampoline_build()?;
    let trampoline = LinuxClientExecutableV1::stage_authorized_local_build(source, expected)
        .map_err(|_| "test trampoline staging refused")?;
    LinuxClientChildV1::spawn_authorized_confined_local_peer(peer, trampoline)
        .map_err(|_| "test confined child spawn refused")
}

fn launch_confined() -> std::result::Result<OwnedChild, &'static str> {
    let (source, expected) = own_build()?;
    let peer = LinuxClientExecutableV1::stage_authorized_local_build(source, expected)
        .map_err(|_| "test executable staging refused")?;
    launch_confined_staged(peer)
}

#[cfg_attr(test, allow(dead_code))]
fn next_event(client: &mut LinuxRequestClientV1) -> Result<PeerRequestEventV1> {
    let began = Instant::now();
    loop {
        live(began, BOOTSTRAP_LIMIT)?;
        client.poll_once().map_err(|_| ())?;
        if let Some(event) = client.with_next_event(|event| event).map_err(|_| ())? {
            return Ok(event);
        }
        pause();
    }
}
#[cfg_attr(test, allow(dead_code))]
fn diagnostic_cycle(
    client: &mut LinuxRequestClientV1,
    attachment: &[u8; 16],
    number: u64,
) -> Result<()> {
    let command =
        UntrustedRequestV1::new(attachment, number, UntrustedCommandV1::ExportDiagnostics)
            .map_err(|_| ())?;
    if client.queue_command(&command).map_err(|_| ())? != ProtocolQueueResultV1::Queued {
        return Err(());
    }
    if !matches!(next_event(client)?, PeerRequestEventV1::Accepted {
        request_number, command: CommandKindV1::ExportDiagnostics
    } if request_number == number)
    {
        return Err(());
    }
    if !matches!(next_event(client)?, PeerRequestEventV1::Terminal {
        request_number, command: CommandKindV1::ExportDiagnostics,
        completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable, refusal: None,
    } if request_number == number)
    {
        return Err(());
    }
    if !matches!(next_event(client)?, PeerRequestEventV1::View(PeerViewEventV1::Ready {
        request_number, kind: ViewKindV1::RedactedDiagnostics,
    }) if request_number == number)
    {
        return Err(());
    }
    if client.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
        return Err(());
    }
    if !matches!(next_event(client)?, PeerRequestEventV1::View(PeerViewEventV1::Available {
        request_number, kind: ViewKindV1::RedactedDiagnostics,
    }) if request_number == number)
    {
        return Err(());
    }
    if client
        .with_peer_view(number, |payload| {
            matches!(
                payload,
                UntrustedViewV1::RedactedDiagnostics {
                    profiles: 0,
                    pending: 1,
                    retained_requests: 1,
                    views: 1,
                    subscriptions: 0,
                    resource_references: 1,
                    lifecycle: LifecycleStateV1::Unavailable,
                }
            )
        })
        .map_err(|_| ())?
        != Some(true)
    {
        return Err(());
    }
    if client.acknowledge_terminal(number).map_err(|_| ())? != TerminalRetirementV1::Queued {
        return Err(());
    }
    if !matches!(
        next_event(client)?,
        PeerRequestEventV1::RetirementReceipt {
            disposition: ControlDispositionV1::Applied,
            ..
        }
    ) {
        return Err(());
    }
    if client.counts().map_err(|_| ())?.requests != 0 {
        return Err(());
    }
    Ok(())
}

#[cfg_attr(test, allow(dead_code))]
fn worker() -> Result<()> {
    let stdin = std::io::stdin();
    let (bytes, fds) = receive_packet(stdin.as_fd(), credentials(getppid().ok_or(())?), 4)?;
    let (attachment, peer) = parse_public(&bytes, 1)?;
    let pipes = adopt(fds)?;
    // This key generation happens in the separately exec'd child, never parent.
    let identity = LocalTlsIdentityV1::gui().map_err(|_| ())?;
    send_packet(
        stdin.as_fd(),
        &public_packet(2, attachment, identity.public_identity()),
        &[],
    )?;
    let mut protocol =
        LinuxProtocolOwnerV1::gui(identity.bind_peer(peer).map_err(|_| ())?, attachment, pipes)
            .map_err(|_| ())?;
    let began = Instant::now();
    while !protocol.is_ready().map_err(|_| ())? {
        live(began, BOOTSTRAP_LIMIT)?;
        protocol.poll_once().map_err(|_| ())?;
        pause();
    }
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let mut client =
        LinuxRequestClientV1::new(protocol, pool.attach().map_err(|_| ())?).map_err(|_| ())?;
    for number in 1..=3 {
        diagnostic_cycle(&mut client, &attachment, number)?;
    }
    // Unsupported native commands must still refuse across a genuine child TLS
    // connection. Transport pairing and a test process cannot grant unlock.
    let request =
        UntrustedRequestV1::new(&attachment, 4, UntrustedCommandV1::Unlock).map_err(|_| ())?;
    if client.queue_command(&request).map_err(|_| ())? != ProtocolQueueResultV1::Queued {
        return Err(());
    }
    if !matches!(
        next_event(&mut client)?,
        PeerRequestEventV1::Rejected {
            request_number: 4,
            command: CommandKindV1::Unlock,
            refusal: RefusalV1::Unavailable,
        }
    ) {
        return Err(());
    }
    client.close();
    Ok(())
}

// Called only by the separately built feature-required fixture binary. It does
// not make the public fixture bootstrap a runtime trust protocol.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn peer_entry() -> Result<()> {
    checked_peer_entry(worker)
}

fn checked_peer_entry(worker: fn() -> Result<()>) -> Result<()> {
    checked_peer_context(worker, false)
}

fn checked_desktop_peer_entry(worker: fn() -> Result<()>) -> Result<()> {
    wobbegong_secure_client_session::TrustedDesktopWaylandV1::from_renderer_environment()
        .map_err(|_| ())?;
    checked_peer_context(worker, true)
}

fn checked_peer_context(worker: fn() -> Result<()>, desktop: bool) -> Result<()> {
    if std::env::args_os().count() != 1
        || (!desktop && std::env::vars_os().next().is_some())
        || std::env::current_dir().map_err(|_| ())? != std::path::Path::new("/")
    {
        return Err(());
    }
    // Dedicated single-thread entrypoint, before bootstrap reads/key creation.
    // This is post-exec refusal, not proof no fd reached the dynamic loader.
    let names: Vec<_> = std::fs::read_dir("/proc/self/fd")
        .map_err(|_| ())?
        .take(8)
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<_>>()
        .map_err(|_| ())?;
    if names.len() >= 8 {
        return Err(());
    }
    for name in names {
        let fd = name.to_str().ok_or(())?.parse::<u32>().map_err(|_| ())?;
        if fd <= 2 {
            continue;
        }
        match std::fs::symlink_metadata(std::path::Path::new("/proc/self/fd").join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(()),
        }
    }
    worker()
}

#[test]
fn stop_is_permanent_and_repeated_shutdown_preserves_checked_reaping() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    assert_eq!(format!("{child:?}"), "LinuxClientChildV1([REDACTED])");
    assert!(child.poll_exit().unwrap().is_none());
    child.request_stop().unwrap();
    assert!(child.bootstrap_fd().is_err());
    assert!(child.peer_credentials().is_err());
    assert!(child.process_event_fd().is_err());
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert_eq!(child.poll_exit().unwrap().unwrap().signal(), Some(9));
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert!(child.bootstrap_fd().is_err());
}

#[test]
fn dropping_live_owner_terminates_and_reaps_its_exact_child() {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    let observation =
        rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
    let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
    assert!(
        waitid(WaitId::PidFd(observation.as_fd()), flags)
            .unwrap()
            .is_none()
    );
    drop(child);
    // The duplicate observes only; it did not perform the reap. Under this test's
    // exclusive ownership, ECHILD after a live control proves Drop reaped.
    assert_eq!(
        waitid(WaitId::PidFd(observation.as_fd()), flags).unwrap_err(),
        Errno::CHILD
    );
}

#[test]
fn foreign_reaping_is_uncertainty_not_a_cleanup_receipt() {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    let observation =
        rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
    child.retire_bootstrap();
    let flags = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
    let began = Instant::now();
    loop {
        // Deliberate adversarial violation of exclusive-reaper contract, scoped
        // only to our exact owned child; no wait(-1), PID scan or foreign process.
        if waitid(WaitId::PidFd(observation.as_fd()), flags)
            .unwrap()
            .is_some()
        {
            break;
        }
        live(began, Duration::from_secs(2)).unwrap();
        pause();
    }
    assert!(child.poll_exit().is_err());
    assert!(child.bootstrap_fd().is_err());
    assert!(child.peer_credentials().is_err());
    assert_eq!(child.shutdown(), ClientChildStopV1::CleanupPending);
}

#[test]
fn fixture_refuses_surplus_inherited_descriptor_before_bootstrap() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    // All child-launching tests share this lock. The temporary flag change is
    // restricted to this owned, public fixture writer, never an ambient fd.
    rustix::io::fcntl_setfd(&writer, FdFlags::empty()).unwrap();
    let mut child = launch().unwrap();
    rustix::io::fcntl_setfd(&writer, FdFlags::CLOEXEC).unwrap();
    // Parent bootstrap stays open. The ordinary child's missing-input wait is
    // five seconds; a checked refusal within two is the entrypoint cut.
    assert_eq!(reap(&mut child).unwrap().code(), Some(71));
    assert!(child.bootstrap_fd().is_err());
    drop(writer);
    assert_eq!(rustix::io::read(&reader, &mut [0; 1]), Ok(0));
}

#[test]
fn confined_peer_closes_inherited_aliases_without_changing_parent_descriptors() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    rustix::io::fcntl_setfd(&writer, FdFlags::empty()).unwrap();
    let high = rustix::io::fcntl_dupfd_cloexec(&writer, 768).unwrap();
    rustix::io::fcntl_setfd(&high, FdFlags::empty()).unwrap();
    assert!(
        high.as_raw_fd() >= 768,
        "high fixture descriptor unavailable"
    );

    let writer_stat = fstat(&writer).unwrap();
    let high_stat = fstat(&high).unwrap();
    let writer_status = fcntl_getfl(&writer).unwrap();
    let high_status = fcntl_getfl(&high).unwrap();
    assert_eq!(fcntl_getfd(&writer).unwrap(), FdFlags::empty());
    assert_eq!(fcntl_getfd(&high).unwrap(), FdFlags::empty());

    let child = launch_confined().expect("confined fixture launch refused");
    let (_pool, mut core, mut child) = start_core_child(child);
    assert!(
        child.poll_exit().unwrap().is_none(),
        "confined peer exited during bootstrap"
    );

    // The final peer has completed the confined handshake and descriptor
    // inventory. Cleanup operated only on its descriptor-table copies.
    let after_writer = fstat(&writer).unwrap();
    let after_high = fstat(&high).unwrap();
    assert!(
        (writer_stat.st_dev, writer_stat.st_ino) == (after_writer.st_dev, after_writer.st_ino),
        "parent writer identity changed"
    );
    assert!(
        (high_stat.st_dev, high_stat.st_ino) == (after_high.st_dev, after_high.st_ino),
        "parent high alias identity changed"
    );
    assert_eq!(fcntl_getfl(&writer).unwrap(), writer_status);
    assert_eq!(fcntl_getfl(&high).unwrap(), high_status);
    assert_eq!(fcntl_getfd(&writer).unwrap(), FdFlags::empty());
    assert_eq!(fcntl_getfd(&high).unwrap(), FdFlags::empty());

    assert_eq!(rustix::io::write(&writer, &[0x5a]), Ok(1));
    let mut canary = [0];
    assert_eq!(rustix::io::read(&reader, &mut canary), Ok(1));
    assert_eq!(canary, [0x5a]);

    // A successful response came from the final peer after its pre-bootstrap fd
    // inventory. Once parent copies close, EOF proves the child retained no alias.
    rustix::io::fcntl_setfd(&writer, FdFlags::CLOEXEC).unwrap();
    rustix::io::fcntl_setfd(&high, FdFlags::CLOEXEC).unwrap();
    drop(high);
    drop(writer);
    assert_eq!(rustix::io::read(&reader, &mut canary), Ok(0));
    finish_diagnostics(&mut core, &mut child);
}

fn synthetic_non_executable() -> LinuxClientExecutableV1 {
    let mut bytes = vec![0x5a; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    let mut file =
        File::from(memfd_create("wbg-client-invalid-exec-test", MemfdFlags::CLOEXEC).unwrap());
    file.write_all(&bytes).unwrap();
    LinuxClientExecutableV1::stage_authorized_local_build(file, Sha256::digest(&bytes).into())
        .unwrap()
}

#[test]
fn confined_owner_survives_invalid_final_exec_and_reaps_trampoline_refusal() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch_confined_staged(synthetic_non_executable())
        .expect("confined owner was not returned after trampoline exec");
    assert_eq!(reap(&mut child).unwrap().code(), Some(78));
    assert!(child.bootstrap_fd().is_err());
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
fn trampoline_used_as_direct_peer_refuses_missing_fixed_peer_descriptor() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (source, expected) = trampoline_build().unwrap();
    let trampoline =
        LinuxClientExecutableV1::stage_authorized_local_build(source, expected).unwrap();
    let mut child = launch_staged(trampoline).expect("direct trampoline launch refused");
    assert_eq!(reap(&mut child).unwrap().code(), Some(78));
    assert!(child.bootstrap_fd().is_err());
}

#[test]
fn confined_parent_bootstrap_loss_is_refused_and_reaped() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch_confined().unwrap();
    child.retire_bootstrap();
    assert_eq!(reap(&mut child).unwrap().code(), Some(71));
    assert!(child.poll_exit().unwrap().is_some());
}

#[test]
fn confined_helper_refuses_owned_inherited_descriptor_inventory_overflow() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (reader, writer) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
    rustix::io::fcntl_setfd(&writer, FdFlags::empty()).unwrap();

    // The helper admits at most 256 descriptor-directory entries, including
    // its fixed descriptors. Every extra inheritable descriptor here is an
    // owned alias of this synthetic pipe; failure to allocate one is a hard
    // fixture failure rather than a reason to weaken or skip the bound.
    let mut aliases = Vec::with_capacity(256);
    for _ in 0..256 {
        let alias = rustix::io::fcntl_dupfd_cloexec(&writer, 32)
            .expect("owned descriptor-overflow fixture unavailable");
        rustix::io::fcntl_setfd(&alias, FdFlags::empty()).unwrap();
        aliases.push(alias);
    }

    let first_status = fcntl_getfl(&aliases[0]).unwrap();
    let last_status = fcntl_getfl(aliases.last().unwrap()).unwrap();
    let mut child = launch_confined().expect("confined overflow fixture launch refused");
    assert_eq!(reap(&mut child).unwrap().code(), Some(78));
    assert!(child.bootstrap_fd().is_err());

    // Refusal and child teardown must not mutate or close the parent's owned
    // aliases. Exercise both ends before releasing every parent copy.
    assert_eq!(fcntl_getfl(&aliases[0]).unwrap(), first_status);
    assert_eq!(fcntl_getfl(aliases.last().unwrap()).unwrap(), last_status);
    assert_eq!(rustix::io::write(&aliases[0], &[0xa5]), Ok(1));
    let mut canary = [0];
    assert_eq!(rustix::io::read(&reader, &mut canary), Ok(1));
    assert_eq!(canary, [0xa5]);

    rustix::io::fcntl_setfd(&writer, FdFlags::CLOEXEC).unwrap();
    for alias in &aliases {
        rustix::io::fcntl_setfd(alias, FdFlags::CLOEXEC).unwrap();
    }
    drop(aliases);
    drop(writer);
    assert_eq!(rustix::io::read(&reader, &mut canary), Ok(0));
}

fn start_core() -> (StoragePoolV1, LinuxCoreSessionV1, OwnedChild) {
    let (source, expected) = own_build().unwrap();
    let executable =
        LinuxClientExecutableV1::stage_authorized_local_build(source, expected).unwrap();
    start_core_staged(executable)
}

fn start_core_staged(
    executable: LinuxClientExecutableV1,
) -> (StoragePoolV1, LinuxCoreSessionV1, OwnedChild) {
    let child = launch_staged(executable).expect("own-build child launch failed");
    start_core_child(child)
}

fn start_core_child(mut child: OwnedChild) -> (StoragePoolV1, LinuxCoreSessionV1, OwnedChild) {
    let identity = LocalTlsIdentityV1::core().unwrap();
    let mut attachment = [0; 16];
    getrandom::fill(&mut attachment).unwrap();
    assert!(attachment != [0; 16], "zero test attachment");
    let (pipes, child_pipes) = pipe_set();
    send_packet(
        child.bootstrap_fd().unwrap(),
        &public_packet(1, attachment, identity.public_identity()),
        &child_pipes.each_ref().map(AsFd::as_fd),
    )
    .unwrap();
    drop(child_pipes);
    let expected = child.peer_credentials().unwrap();
    let (bytes, fds) = receive_packet(child.bootstrap_fd().unwrap(), expected, 0).unwrap();
    assert!(fds.is_empty());
    let (echo, peer) = parse_public(&bytes, 2).unwrap();
    assert!(echo == attachment, "bootstrap attachment mismatch");
    child.retire_bootstrap();
    let protocol =
        LinuxProtocolOwnerV1::core(identity.bind_peer(peer).unwrap(), attachment, pipes).unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let core = LinuxCoreSessionV1::new(protocol, pool.attach().unwrap()).unwrap();
    (pool, core, child)
}

fn finish_diagnostics(core: &mut LinuxCoreSessionV1, child: &mut OwnedChild) {
    let began = Instant::now();
    let status = loop {
        live(began, RUN_LIMIT).expect("child diagnostic deadline");
        if let Some(status) = child.poll_exit().unwrap() {
            break status;
        }
        if core.poll_once().is_err() {
            // EOF may precede waitpid observation; require the actual exit.
            break reap(child).expect("child did not exit after channel loss");
        }
        pause();
    };
    assert!(status.success(), "child rejected encrypted diagnostic flow");
    assert!(child.poll_exit().unwrap().is_some());
    core.close();
}

fn renderer_attachment() -> (StoragePoolV1, LinuxClientAttachmentV1) {
    let child = launch().expect("renderer fixture launch failed");
    let mut pool = StoragePoolV1::new().unwrap();
    let attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    (pool, attachment)
}

fn reach_encrypted(attachment: &mut LinuxClientAttachmentV1) {
    let began = Instant::now();
    loop {
        live(began, RUN_LIMIT).expect("renderer fixture encryption deadline");
        assert!(
            attachment.poll_exit().unwrap().is_none(),
            "renderer fixture exited before encryption"
        );
        match attachment.poll_once().unwrap() {
            ClientAttachmentProgressV1::Encrypted => return,
            ClientAttachmentProgressV1::Starting => pause(),
        }
    }
}

fn assert_attachment_fenced_and_reaped(attachment: &mut LinuxClientAttachmentV1) {
    assert!(attachment.is_closed());
    assert!(attachment.poll_once().is_err());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
fn independent_child_keys_complete_real_diagnostics_views_and_retirement() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    // Each restart executes a new child and generates both sets of keys afresh.
    for _ in 0..2 {
        let (_pool, mut core, mut child) = start_core();
        finish_diagnostics(&mut core, &mut child);
    }
}

#[test]
fn owned_attachment_completes_three_encrypted_cycles_and_refuses_native_unlock() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    for confined in [false, true] {
        let child = if confined {
            launch_confined().unwrap()
        } else {
            launch().unwrap()
        };
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
        let began = Instant::now();
        let mut encrypted = false;
        let status = loop {
            live(began, RUN_LIMIT).expect("owned attachment diagnostic deadline");
            if let Some(status) = attachment.poll_exit().unwrap() {
                break status;
            }
            match attachment.poll_once() {
                Ok(ClientAttachmentProgressV1::Encrypted) => encrypted = true,
                Ok(ClientAttachmentProgressV1::Starting) => (),
                Err(_) => {
                    // The peer exits only after exact diagnostics, view/terminal
                    // retirement and Unavailable unlock. A killed peer is not success.
                    while attachment.poll_exit().unwrap().is_none() {
                        live(began, RUN_LIMIT).expect("owned child cleanup deadline");
                        pause();
                    }
                    break attachment.poll_exit().unwrap().unwrap();
                }
            }
            pause();
        };
        assert!(encrypted);
        assert!(status.success(), "owned child rejected diagnostic exchange");
        assert!(attachment.is_closed());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert!(attachment.poll_once().is_err());
    }
}

#[cfg(all(test, feature = "linux-core-profile-evidence"))]
mod profile_exit_tests {
    use super::*;
    use profiles::{NativeProfileAttachmentWatchV1, NativeProfileRegistryV1};

    #[derive(Clone, Copy)]
    enum Attempt {
        Observe,
        Poll,
        Finish,
    }

    fn refuse_and_reap(attachment: &mut LinuxClientAttachmentV1, attempt: Attempt) -> ExitStatus {
        match attempt {
            Attempt::Observe => assert!(attachment.is_profile_retiring().is_err()),
            Attempt::Poll => assert!(attachment.poll_profile_retirement().is_err()),
            Attempt::Finish => assert!(attachment.finish_profile_retirement().is_err()),
        }
        assert!(attachment.is_closed());
        assert!(attachment.is_profile_retiring().is_err());
        assert!(attachment.poll_profile_retirement().is_err());
        assert!(attachment.finish_profile_retirement().is_err());
        assert_attachment_fenced_and_reaped(attachment);
        let status = attachment.poll_exit().unwrap().unwrap();
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert_eq!(attachment.poll_exit().unwrap(), Some(status));
        assert!(attachment.finish_profile_retirement().is_err());
        status
    }

    fn profile_attachment(
        registry: &NativeProfileRegistryV1,
        pool: &mut StoragePoolV1,
    ) -> (LinuxClientAttachmentV1, NativeProfileAttachmentWatchV1) {
        let owner = registry.attach().unwrap();
        let watch = owner.observe_lifetime().unwrap();
        let child = launch().expect("own-build profile refusal child unavailable");
        let attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
            child,
            pool.attach().unwrap(),
            owner,
        );
        assert!(!attachment.is_closed());
        assert!(watch.observe().unwrap().selection().is_none());
        (attachment, watch)
    }

    #[test]
    fn diagnostic_unstarted_encrypted_and_closed_owners_cannot_issue_profile_exit() {
        let _serial = CORE_TEST_LOCK.lock().unwrap();
        for phase in ["unstarted", "encrypted", "closed"] {
            for attempt in [Attempt::Observe, Attempt::Poll, Attempt::Finish] {
                let (_pool, mut attachment) = renderer_attachment();
                if phase == "encrypted" {
                    reach_encrypted(&mut attachment);
                }
                assert!(attachment.poll_exit().unwrap().is_none());
                if phase == "closed" {
                    attachment.request_stop();
                }
                let status = refuse_and_reap(&mut attachment, attempt);
                assert!(
                    !status.success(),
                    "unfinished diagnostic child reported success"
                );
            }
        }
    }

    #[test]
    fn profile_unstarted_unsealed_and_pending_renderer_cannot_finish_or_drain() {
        let _serial = CORE_TEST_LOCK.lock().unwrap();
        // Empty configuration is real unselected registry ownership, not a
        // selected/native profile, injected terminal or cleanup-success input.
        let registry = NativeProfileRegistryV1::new(std::array::from_fn(|_| None)).unwrap();
        let mut pool = StoragePoolV1::new().unwrap();
        for phase in ["unstarted", "encrypted", "renderer-pending"] {
            for attempt in [Attempt::Poll, Attempt::Finish] {
                let (mut attachment, watch) = profile_attachment(&registry, &mut pool);
                if phase == "renderer-pending" {
                    attachment.defer_renderer_startup().unwrap();
                }
                if phase != "unstarted" {
                    reach_encrypted(&mut attachment);
                }
                // Ordinary profile availability is not a Detach milestone.
                assert_eq!(attachment.is_profile_retiring(), Ok(false));
                assert!(!attachment.is_closed());
                assert!(attachment.poll_exit().unwrap().is_none());
                let status = refuse_and_reap(&mut attachment, attempt);
                assert!(
                    !status.success(),
                    "premature finish manufactured successful exit"
                );
                assert!(
                    watch.observe().is_err(),
                    "refused core retained its registry lease"
                );
            }
        }
    }

    #[test]
    fn expired_profile_startup_is_not_retirement_and_keeps_exact_child_cleanup() {
        let _serial = CORE_TEST_LOCK.lock().unwrap();
        let registry = NativeProfileRegistryV1::new(std::array::from_fn(|_| None)).unwrap();
        let mut pool = StoragePoolV1::new().unwrap();
        let (mut attachment, watch) = profile_attachment(&registry, &mut pool);
        let began = Instant::now();
        attachment.defer_renderer_startup().unwrap();
        reach_encrypted(&mut attachment);
        assert_eq!(attachment.is_profile_retiring(), Ok(false));
        let (_, pidfd) = attachment.process_observation().unwrap();
        // Keep only this owned fixture child alive beyond the original clock;
        // no terminal state, time namespace or production allowance is injected.
        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP).unwrap();
        thread::sleep(
            (BOOTSTRAP_LIMIT + Duration::from_millis(50)).saturating_sub(began.elapsed()),
        );
        let mut events = [rustix::event::PollFd::new(
            &pidfd,
            rustix::event::PollFlags::IN,
        )];
        assert_eq!(
            rustix::event::poll(
                &mut events,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                })
            )
            .unwrap(),
            0,
            "expiry observation requires the exact still-live child"
        );
        // The same query was false before expiry; now it must fail and close.
        // Finish/poll then remain refused, with checked child cleanup retained.
        let status = refuse_and_reap(&mut attachment, Attempt::Observe);
        assert_eq!(status.signal(), Some(9));
        assert!(watch.observe().is_err());
    }

    #[test]
    fn exact_reaped_exit_zero_without_detach_cannot_issue_profile_exit() {
        let _serial = CORE_TEST_LOCK.lock().unwrap();
        let (mut pool, mut core, mut child) = start_core();
        // The existing own-build peer exits zero only after real diagnostics,
        // views, exact terminal retirement receipts and the refused Unlock.
        finish_diagnostics(&mut core, &mut child);
        let status = child.poll_exit().unwrap().unwrap();
        assert!(status.success());
        let registry = NativeProfileRegistryV1::new(std::array::from_fn(|_| None)).unwrap();
        let owner = registry.attach().unwrap();
        let watch = owner.observe_lifetime().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
            child,
            pool.attach().unwrap(),
            owner,
        );
        assert!(
            attachment.is_closed(),
            "an already exited child was admitted"
        );
        assert_eq!(refuse_and_reap(&mut attachment, Attempt::Finish), status);
        assert!(watch.observe().is_err());
    }
}

#[test]
fn renderer_startup_deferral_refuses_duplicate_progressed_and_missing_sequences() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();

    let (pool, mut attachment) = renderer_attachment();
    attachment.defer_renderer_startup().unwrap();
    assert!(attachment.defer_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
    drop(attachment);
    drop(pool);

    let (pool, mut attachment) = renderer_attachment();
    assert_eq!(
        attachment.poll_once().unwrap(),
        ClientAttachmentProgressV1::Starting
    );
    assert!(attachment.defer_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
    drop(attachment);
    drop(pool);

    let (pool, mut attachment) = renderer_attachment();
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
    drop(attachment);
    drop(pool);

    let (_pool, mut attachment) = renderer_attachment();
    attachment.defer_renderer_startup().unwrap();
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
}

#[test]
fn renderer_startup_completion_refuses_offer_and_reply_phases() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    for polls in [1, 2] {
        let (pool, mut attachment) = renderer_attachment();
        attachment.defer_renderer_startup().unwrap();
        let (_credentials, pidfd) = attachment.process_observation().unwrap();
        // Test-owned signaling freezes only this exact direct child; the pidfd
        // observation is not public caller authority.
        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP).unwrap();
        for _ in 0..polls {
            assert_eq!(
                attachment.poll_once().unwrap(),
                ClientAttachmentProgressV1::Starting
            );
        }
        assert!(attachment.complete_renderer_startup().is_err());
        assert_attachment_fenced_and_reaped(&mut attachment);
        drop(attachment);
        drop(pool);
    }
}

#[test]
fn renderer_startup_completion_is_once_only_after_live_encrypted_core() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (pool, mut attachment) = renderer_attachment();
    reach_encrypted(&mut attachment);
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
    drop(attachment);
    drop(pool);

    let (_pool, mut attachment) = renderer_attachment();
    attachment.defer_renderer_startup().unwrap();
    reach_encrypted(&mut attachment);
    attachment.complete_renderer_startup().unwrap();
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
}

#[test]
fn renderer_startup_completion_rechecks_revoked_pool_and_dead_child() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();

    let (mut pool, mut attachment) = renderer_attachment();
    attachment.defer_renderer_startup().unwrap();
    reach_encrypted(&mut attachment);
    pool.close();
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
    drop(attachment);
    drop(pool);

    let (_pool, mut attachment) = renderer_attachment();
    attachment.defer_renderer_startup().unwrap();
    reach_encrypted(&mut attachment);
    let (_credentials, pidfd) = attachment.process_observation().unwrap();
    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap();
    let began = Instant::now();
    let mut events = [rustix::event::PollFd::new(
        &pidfd,
        rustix::event::PollFlags::IN,
    )];
    while rustix::event::poll(
        &mut events,
        Some(&rustix::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .unwrap()
        == 0
    {
        live(began, Duration::from_secs(2)).expect("owned child death not observable");
        pause();
    }
    // No attachment poll occurs between the external owned-child observation
    // and completion: completion itself must recheck the same retained child.
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
}

#[test]
fn pending_renderer_startup_keeps_original_deadline_after_encryption() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (_pool, mut attachment) = renderer_attachment();
    let began = Instant::now();
    attachment.defer_renderer_startup().unwrap();
    reach_encrypted(&mut attachment);
    let (_credentials, pidfd) = attachment.process_observation().unwrap();
    for _ in 0..3 {
        assert_eq!(
            attachment.poll_once().unwrap(),
            ClientAttachmentProgressV1::Encrypted
        );
    }
    // Keep this exact owned child alive while the parent's original clock
    // expires; the peer's bounded diagnostic wait can end independently.
    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP).unwrap();
    thread::sleep((BOOTSTRAP_LIMIT + Duration::from_millis(50)).saturating_sub(began.elapsed()));
    let mut events = [rustix::event::PollFd::new(
        &pidfd,
        rustix::event::PollFlags::IN,
    )];
    assert_eq!(
        rustix::event::poll(
            &mut events,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .unwrap(),
        0,
        "late completion requires a still-live owned child"
    );
    // No attachment poll occurs after that liveness observation: completion
    // itself must consume the expired original deadline.
    assert!(attachment.complete_renderer_startup().is_err());
    assert_attachment_fenced_and_reaped(&mut attachment);
}

#[test]
fn completed_and_automatic_renderer_startup_survive_original_cutoff() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut owned = Vec::new();
    for deferred in [false, true] {
        let child = launch().expect("renderer fixture launch failed");
        let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
        if deferred {
            attachment.defer_renderer_startup().unwrap();
        }
        reach_encrypted(&mut attachment);
        if deferred {
            attachment.complete_renderer_startup().unwrap();
        }
        let (_credentials, pidfd) = attachment.process_observation().unwrap();
        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP).unwrap();
        owned.push((attachment, pidfd));
    }
    thread::sleep(BOOTSTRAP_LIMIT + Duration::from_millis(50));
    for (mut attachment, pidfd) in owned {
        assert_eq!(
            attachment.poll_once().unwrap(),
            ClientAttachmentProgressV1::Encrypted
        );
        // shutdown owns the stopped direct child and must not discard it merely
        // because the completed startup clock's original cutoff has elapsed.
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        drop(pidfd);
    }
}

#[test]
fn owned_attachment_stop_and_parent_drop_keep_child_cleanup_owned() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    for steps in [0, 1, 2] {
        let mut child = launch().unwrap();
        let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
        for _ in 0..steps {
            assert_eq!(
                attachment.poll_once().unwrap(),
                ClientAttachmentProgressV1::Starting
            );
        }
        attachment.request_stop();
        assert!(attachment.is_closed());
        assert!(attachment.poll_once().is_err());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        let mut events = [rustix::event::PollFd::new(
            &pidfd,
            rustix::event::PollFlags::IN,
        )];
        assert_eq!(
            rustix::event::poll(
                &mut events,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0
                })
            )
            .unwrap(),
            1
        );
    }
    let mut child = launch().unwrap();
    let pid = child.peer_credentials().unwrap().pid;
    let mut pool = StoragePoolV1::new().unwrap();
    let attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    drop(attachment);
    // Only the known owned direct child: ECHILD confirms the owner's Drop
    // performed the wait in this controlled exclusive-reaper test embedding.
    assert!(matches!(
        rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::NOHANG),
        Err(Errno::CHILD)
    ));
}

#[test]
fn owned_attachment_original_deadline_refuses_a_live_stopped_child() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
    // Stop only our newly owned test child, never an OS desktop/session.
    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP).unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    for _ in 0..2 {
        assert_eq!(
            attachment.poll_once().unwrap(),
            ClientAttachmentProgressV1::Starting
        );
    }
    thread::sleep(Duration::from_millis(5050));
    assert!(
        attachment.poll_exit().unwrap().is_none(),
        "deadline requires a live child"
    );
    assert!(attachment.poll_once().is_err());
    assert!(attachment.is_closed());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
fn owned_attachment_refuses_child_exit_and_revoked_storage_before_bootstrap() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    for fault in ["child", "storage"] {
        let mut child = launch().unwrap();
        let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
        if fault == "child" {
            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap();
            let began = Instant::now();
            let mut events = [rustix::event::PollFd::new(
                &pidfd,
                rustix::event::PollFlags::IN,
            )];
            while rustix::event::poll(
                &mut events,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )
            .unwrap()
                == 0
            {
                live(began, Duration::from_secs(2)).unwrap();
                pause();
            }
        } else {
            pool.close();
        }
        assert!(attachment.poll_once().is_err());
        assert!(attachment.is_closed());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    }
}

#[test]
fn owned_attachment_deadline_is_not_reset_by_later_tls_construction() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
    // This controlled fixture retains a readiness-only alias of the bootstrap;
    // it neither reads bytes nor supplies a reply. Not an alias-exclusion proof.
    let bootstrap = rustix::io::fcntl_dupfd_cloexec(child.bootstrap_fd().unwrap(), 3).unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let began = Instant::now();
    let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    for _ in 0..2 {
        assert_eq!(
            attachment.poll_once().unwrap(),
            ClientAttachmentProgressV1::Starting
        );
    }
    let mut events = [rustix::event::PollFd::new(
        &bootstrap,
        rustix::event::PollFlags::IN,
    )];
    while rustix::event::poll(
        &mut events,
        Some(&rustix::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .unwrap()
        == 0
    {
        live(began, Duration::from_secs(1)).unwrap();
        pause();
    }
    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP).unwrap();
    drop(bootstrap);
    thread::sleep(Duration::from_secs(2));
    live(began, Duration::from_secs(3)).unwrap();
    // The reply has arrived, but the parent has not constructed TLS yet. Its
    // next two polls adopt the reply and drive incomplete TLS with a stopped peer.
    let before_tls = Instant::now();
    assert_eq!(
        attachment.poll_once().unwrap(),
        ClientAttachmentProgressV1::Starting
    );
    assert_eq!(
        attachment.poll_once().unwrap(),
        ClientAttachmentProgressV1::Starting
    );
    thread::sleep(Duration::from_millis(5050).saturating_sub(began.elapsed()));
    // This lower bound precedes the actual TLS clock capture. A stall inside
    // either construction/progress poll cannot make an expired TLS clock pass.
    assert!(before_tls.elapsed() < Duration::from_secs(4));
    assert!(attachment.poll_exit().unwrap().is_none());
    assert!(attachment.poll_once().is_err());
    assert!(before_tls.elapsed() < Duration::from_secs(4));
    assert!(attachment.is_closed());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
fn owned_attachment_revokes_encrypted_core_on_storage_or_child_loss() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    for fault in ["storage", "child"] {
        let mut child = launch().unwrap();
        let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
        let began = Instant::now();
        while attachment.poll_once().unwrap() != ClientAttachmentProgressV1::Encrypted {
            live(began, Duration::from_secs(5)).unwrap();
            pause();
        }
        if fault == "storage" {
            pool.close();
        } else {
            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap();
            let mut events = [rustix::event::PollFd::new(
                &pidfd,
                rustix::event::PollFlags::IN,
            )];
            while rustix::event::poll(
                &mut events,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )
            .unwrap()
                == 0
            {
                live(began, Duration::from_secs(5)).unwrap();
                pause();
            }
        }
        assert!(attachment.poll_once().is_err());
        assert!(attachment.is_closed());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    }
}

#[test]
fn attachment_process_observation_never_replaces_child_and_pristine_check_fences() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    let expected = child.peer_credentials().unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    attachment.require_unstarted().unwrap();
    let (credentials, pidfd) = attachment.process_observation().unwrap();
    assert_eq!(credentials, expected);
    let mut events = [rustix::event::PollFd::new(
        &pidfd,
        rustix::event::PollFlags::IN,
    )];
    assert_eq!(
        rustix::event::poll(
            &mut events,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0
            })
        )
        .unwrap(),
        0
    );
    assert_eq!(
        attachment.poll_once().unwrap(),
        ClientAttachmentProgressV1::Starting
    );
    // Observation remains available to a running supervisor, but the same
    // progressed owner cannot newly enter supervised startup.
    assert_eq!(attachment.process_observation().unwrap().0, expected);
    assert!(attachment.require_unstarted().is_err());
    assert!(attachment.is_closed());
    assert!(attachment.process_observation().is_err());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert_eq!(
        rustix::event::poll(
            &mut events,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0
            })
        )
        .unwrap(),
        1
    );
}

// Only this newly created private test directory is owned. Never mutate the
// Cargo artifact or remove a broad temporary root; cleanup is exact and bounded.
struct SourceFixture {
    path: PathBuf,
    cleaned: bool,
}
impl SourceFixture {
    fn new() -> Self {
        for _ in 0..8 {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let name = format!("{:032x}", u128::from_be_bytes(random));
            let path = std::env::temp_dir().join(format!("wbg-client-source-{name}"));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    return Self {
                        path,
                        cleaned: false,
                    };
                }
                Err(error) => assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::AlreadyExists,
                    "private source fixture unavailable"
                ),
            }
        }
        panic!("private source fixture reservation refused")
    }
    fn file(&self) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join("source"))
            .expect("private source fixture open refused")
    }
    fn cleanup(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        for name in ["source", "retired"] {
            if let Err(error) = std::fs::remove_file(self.path.join(name))
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(());
            }
        }
        std::fs::remove_dir(&self.path).map_err(|_| ())?;
        self.cleaned = true;
        Ok(())
    }
}
impl Drop for SourceFixture {
    fn drop(&mut self) {
        if self.cleanup().is_err() {
            eprintln!("TEST_SOURCE_FIXTURE_CLEANUP_INCOMPLETE");
        }
    }
}

#[test]
fn sealed_child_survives_source_inode_mutation_and_path_replacement() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut fixture = SourceFixture::new();
    let (source, expected) = own_build().unwrap();
    let mut original = fixture.file();
    let mut buffer = [0; 16 * 1024];
    let length = source.metadata().unwrap().len();
    let mut offset = 0;
    while offset < length {
        let request = usize::try_from(length - offset).unwrap().min(buffer.len());
        let count = source.read_at(&mut buffer[..request], offset).unwrap();
        assert!(count > 0);
        original.write_all(&buffer[..count]).unwrap();
        offset += u64::try_from(count).unwrap();
    }
    let executable = LinuxClientExecutableV1::stage_authorized_local_build(
        original.try_clone().unwrap(),
        expected,
    )
    .unwrap();
    std::fs::rename(fixture.path.join("source"), fixture.path.join("retired")).unwrap();
    let mut replacement = fixture.file();
    replacement
        .write_all(b"invalid replacement, never executed")
        .unwrap();
    original.write_all_at(b"invalid changed inode", 0).unwrap();
    original.set_len(21).unwrap();
    // Both possible mutable execution targets now contain non-ELF bytes.
    let mut changed = [0; 4];
    original.read_exact_at(&mut changed, 0).unwrap();
    assert_eq!(&changed, b"inva");
    replacement.read_exact_at(&mut changed, 0).unwrap();
    assert_eq!(&changed, b"inva");
    drop(original);
    drop(replacement);
    drop(source);
    let (_pool, mut core, mut child) = start_core_staged(executable);
    finish_diagnostics(&mut core, &mut child);
    // Require checked cleanup on success, not merely best-effort Drop output.
    drop(child);
    fixture
        .cleanup()
        .expect("private source fixture cleanup incomplete");
    assert!(!fixture.path.try_exists().unwrap());
}

#[test]
fn child_death_before_pairing_revokes_core_and_is_reaped() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let (_pool, mut core, mut child) = start_core();
    assert!(
        child.poll_exit().unwrap().is_none(),
        "child exited before kill cut"
    );
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
    let status = child.poll_exit().unwrap().unwrap();
    assert_eq!(
        status.signal(),
        Some(9),
        "kill cut must not pass on natural refusal"
    );
    assert!(child.poll_exit().unwrap().is_some());
    assert!(core.poll_once().is_err());
    assert!(core.is_closed());
}

#[test]
fn real_child_refuses_malformed_bootstrap_and_excess_descriptors() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let identity = LocalTlsIdentityV1::core().unwrap();
    for fault in 0..5 {
        let mut child = launch().unwrap();
        let (_unused, pipes) = pipe_set();
        let mut bytes = public_packet(1, [0x61; 16], identity.public_identity());
        let mut refs: Vec<_> = pipes.iter().map(AsFd::as_fd).collect();
        match fault {
            0 => bytes[0] ^= 1,
            1 => bytes.push(0),
            2 => refs.extend(pipes.iter().map(AsFd::as_fd)),
            3 => refs = vec![pipes[0].as_fd(); 4],
            4 => refs.truncate(3),
            _ => unreachable!(),
        }
        send_packet(child.bootstrap_fd().unwrap(), &bytes, &refs).unwrap();
        let status = reap(&mut child).unwrap();
        assert_eq!(
            status.code(),
            Some(71),
            "malformed bootstrap was not refused"
        );
        assert!(child.poll_exit().unwrap().is_some());
    }
}

#[test]
fn rejected_ancillary_data_closes_every_received_pipe_writer() {
    for fault in 0..6 {
        let (sender, receiver) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        rustix::net::sockopt::set_socket_passcred(&receiver, fault != 1).unwrap();
        let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        let count = match fault {
            3 => 8,
            4 => 0,
            _ => 1,
        };
        let bytes = if fault == 2 {
            vec![0; MAX_PACKET + 1]
        } else {
            vec![1]
        };
        send_packet(&sender, &bytes, &[writer.as_fd(); 8][..count]).unwrap();
        drop(writer);
        let mut expected = credentials(getpid());
        if fault == 0 {
            expected.uid = Uid::from_raw(if getuid().as_raw() == 1 { 2 } else { 1 });
        }
        let expected_fds = match fault {
            4 => 4,
            5 => 0,
            _ => 1,
        };
        assert!(receive_packet(&receiver, expected, expected_fds).is_err());
        // EOF proves the sent reference and every accepted/truncated/rejected
        // duplicate writer are closed, not merely absent from a returned Vec.
        assert_eq!(rustix::io::read(&reader, &mut [0; 1]), Ok(0));
    }
}

#[test]
fn sender_credentials_and_received_cloexec_are_observed_not_assumed() {
    let (sender, receiver) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    rustix::net::sockopt::set_socket_passcred(&receiver, true).unwrap();
    let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
    send_packet(&sender, &[1], &[writer.as_fd()]).unwrap();
    drop(writer);
    let (_, fds) = receive_packet(&receiver, credentials(getpid()), 1).unwrap();
    assert!(fcntl_getfd(&fds[0]).unwrap().contains(FdFlags::CLOEXEC));
    assert_eq!(rustix::io::read(&reader, &mut [0; 1]), Err(Errno::AGAIN));
    drop(fds);
    assert_eq!(rustix::io::read(&reader, &mut [0; 1]), Ok(0));
}

#[test]
fn dropping_parent_bootstrap_refuses_and_reaps_waiting_child() {
    let _serial = CORE_TEST_LOCK.lock().unwrap();
    let mut child = launch().unwrap();
    child.retire_bootstrap();
    assert!(child.bootstrap_fd().is_err());
    assert_eq!(reap(&mut child).unwrap().code(), Some(71));
    assert!(child.poll_exit().unwrap().is_some());
}

#[test]
fn public_bootstrap_parser_refuses_truncation_wrong_role_bounds_and_trailing_bytes() {
    let identity = LocalTlsIdentityV1::core().unwrap();
    let bytes = public_packet(1, [0x62; 16], identity.public_identity());
    assert!(parse_public(&bytes, 1).is_ok());
    for end in 0..bytes.len() {
        assert!(parse_public(&bytes[..end], 1).is_err());
    }
    assert!(parse_public(&bytes, 2).is_err());
    assert!(parse_public(&bytes, 0).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(parse_public(&trailing, 1).is_err());
    let mut zero = bytes.clone();
    zero[DOMAIN.len() + 1..DOMAIN.len() + 17].fill(0);
    assert!(parse_public(&zero, 1).is_err());
    let prefix = DOMAIN.len() + 17;
    for size in [0_u16, 4097, u16::MAX] {
        let mut bad = bytes.clone();
        bad[prefix..prefix + 2].copy_from_slice(&size.to_be_bytes());
        assert!(parse_public(&bad, 1).is_err());
    }
}
