//! Own-build renderer-side protocol interoperability, not an admitted display.
#![cfg(all(target_os = "linux", feature = "linux-gui-peer-tests"))]
#![forbid(unsafe_code)]
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{FileType, fstat, makedev},
    io::Errno,
    net::{SendAncillaryBuffer, SendFlags, sendmsg},
    process::{Signal, WaitId, WaitIdOptions, pidfd_send_signal, waitid},
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{IoSlice, Read},
    os::unix::process::ExitStatusExt,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{
    ClientAttachmentProgressV1, ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1,
    LinuxClientExecutableV1, StoragePoolV1,
};

static SERIAL: Mutex<()> = Mutex::new(());
fn staged(path: &str) -> LinuxClientExecutableV1 {
    let source = File::open(path).unwrap();
    let mut read = source.try_clone().unwrap();
    let mut hash = Sha256::new();
    let mut buffer = [0; 16_384];
    let mut total = 0_u64;
    loop {
        let n = read.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        total += n as u64;
        assert!(total <= 64 * 1024 * 1024);
        hash.update(&buffer[..n]);
    }
    assert!(total >= 64);
    drop(read);
    LinuxClientExecutableV1::stage_authorized_local_build(source, hash.finalize().into()).unwrap()
}
fn child(confined: bool) -> LinuxClientChildV1 {
    timed_child(confined).0
}
fn timed_child(confined: bool) -> (LinuxClientChildV1, Instant) {
    let peer = staged(env!("CARGO_BIN_EXE_wobbegong-gui-peer-fixture"));
    if confined {
        let trampoline = staged(env!("CARGO_BIN_EXE_wobbegong-client-exec-evidence"));
        let began = Instant::now();
        (
            LinuxClientChildV1::spawn_authorized_confined_local_peer(peer, trampoline).unwrap(),
            began,
        )
    } else {
        let began = Instant::now();
        (
            LinuxClientChildV1::spawn_authorized_local_peer(peer).unwrap(),
            began,
        )
    }
}
fn pause() {
    thread::sleep(Duration::from_millis(1));
}
fn initialized(child: &mut LinuxClientChildV1) {
    let began = Instant::now();
    let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get();
    loop {
        assert!(
            child.poll_exit().unwrap().is_none(),
            "peer entry refused before bootstrap capture"
        );
        if let Ok(file) = File::open(format!("/proc/{pid}/fd/0")) {
            let stat = fstat(file).unwrap();
            if FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice
                && stat.st_rdev == makedev(1, 3)
            {
                assert!(child.poll_exit().unwrap().is_none());
                return;
            }
        }
        assert!(began.elapsed() < Duration::from_secs(2));
        pause();
    }
}
fn refusal(child: &mut LinuxClientChildV1, began: Instant, limit: Duration) {
    loop {
        if let Some(status) = child.poll_exit().unwrap() {
            assert_eq!(status.code(), Some(71));
            break;
        }
        assert!(began.elapsed() < limit);
        pause();
    }
    assert!(began.elapsed() < limit);
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
}

fn take_fixture_stop(pidfd: BorrowedFd<'_>) -> bool {
    // Consume only this exact child's stop event, never an exit/reaping event.
    // Consuming the first stop prevents confusing it with the second rendezvous.
    let Some(status) = waitid(
        WaitId::PidFd(pidfd),
        WaitIdOptions::STOPPED | WaitIdOptions::NOHANG,
    )
    .unwrap() else {
        return false;
    };
    assert_eq!(status.stopping_signal(), Some(Signal::STOP.as_raw()));
    true
}

fn held_after_local_retirement(
    confined: bool,
) -> (LinuxClientAttachmentV1, StoragePoolV1, OwnedFd, Instant) {
    let mut child = child(confined);
    initialized(&mut child);
    let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut owner = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut encrypted = false;
    loop {
        assert!(Instant::now() < deadline);
        assert!(
            owner.poll_exit().unwrap().is_none(),
            "premature fixture exit"
        );
        if take_fixture_stop(pidfd.as_fd()) {
            break;
        }
        match owner.poll_once().expect("live diagnostic protocol") {
            ClientAttachmentProgressV1::Encrypted => encrypted = true,
            ClientAttachmentProgressV1::Starting => (),
        }
        pause();
    }
    assert!(encrypted);
    // First stop: all peer protocol assertions completed, but transport is open.
    assert_eq!(
        owner.poll_once().unwrap(),
        ClientAttachmentProgressV1::Encrypted
    );
    assert!(!owner.is_closed());
    pidfd_send_signal(&pidfd, Signal::CONT).unwrap();
    loop {
        assert!(Instant::now() < deadline);
        assert!(
            owner.poll_exit().unwrap().is_none(),
            "premature fixture exit"
        );
        if take_fixture_stop(pidfd.as_fd()) {
            break;
        }
        // Deliberately do not drive IPC after the first test-only stop. The
        // fixture now checks local closed APIs and reaches the second stop.
        pause();
    }
    assert!(!owner.is_closed());
    (owner, pool, pidfd, deadline)
}

#[test]
fn own_build_peer_uses_runtime_bootstrap_encrypted_views_and_refuses_unlock() {
    let _serial = SERIAL.lock().unwrap();
    for confined in [false, true] {
        let (mut owner, _pool, pidfd, deadline) = held_after_local_retirement(confined);
        pidfd_send_signal(&pidfd, Signal::CONT).unwrap();
        loop {
            assert!(Instant::now() < deadline);
            if let Some(status) = owner.poll_exit().unwrap() {
                assert!(
                    status.success(),
                    "GUI peer terminal outcome: confined={confined} code={:?} signal={:?}",
                    status.code(),
                    status.signal()
                );
                break;
            }
            pause();
        }
        assert!(owner.is_closed());
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    }
}

#[test]
fn closed_peer_transport_is_terminal_even_before_process_exit() {
    let _serial = SERIAL.lock().unwrap();
    for confined in [false, true] {
        let (mut owner, _pool, _pidfd, deadline) = held_after_local_retirement(confined);
        // Second stop: this exact child is live, and all closed-API assertions
        // have completed. The original supervisor must still reject its EOF.
        assert!(owner.poll_exit().unwrap().is_none());
        assert!(owner.poll_once().is_err());
        assert!(owner.is_closed());
        assert!(owner.poll_once().is_err(), "transport loss is sticky");
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert_eq!(owner.poll_exit().unwrap().unwrap().signal(), Some(9));
        assert!(Instant::now() < deadline);
    }
}

#[test]
fn bootstrap_eof_and_missing_rights_refuse_before_normal_startup_expiry() {
    let _serial = SERIAL.lock().unwrap();
    for eof in [false, true] {
        let (mut child, began) = timed_child(false);
        initialized(&mut child);
        if eof {
            child.retire_bootstrap();
        } else {
            let mut ancillary = SendAncillaryBuffer::new(&mut []);
            assert_eq!(
                sendmsg(
                    child.bootstrap_fd().unwrap(),
                    &[IoSlice::new(b"not-an-offer")],
                    &mut ancillary,
                    SendFlags::DONTWAIT | SendFlags::NOSIGNAL
                ),
                Ok(12)
            );
        }
        refusal(&mut child, began, Duration::from_secs(2));
    }
}

#[test]
fn missing_offer_deadline_is_finite_and_does_not_invoke_a_plaintext_fallback() {
    let _serial = SERIAL.lock().unwrap();
    let (mut child, began) = timed_child(false);
    initialized(&mut child);
    thread::sleep(Duration::from_secs(2));
    assert!(child.poll_exit().unwrap().is_none());
    let mut bytes = [0; 32];
    assert_eq!(
        rustix::io::read(child.bootstrap_fd().unwrap(), &mut bytes),
        Err(Errno::AGAIN)
    );
    refusal(&mut child, began, Duration::from_secs(7));
    assert!(began.elapsed() >= Duration::from_secs(5));
}

#[test]
fn owned_stop_after_offer_transmission_retains_checked_peer_cleanup() {
    let _serial = SERIAL.lock().unwrap();
    let mut child = child(false);
    initialized(&mut child);
    let mut pool = StoragePoolV1::new().unwrap();
    let mut owner = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    let began = Instant::now();
    // Create/send only the core offer. This case claims owned SIGKILL cleanup,
    // not a witnessed child TLS phase or peer-detected parent transport loss.
    owner.poll_once().unwrap();
    owner.poll_once().unwrap();
    owner.request_stop();
    assert!(owner.is_closed());
    assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert_eq!(owner.poll_exit().unwrap().unwrap().signal(), Some(9));
    assert!(began.elapsed() < Duration::from_secs(2));
}

#[test]
fn genuine_pending_tls_detects_closed_core_pipes_before_startup_timeout() {
    use rustix::{
        fd::AsFd,
        net::SendAncillaryMessage,
        pipe::{PipeFlags, pipe_with},
    };
    use std::mem::MaybeUninit;
    let _serial = SERIAL.lock().unwrap();
    // Origin precedes child exec/clock capture, not later key/pipe setup. Slow
    // setup cannot let the peer's ordinary five-second startup expiry pass.
    let (mut child, began) = timed_child(false);
    initialized(&mut child);
    let identity = channel::LocalTlsIdentityV1::core().unwrap();
    let attachment = [0x61; 16];
    let mut offer = b"org.wobbegong.client.public-bootstrap.v1".to_vec();
    offer.push(1);
    offer.extend_from_slice(&attachment);
    for cert in [
        identity.public_identity().root_der(),
        identity.public_identity().leaf_der(),
    ] {
        offer.extend_from_slice(&u16::try_from(cert.len()).unwrap().to_be_bytes());
        offer.extend_from_slice(cert);
    }
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (ci, go) = pipe_with(flags).unwrap();
    let (gi, co) = pipe_with(flags).unwrap();
    let (di, gdo) = pipe_with(flags).unwrap();
    let (gdi, d_o) = pipe_with(flags).unwrap();
    let ends = [gi, go, gdi, gdo];
    let refs = ends.each_ref().map(AsFd::as_fd);
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    assert!(ancillary.push(SendAncillaryMessage::ScmRights(&refs)));
    assert_eq!(
        sendmsg(
            child.bootstrap_fd().unwrap(),
            &[IoSlice::new(&offer)],
            &mut ancillary,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL
        ),
        Ok(offer.len())
    );
    drop(ends);
    let mut reply = [0; 8192 + 64];
    loop {
        match rustix::io::read(child.bootstrap_fd().unwrap(), &mut reply) {
            Ok(n) => {
                let domain = b"org.wobbegong.client.public-bootstrap.v1";
                assert!(n > domain.len() + 17 + 4);
                assert!(reply[..n].starts_with(domain));
                assert_eq!(reply[domain.len()], 2);
                assert_eq!(&reply[domain.len() + 1..domain.len() + 17], &attachment);
                break;
            }
            Err(Errno::AGAIN) => (),
            other => panic!("expected a bounded public peer reply: {other:?}"),
        }
        assert!(began.elapsed() < Duration::from_secs(1));
        pause();
    }
    // Actual TLS bytes on the control lane prove the runtime left public
    // bootstrap. The test supplies no server TLS response or plaintext fallback.
    let mut tls = [0; 5];
    loop {
        match rustix::io::read(&ci, &mut tls) {
            Ok(n) => {
                assert!(n > 0);
                assert_eq!(tls[0], 22);
                break;
            }
            Err(Errno::AGAIN) => (),
            other => panic!("expected pending TLS bytes: {other:?}"),
        }
        assert!(began.elapsed() < Duration::from_secs(1));
        pause();
    }
    assert!(child.poll_exit().unwrap().is_none());
    drop((ci, co, di, d_o));
    child.retire_bootstrap();
    refusal(&mut child, began, Duration::from_secs(2));
}

#[test]
fn legacy_gui_entry_refuses_the_explicit_trusted_desktop_launch_profile() {
    let _serial = SERIAL.lock().unwrap();
    let peer = staged(env!("CARGO_BIN_EXE_wobbegong-gui-peer-fixture"));
    let desktop = wobbegong_secure_client_session::TrustedDesktopWaylandV1::new(
        "/synthetic-fixture/wayland-0",
    )
    .unwrap();
    let began = Instant::now();
    let mut child =
        LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(peer, &desktop).unwrap();
    refusal(&mut child, began, Duration::from_secs(2));
}

#[test]
fn wrong_launcher_context_is_rejected_before_the_missing_offer_deadline() {
    use rustix::{
        fd::AsRawFd,
        net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt},
    };
    use std::process::{Child, Command, Stdio};
    struct Owned(Child);
    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let began = Instant::now();
            while began.elapsed() < Duration::from_secs(2) {
                if self.0.try_wait().ok().flatten().is_some() {
                    return;
                }
                pause();
            }
        }
    }
    let _serial = SERIAL.lock().unwrap();
    for fault in [
        "argv",
        "environment",
        "cwd",
        "stdout",
        "stderr",
        "passcred",
        "blocking",
        "stream",
    ] {
        let executable = staged(env!("CARGO_BIN_EXE_wobbegong-gui-peer-fixture"));
        let kind = if fault == "stream" {
            SocketType::STREAM
        } else {
            SocketType::SEQPACKET
        };
        let flags = if fault == "blocking" {
            SocketFlags::CLOEXEC
        } else {
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK
        };
        let (_parent, socket) = socketpair(AddressFamily::UNIX, kind, flags, None).unwrap();
        sockopt::set_socket_passcred(&socket, fault != "passcred").unwrap();
        // Deliberately malformed, independently authorized own-build launch.
        // This is not a new runtime caller-argv/environment interface.
        let mut command = Command::new(format!(
            "/proc/self/fd/{}",
            executable.executable_fd().as_raw_fd()
        ));
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(socket))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        match fault {
            "argv" => {
                command.arg("--invalid-test-entry");
            }
            "environment" => {
                command.env("WOBBEGONG_TEST_INVALID_ENTRY", "1");
            }
            "cwd" => {
                command.current_dir("/tmp");
            }
            "stdout" => {
                command.stdout(Stdio::piped());
            }
            "stderr" => {
                command.stderr(Stdio::piped());
            }
            _ => (),
        }
        let began = Instant::now();
        let mut child = Owned(command.spawn().unwrap());
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert_eq!(status.code(), Some(71), "{fault}");
                break;
            }
            assert!(began.elapsed() < Duration::from_secs(2), "{fault}");
            pause();
        }
        assert!(began.elapsed() < Duration::from_secs(2), "{fault}");
    }
}
