//! Owned-child composition of the encrypted renderer-startup suite.
#![cfg(all(
    target_os = "linux",
    feature = "linux-gui-peer-tests",
    feature = "linux-renderer-startup-evidence"
))]
#![forbid(unsafe_code)]

use rustix::process::{Signal, WaitId, WaitIdOptions, pidfd_send_signal, waitid};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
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
    let mut bytes = [0; 16_384];
    let mut total = 0_u64;
    loop {
        let count = read.read(&mut bytes).unwrap();
        if count == 0 {
            break;
        }
        total += count as u64;
        assert!(total <= 64 * 1024 * 1024);
        hash.update(&bytes[..count]);
    }
    drop(read);
    LinuxClientExecutableV1::stage_authorized_local_build(source, hash.finalize().into()).unwrap()
}

fn child(renderer: bool, confined: bool) -> LinuxClientChildV1 {
    let peer = staged(if renderer {
        env!("CARGO_BIN_EXE_wobbegong-renderer-peer-fixture")
    } else {
        env!("CARGO_BIN_EXE_wobbegong-gui-peer-fixture")
    });
    if confined {
        let trampoline = staged(env!("CARGO_BIN_EXE_wobbegong-client-exec-evidence"));
        LinuxClientChildV1::spawn_authorized_confined_local_peer(peer, trampoline).unwrap()
    } else {
        LinuxClientChildV1::spawn_authorized_local_peer(peer).unwrap()
    }
}

fn stopped(pidfd: BorrowedFd<'_>) -> bool {
    // Consume only the stop observation, never the exit owned by attachment.
    let status = waitid(
        WaitId::PidFd(pidfd),
        WaitIdOptions::STOPPED | WaitIdOptions::NOHANG,
    )
    .unwrap();
    if let Some(status) = status {
        assert_eq!(status.stopping_signal(), Some(Signal::STOP.as_raw()));
        true
    } else {
        false
    }
}

fn drive_until_diagnostics(child: &mut LinuxClientAttachmentV1, deadline: Instant) -> OwnedFd {
    let (_, pidfd) = child.process_observation().unwrap();
    loop {
        assert!(Instant::now() < deadline);
        assert!(child.poll_exit().unwrap().is_none());
        if stopped(pidfd.as_fd()) {
            return pidfd;
        }
        child.poll_once().unwrap();
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
}

fn wait_until_closed_child_stops(
    child: &mut LinuxClientAttachmentV1,
    pidfd: BorrowedFd<'_>,
    deadline: Instant,
) {
    // After the first stop the peer may close IPC. Do not poll that channel in
    // the positive flow until the direct child has actually exited successfully.
    loop {
        assert!(Instant::now() < deadline);
        assert!(child.poll_exit().unwrap().is_none());
        if stopped(pidfd) {
            return;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
}

fn drive_until_exit(child: &mut LinuxClientAttachmentV1, deadline: Instant) {
    loop {
        assert!(Instant::now() < deadline);
        if let Some(status) = child.poll_exit().unwrap() {
            assert!(
                status.success(),
                "diagnostics require actual child exit zero: {status:?}"
            );
            return;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn owned_child_renderer_startup_reports_accepts_and_reaches_encrypted() {
    let _serial = SERIAL.lock().unwrap();
    for confined in [false, true] {
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment =
            LinuxClientAttachmentV1::start(child(true, confined), pool.attach().unwrap());
        attachment.require_peer_renderer_startup().unwrap();
        assert_eq!(
            attachment.accept_peer_renderer_setup().unwrap(),
            wobbegong_secure_client_session::ProtocolQueueResultV1::NotReady
        );
        let began = Instant::now();
        let mut accepted = false;
        let mut encrypted = false;
        while began.elapsed() < Duration::from_secs(12) {
            if !accepted && attachment.peer_renderer_setup_received().unwrap() {
                assert_eq!(
                    attachment.poll_once().unwrap(),
                    ClientAttachmentProgressV1::Starting
                );
                assert_eq!(
                    attachment.accept_peer_renderer_setup().unwrap(),
                    wobbegong_secure_client_session::ProtocolQueueResultV1::Queued
                );
                accepted = true;
            }
            match attachment.poll_once() {
                Ok(ClientAttachmentProgressV1::Encrypted) => {
                    encrypted = true;
                    break;
                }
                Ok(ClientAttachmentProgressV1::Starting) => (),
                Err(_) => break,
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(accepted && encrypted);
        let deadline = began + Duration::from_secs(12);
        let pidfd = drive_until_diagnostics(&mut attachment, deadline);
        pidfd_send_signal(&pidfd, Signal::CONT).unwrap();
        wait_until_closed_child_stops(&mut attachment, pidfd.as_fd(), deadline);
        assert!(!attachment.is_closed());
        pidfd_send_signal(&pidfd, Signal::CONT).unwrap();
        drive_until_exit(&mut attachment, began + Duration::from_secs(12));
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert!(attachment.poll_exit().unwrap().unwrap().success());
    }
}

#[test]
fn completed_renderer_with_closed_channel_and_live_child_is_refused_and_reaped() {
    let _serial = SERIAL.lock().unwrap();
    for confined in [false, true] {
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment =
            LinuxClientAttachmentV1::start(child(true, confined), pool.attach().unwrap());
        attachment.require_peer_renderer_startup().unwrap();
        let began = Instant::now();
        while !attachment.peer_renderer_setup_received().unwrap() {
            assert_eq!(
                attachment.poll_once().unwrap(),
                ClientAttachmentProgressV1::Starting
            );
            assert!(began.elapsed() < Duration::from_secs(12));
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            attachment.accept_peer_renderer_setup().unwrap(),
            wobbegong_secure_client_session::ProtocolQueueResultV1::Queued
        );
        while attachment.poll_once().unwrap() != ClientAttachmentProgressV1::Encrypted {
            assert!(began.elapsed() < Duration::from_secs(12));
            thread::sleep(Duration::from_millis(1));
        }
        let deadline = began + Duration::from_secs(12);
        let pidfd = drive_until_diagnostics(&mut attachment, deadline);
        pidfd_send_signal(&pidfd, Signal::CONT).unwrap();
        wait_until_closed_child_stops(&mut attachment, pidfd.as_fd(), deadline);
        assert!(!attachment.is_closed());
        assert!(attachment.poll_exit().unwrap().is_none());
        assert!(attachment.poll_once().is_err());
        assert!(attachment.is_closed());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        let status = attachment.poll_exit().unwrap().unwrap();
        assert_eq!(status.signal(), Some(9));
        assert!(!status.success());
        assert!(attachment.poll_once().is_err());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert_eq!(attachment.poll_exit().unwrap(), Some(status));
    }
}

#[test]
fn withheld_acceptance_retains_original_deadline_and_checked_child_cleanup() {
    let _serial = SERIAL.lock().unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let child = child(true, false);
    let began = Instant::now();
    // The fixture delays its GUI clock capture by one fixed second. This
    // attachment must expire before that later GUI/TLS allowance can elapse.
    let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    attachment.require_peer_renderer_startup().unwrap();
    let mut observed = false;
    while began.elapsed() < Duration::from_secs(3) {
        if attachment.peer_renderer_setup_received().unwrap() {
            observed = true;
            break;
        }
        if attachment.poll_once().is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert!(observed);
    loop {
        assert!(attachment.poll_exit().unwrap().is_none());
        match attachment.poll_once() {
            Ok(ClientAttachmentProgressV1::Starting) => (),
            Ok(ClientAttachmentProgressV1::Encrypted) => {
                panic!("unaccepted startup enabled commands")
            }
            Err(_) => break,
        }
        assert!(began.elapsed() < Duration::from_secs(7));
        thread::sleep(Duration::from_millis(1));
    }
    assert!(began.elapsed() >= Duration::from_secs(5));
    assert!(began.elapsed() < Duration::from_millis(5700));
    assert!(attachment.accept_peer_renderer_setup().is_err());
    assert!(attachment.is_closed());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
}

#[test]
fn duplicate_peer_renderer_startup_selection_is_terminal() {
    let _serial = SERIAL.lock().unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut attachment = LinuxClientAttachmentV1::start(child(true, false), pool.attach().unwrap());
    attachment.require_peer_renderer_startup().unwrap();
    assert!(attachment.require_peer_renderer_startup().is_err());
    assert!(attachment.is_closed());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
}

#[test]
fn legacy_attachment_does_not_fallback_to_renderer_peer() {
    let _serial = SERIAL.lock().unwrap();
    for renderer in [false, true] {
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment =
            LinuxClientAttachmentV1::start(child(renderer, false), pool.attach().unwrap());
        if !renderer {
            attachment.require_peer_renderer_startup().unwrap();
        }
        let began = Instant::now();
        let mut refused = false;
        while began.elapsed() < Duration::from_secs(7) {
            match attachment.poll_once() {
                Ok(ClientAttachmentProgressV1::Starting) => (),
                Ok(ClientAttachmentProgressV1::Encrypted) => panic!("legacy attachment fell back"),
                Err(_) => {
                    refused = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(refused);
        assert!(began.elapsed() < Duration::from_secs(4));
        while attachment.poll_exit().unwrap().is_none() {
            let _ = attachment.poll_once();
            assert!(began.elapsed() < Duration::from_secs(9));
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        let status = attachment.poll_exit().unwrap().unwrap();
        // Either peer can detect the mixed suite first. A fixed refusal exit is
        // as terminal as the parent's owned stop; neither is successful startup.
        assert!(status.code() == Some(71) || status.signal() == Some(9));
    }
}

#[test]
fn legacy_deferral_mixing_and_selection_after_progress_close_and_reap() {
    let _serial = SERIAL.lock().unwrap();
    for case in 0..3 {
        let mut pool = StoragePoolV1::new().unwrap();
        let mut owner = LinuxClientAttachmentV1::start(child(true, false), pool.attach().unwrap());
        match case {
            0 => {
                owner.defer_renderer_startup().unwrap();
                assert!(owner.require_peer_renderer_startup().is_err());
            }
            1 => {
                owner.require_peer_renderer_startup().unwrap();
                assert!(owner.defer_renderer_startup().is_err());
            }
            _ => {
                assert_eq!(
                    owner.poll_once().unwrap(),
                    ClientAttachmentProgressV1::Starting
                );
                assert!(owner.require_peer_renderer_startup().is_err());
            }
        }
        assert!(owner.is_closed());
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert_eq!(owner.poll_exit().unwrap().unwrap().signal(), Some(9));
    }
}

#[test]
fn actual_report_cannot_survive_storage_loss_or_duplicate_acceptance() {
    let _serial = SERIAL.lock().unwrap();
    for loss in [false, true] {
        let mut pool = StoragePoolV1::new().unwrap();
        let mut owner = LinuxClientAttachmentV1::start(child(true, false), pool.attach().unwrap());
        let began = Instant::now();
        owner.require_peer_renderer_startup().unwrap();
        loop {
            assert_eq!(
                owner.poll_once().unwrap(),
                ClientAttachmentProgressV1::Starting
            );
            if owner.peer_renderer_setup_received().unwrap() {
                break;
            }
            assert!(began.elapsed() < Duration::from_secs(4));
            thread::sleep(Duration::from_millis(1));
        }
        if loss {
            pool.close();
        } else {
            assert_eq!(
                owner.accept_peer_renderer_setup().unwrap(),
                wobbegong_secure_client_session::ProtocolQueueResultV1::Queued
            );
        }
        assert!(owner.accept_peer_renderer_setup().is_err());
        assert!(owner.is_closed());
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
        let status = owner.poll_exit().unwrap().unwrap();
        assert!(status.code() == Some(71) || status.signal() == Some(9));
    }
}
