//! Private-bus attachment supervision with an actual separately built peer.
//! This remains evidence-only and never creates native command authority.

use super::*;
use sha2::{Digest, Sha256};
use std::os::{
    fd::{AsFd, OwnedFd},
    unix::process::ExitStatusExt,
};
use std::{cell::Cell, fs::File, io::Read, sync::atomic::Ordering, time::Duration};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientExecutableV1, StoragePoolV1,
};

thread_local! {
    static ENCRYPTED_POLLS: Cell<u32> = const { Cell::new(0) };
    static PROTOCOL_POLLS: Cell<u32> = const { Cell::new(0) };
    static RENDERER_COMPLETED: Cell<u32> = const { Cell::new(0) };
}

pub(crate) fn record_renderer_completed() {
    RENDERER_COMPLETED.with(|count| count.set(count.get().saturating_add(1).min(64)));
}

fn renderer_completed() -> u32 {
    RENDERER_COMPLETED.with(Cell::get)
}

fn reset_renderer_completed() {
    RENDERER_COMPLETED.with(|count| count.set(0));
}

pub(crate) fn record_protocol_poll() {
    PROTOCOL_POLLS.with(|count| count.set(count.get().saturating_add(1).min(64)));
}

fn protocol_polls() -> u32 {
    PROTOCOL_POLLS.with(Cell::get)
}

fn reset_protocol_polls() {
    PROTOCOL_POLLS.with(|count| count.set(0));
}

pub(crate) fn record_encrypted() {
    ENCRYPTED_POLLS.with(|count| count.set(count.get().saturating_add(1).min(64)));
}

fn encrypted_polls() -> u32 {
    ENCRYPTED_POLLS.with(Cell::get)
}

fn reset_encrypted_polls() {
    ENCRYPTED_POLLS.with(|count| count.set(0));
}

async fn hold_peer(pidfd: &OwnedFd) {
    use rustix::process::{Signal, WaitId, WaitIdOptions, pidfd_send_signal, waitid};
    // Freeze ONLY this fixture child at the phase established by its caller.
    // Confirm the stop without consuming a status or competing for reaping.
    // It cannot complete normally and masquerade as the injected revocation.
    pidfd_send_signal(pidfd, Signal::STOP).unwrap();
    wait_until(|| {
        let status = waitid(
            WaitId::PidFd(pidfd.as_fd()),
            WaitIdOptions::STOPPED
                | WaitIdOptions::EXITED
                | WaitIdOptions::NOHANG
                | WaitIdOptions::NOWAIT,
        )
        .unwrap();
        if let Some(status) = status {
            assert!(
                status.stopped(),
                "fixture peer exited before the controlled hold"
            );
            true
        } else {
            false
        }
    })
    .await;
}

#[path = "attachment_startup_tests.rs"]
mod startup_tests;

#[path = "renderer_startup_tests.rs"]
mod renderer_startup_tests;

#[path = "renderer_startup_gtk_tests.rs"]
mod renderer_startup_gtk_tests;

#[cfg(feature = "native-linux-profile-lifecycle-evidence")]
#[path = "profile_attachment_tests.rs"]
mod profile_tests;

#[cfg(feature = "native-linux-core-profile-attachment-tests")]
#[path = "attached_profile_tests.rs"]
mod attached_profile_tests;

#[cfg(feature = "native-linux-core-profile-attachment-tests")]
#[path = "attached_observation_tests.rs"]
mod attached_observation_tests;

#[cfg(feature = "native-linux-gtk-profile-tests")]
#[path = "gtk_profile_tests.rs"]
mod gtk_profiles;

#[cfg(feature = "native-linux-gtk-client-tests")]
#[path = "gtk_client_tests.rs"]
mod gtk_client;

fn child() -> wobbegong_secure_client_session::LinuxClientChildV1 {
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = File::open(build.join("wobbegong-client-launcher-peer-fixture")).unwrap();
    let mut reader = file.try_clone().unwrap();
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let count = reader.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        total += count as u64;
        assert!(total <= 64 * 1024 * 1024);
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64);
    drop(reader);
    let artifact =
        LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into())
            .unwrap();
    wobbegong_secure_client_session::LinuxClientChildV1::spawn_authorized_local_peer(artifact)
        .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn actual_encrypted_attachment_is_supervised_and_revoked_on_owned_faults() {
    if !opted_in() {
        return;
    }
    for fault in ["lock", "session", "owner-drop", "cancel", "child-exit"] {
        reset_encrypted_polls();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut controller = Some(controller);
                let mut child = child();
                let pid = child
                    .peer_credentials()
                    .unwrap()
                    .pid
                    .as_raw_nonzero()
                    .get()
                    .unsigned_abs();
                let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3)
                    .unwrap();
                data.client_pid.store(pid, Ordering::SeqCst);
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment =
                    LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
                let began = Instant::now();
                let mut drive = Box::pin(guard.drive_owned_attachment(&mut attachment));
                tokio::select! {
                    result = &mut drive => panic!("attachment supervision stopped before encryption: {result:?}"),
                    () = wait_until(|| encrypted_polls() >= 1) => (),
                }
                assert!(encrypted_polls() >= 1);
                hold_peer(&pidfd).await;
                assert!(Instant::now() < began + Duration::from_secs(1));
                let lookups = data.client_lookups.load(Ordering::SeqCst);
                match fault {
                    "lock" => data.locked.store(true, Ordering::SeqCst),
                    "session" => data.moved_client.store(true, Ordering::SeqCst),
                    "owner-drop" => drop(controller.take()),
                    "cancel" => (),
                    "child-exit" => {
                        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL)
                            .unwrap();
                    }
                    _ => unreachable!(),
                }
                if fault != "cancel" {
                    let deadline = began + Duration::from_secs(2);
                    let result = tokio::time::timeout_at(deadline, &mut drive)
                        .await
                        .expect("attachment revocation must be bounded")
                        .expect_err("supervision must never succeed");
                    assert_eq!(result, NativeLogindErrorV1::SourceLost);
                    assert!(Instant::now() < deadline);
                }
                drop(drive);
                assert!(attachment.is_closed());
                assert!(attachment.poll_once().is_err());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                if fault == "session" {
                    assert!(data.client_lookups.load(Ordering::SeqCst) > lookups);
                }
                assert_eq!(guard.observer.sender.borrow().value, Observed::SourceLost);
                let _ = guard.shutdown().await;
                if let Some(controller) = controller {
                    controller.shutdown().await;
                }
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn pristine_attachment_required_and_unpolled_driver_drop_revokes() {
    if !opted_in() {
        return;
    }
    for fault in ["already-started", "unpolled"] {
        reset_encrypted_polls();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut child = child();
                data.client_pid.store(
                    child
                        .peer_credentials()
                        .unwrap()
                        .pid
                        .as_raw_nonzero()
                        .get()
                        .unsigned_abs(),
                    Ordering::SeqCst,
                );
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
                if fault == "already-started" {
                    attachment.poll_once().unwrap();
                }
                let mut drive = Box::pin(guard.drive_owned_attachment(&mut attachment));
                if fault == "already-started" {
                    assert_eq!(drive.as_mut().await, Err(NativeLogindErrorV1::SourceLost));
                }
                drop(drive);
                assert_eq!(data.client_lookups.load(Ordering::SeqCst), 0);
                assert_eq!(encrypted_polls(), 0);
                assert!(attachment.is_closed());
                assert!(attachment.process_observation().is_err());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(guard.observer.sender.borrow().value, Observed::SourceLost);
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn joined_driver_completes_real_diagnostics_and_refused_native_unlock() {
    if !opted_in() {
        return;
    }
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let mut child = child();
            data.client_pid.store(
                child
                    .peer_credentials()
                    .unwrap()
                    .pid
                    .as_raw_nonzero()
                    .get()
                    .unsigned_abs(),
                Ordering::SeqCst,
            );
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            assert_eq!(
                timeout(
                    Duration::from_secs(20),
                    guard.drive_owned_attachment(&mut attachment)
                )
                .await
                .unwrap(),
                Err(NativeLogindErrorV1::SourceLost)
            );
            assert!(encrypted_polls() >= 1);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            // The fixed own-build child exits zero ONLY after all three encrypted
            // diagnostic/view/retirement cycles and an Unavailable native Unlock.
            // A supervisor-induced signal, mere readiness or partial flow is no pass.
            assert!(attachment.poll_exit().unwrap().unwrap().success());
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn pending_membership_keeps_protocol_driven_and_child_exit_cancels_promptly() {
    if !opted_in() {
        return;
    }
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let mut child = child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            data.client_pid.store(
                child
                    .peer_credentials()
                    .unwrap()
                    .pid
                    .as_raw_nonzero()
                    .get()
                    .unsigned_abs(),
                Ordering::SeqCst,
            );
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            // Bound from before ANY query begins, not a later service entry. This
            // excludes a three-second query timeout from satisfying early revocation.
            let began = Instant::now();
            let mut drive = Box::pin(guard.drive_owned_attachment(&mut attachment));
            tokio::select! {
                result = &mut drive => panic!("driver ended before baseline: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 1) => (),
            }
            assert_eq!(data.client_lookups.load(Ordering::SeqCst), 2);
            hold_peer(&pidfd).await;
            data.pause_client_lookup.store(true, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("driver ended before held lookup: {result:?}"),
                () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) >= 3) => (),
            }
            assert_eq!(data.client_lookups.load(Ordering::SeqCst), 3);
            // Reset only the cfg-test observer, never runtime state or permission.
            reset_encrypted_polls();
            tokio::select! {
                result = &mut drive => panic!("driver stalled before continued polls: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 2) => (),
            }
            assert_eq!(data.client_lookups.load(Ordering::SeqCst), 3);
            assert!(Instant::now() < began + Duration::from_secs(1));
            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap();
            let deadline = began + Duration::from_secs(2);
            assert!(Duration::from_secs(2) < CALL_LIMIT);
            assert_eq!(
                tokio::time::timeout_at(deadline, &mut drive).await.unwrap(),
                Err(NativeLogindErrorV1::SourceLost)
            );
            assert!(Instant::now() < deadline);
            drop(drive);
            data.pause_client_lookup.store(false, Ordering::SeqCst);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            assert_eq!(guard.observer.sender.borrow().value, Observed::SourceLost);
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}
