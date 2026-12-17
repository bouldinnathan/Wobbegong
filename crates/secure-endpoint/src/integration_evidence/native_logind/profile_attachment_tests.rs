//! Actual profile-owner/attachment joins over the private login1 fixture.
//! These tests exercise only locked configuration lifetime; they never unlock
//! a store or issue a native command.
#![allow(clippy::await_holding_lock)]

use super::*;
use std::time::Duration;
use std::{os::fd::AsFd, sync::atomic::Ordering};
use wobbegong_secure_client_session::{LinuxClientAttachmentV1, StoragePoolV1};
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

use super::super::super::super::profiles::{
    NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1,
    tests::{Files, PROFILE_TEST, registry},
};

fn set_client(data: &Fixture, child: &mut wobbegong_secure_client_session::LinuxClientChildV1) {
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
}

#[tokio::test(flavor = "current_thread")]
async fn profile_owner_supervises_real_encrypted_attachment_to_checked_exit() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut child = child();
            set_client(&data, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            let result = tokio::time::timeout(
                Duration::from_secs(20),
                owner.drive_owned_attachment(&mut attachment),
            )
            .await
            .expect("real attachment driver exceeded bound");
            assert_eq!(result, Err(NativeProfileLifecycleErrorV1::Unavailable));
            assert!(attachment.is_closed());
            assert_eq!(
                attachment.shutdown(),
                wobbegong_secure_client_session::ClientChildStopV1::DirectChildReaped
            );
            assert!(attachment.poll_exit().unwrap().unwrap().success());
            assert_eq!(
                owner.selection(),
                Err(NativeProfileLifecycleErrorV1::Unavailable)
            );
            let _ = owner.detach().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_unpolled_owned_driver_closes_child_before_profile_detach() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut child = child();
            set_client(&data, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            let drive = owner.drive_owned_attachment(&mut attachment);
            assert_eq!(
                format!("{drive:?}"),
                "NativeProfileAttachmentDriverV1([redacted])"
            );
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(
                attachment.shutdown(),
                wobbegong_secure_client_session::ClientChildStopV1::DirectChildReaped
            );
            assert!(owner.detach().await.is_ok());
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn held_encrypted_child_loss_revokes_profile_owner_and_reaps_child() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut child = child();
            set_client(&data, &mut child);
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            let mut drive = Box::pin(owner.drive_owned_attachment(&mut attachment));
            tokio::select! {
                result = &mut drive => panic!("driver ended before encrypted witness: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 1) => (),
            }
            hold_peer(&pidfd).await;
            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), &mut drive)
                    .await
                    .unwrap(),
                Err(NativeProfileLifecycleErrorV1::Unavailable)
            );
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(
                attachment.shutdown(),
                wobbegong_secure_client_session::ClientChildStopV1::DirectChildReaped
            );
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            assert_eq!(
                owner.selection(),
                Err(NativeProfileLifecycleErrorV1::Unavailable)
            );
            let _ = owner.detach().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn profile_topology_loss_cancels_held_child_before_driver_drop() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut child = child();
            set_client(&data, &mut child);
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            let mut drive = Box::pin(owner.drive_owned_attachment(&mut attachment));
            tokio::select! {
                result = &mut drive => panic!("driver ended before encrypted witness: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 1) => (),
            }
            hold_peer(&pidfd).await;
            std::fs::write(files.path("profile.db"), b"topology substitution").unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(3), &mut drive)
                    .await
                    .unwrap(),
                Err(NativeProfileLifecycleErrorV1::Unavailable)
            );
            // The wrapper has completed, but remains retained while the external
            // pidfd witness proves the inner child was stopped before Drop.
            wait_until(|| {
                rustix::process::waitid(
                    rustix::process::WaitId::PidFd(pidfd.as_fd()),
                    rustix::process::WaitIdOptions::EXITED
                        | rustix::process::WaitIdOptions::NOHANG
                        | rustix::process::WaitIdOptions::NOWAIT,
                )
                .unwrap()
                .is_some_and(|status| {
                    assert!(status.killed());
                    assert_eq!(status.terminating_signal(), Some(9));
                    true
                })
            })
            .await;
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(
                attachment.shutdown(),
                wobbegong_secure_client_session::ClientChildStopV1::DirectChildReaped
            );
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            assert_eq!(
                owner.selection(),
                Err(NativeProfileLifecycleErrorV1::Unavailable)
            );
            let _ = owner.detach().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn typed_renderer_startup_driver_drop_closes_owned_attachment() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
    reset_encrypted_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut child = child();
            set_client(&data, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            let (request, _receive) = NativeRendererStartupRequestV1::channel();
            let drive =
                owner.drive_owned_attachment_with_renderer_startup(&mut attachment, request);
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(
                attachment.shutdown(),
                wobbegong_secure_client_session::ClientChildStopV1::DirectChildReaped
            );
            assert!(owner.detach().await.is_ok());
        })
        .await;
}
