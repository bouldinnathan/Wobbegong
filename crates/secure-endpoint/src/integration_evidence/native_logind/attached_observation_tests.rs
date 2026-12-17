//! Actual owned-child lifecycle-observation subscription over a profile source.
//! This is a private fixture only; observations confer no native authority.
#![allow(clippy::await_holding_lock)]

use super::*;
use sha2::{Digest, Sha256};
use std::{cell::Cell, fs::File, io::Read, rc::Rc, sync::atomic::Ordering, time::Duration};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientExecutableV1, StoragePoolV1,
};
use wobbegong_secure_repository_linux::{ProfileSlotIntentV1, ProfileSlotV1};

use super::super::super::super::profiles::tests::{Files, PROFILE_TEST, registry};

fn observation_child() -> wobbegong_secure_client_session::LinuxClientChildV1 {
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = File::open(build.join("wobbegong-client-observation-peer-fixture")).unwrap();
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
        assert!(
            total <= 64 * 1024 * 1024,
            "observation peer exceeds fixture bound"
        );
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64, "observation peer is not an executable fixture");
    drop(reader);
    let artifact =
        LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into())
            .unwrap();
    wobbegong_secure_client_session::LinuxClientChildV1::spawn_authorized_local_peer(artifact)
        .unwrap()
}

fn register_child(
    child: &mut wobbegong_secure_client_session::LinuxClientChildV1,
    bootstrap: &Fixture,
    source: &Fixture,
) {
    let pid = child
        .peer_credentials()
        .unwrap()
        .pid
        .as_raw_nonzero()
        .get()
        .unsigned_abs();
    bootstrap.client_pid.store(pid, Ordering::SeqCst);
    source.client_pid.store(pid, Ordering::SeqCst);
}

async fn owned_observation_child_case(revoke: bool) {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            source
                .require_prior_inhibitors_released
                .store(true, Ordering::SeqCst);
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();

            let mut child = observation_child();
            register_child(&mut child, &bootstrap, &source);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );

            // A selected-source Lock revokes the continuously supervised child.
            // It cannot be used as a success-path update fixture under this policy.
            let signaled = Rc::new(Cell::new(false));
            let signal_witness = signaled.clone();
            let signal_data = source.clone();
            let signal_service = source_service.clone();
            let signal_task = local.spawn_local(async move {
                if !revoke {
                    return;
                }
                // This witnesses source selection, not completed installation.
                wait_until(|| signal_data.count() == 1).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                signal_data.locked.store(true, Ordering::SeqCst);
                signal_service
                    .emit_signal(None::<&str>, FIXTURE_PATH, SESSION, "Lock", &())
                    .await
                    .unwrap();
                signal_witness.set(true);
            });

            let result = tokio::time::timeout(
                Duration::from_secs(30),
                guard.drive_profile_fixture(
                    &local,
                    &mut attachment,
                    Duration::from_secs(10),
                    source_bus.connect().await,
                    source_uid,
                ),
            )
            .await;
            signal_task.abort();
            if let Err(error) = signal_task.await {
                assert!(error.is_cancelled(), "owned signal task failed");
            }

            let cleanup = attachment.shutdown();
            let exit = attachment.poll_exit();
            let result = result.expect("observation peer exceeded test bound");
            assert_eq!(signaled.get(), revoke, "lock control was not delivered");
            if revoke {
                assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
                assert!(!exit.as_ref().unwrap().as_ref().unwrap().success());
            } else {
                assert!(result.is_ok(),
                    "observation peer did not complete: {result:?}; cleanup={cleanup:?}; exit={exit:?}");
                assert!(exit.as_ref().unwrap().as_ref().unwrap().success());
            }
            assert_eq!(source.count(), 1, "profile source was not uniquely joined");
            wait_until(|| source.released(0)).await;
            assert!(attachment.is_closed());
            assert_eq!(cleanup, ClientChildStopV1::DirectChildReaped);
            assert_eq!(
                competitor.select(ProfileSlotV1::One).unwrap().slot(),
                ProfileSlotV1::One
            );
            competitor.deselect().unwrap();
            let _ = guard.shutdown().await;
            controller.shutdown().await;
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn actual_owned_child_installs_acks_stops_and_detaches_observation() {
    owned_observation_child_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn actual_selected_source_lock_revokes_observation_child_and_releases_profile() {
    owned_observation_child_case(true).await;
}
