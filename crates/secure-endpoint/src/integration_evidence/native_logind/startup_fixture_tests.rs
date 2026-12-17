//! Private-bus startup and exact owned fixture-child cleanup; no store/keyring.
use super::super::startup::{NativeLogindStartupCleanupV1 as Cleanup, NativeLogindStartupV1};
use super::*;

// Only the separately rebuilt owned fixture is authorized here. Its synthetic
// digest is not exported to, or accepted as authority by, a normal launcher.
fn owned_peer() -> wobbegong_secure_client_session::LinuxClientChildV1 {
    use sha2::{Digest, Sha256};
    use wobbegong_secure_client_session::{LinuxClientChildV1, LinuxClientExecutableV1};
    let executable = std::env::current_exe().unwrap();
    let build = executable.parent().unwrap().parent().unwrap();
    let file = std::fs::File::open(build.join("wobbegong-client-launcher-peer-fixture")).unwrap();
    let mut reader = file.try_clone().unwrap();
    let mut hash = Sha256::new();
    let mut chunk = [0_u8; 16384];
    let mut total = 0;
    loop {
        let count = reader.read(&mut chunk).unwrap();
        if count == 0 {
            break;
        }
        total += count;
        assert!(total <= 64 * 1024 * 1024);
        hash.update(&chunk[..count]);
    }
    drop(reader);
    let artifact =
        LinuxClientExecutableV1::stage_authorized_local_build(file, hash.finalize().into())
            .unwrap();
    LinuxClientChildV1::spawn_authorized_local_peer(artifact).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn ready_private_source_is_retained_until_observed_stop_and_inhibitor_eof() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
            let mut startup = NativeLogindStartupV1::from_binding(
                controller,
                Ok((guard, started)),
                Instant::now() + STARTUP_LIMIT,
            );
            startup.wait_ready().await.unwrap();
            assert_eq!(data.count(), 1);
            assert!(!data.released(0));
            assert_eq!(
                startup.wait_cleanup(Duration::from_secs(2)).await.unwrap(),
                Cleanup::Joined
            );
            assert!(data.released(0));
            assert_eq!(
                startup.wait_cleanup(Duration::from_secs(1)).await.unwrap(),
                Cleanup::Joined
            );
            drop(startup);
            drop(service);
            drop(bus);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn held_private_startup_cancellation_retains_source_after_controller_join() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            data.pause_owner_lookup.store(true, Ordering::SeqCst);
            let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
            let mut startup = NativeLogindStartupV1::from_binding(
                controller,
                Ok((guard, started)),
                Instant::now() + STARTUP_LIMIT,
            );
            let lookups = data.owner_lookups.load(Ordering::SeqCst);
            {
                let waiting = startup.wait_ready();
                tokio::pin!(waiting);
                tokio::select! {
                    () = wait_until(|| data.owner_lookups.load(Ordering::SeqCst) > lookups) => (),
                    _ = &mut waiting => panic!("held private startup completed"),
                }
            }
            assert_eq!(
                startup
                    .wait_cleanup(Duration::from_millis(20))
                    .await
                    .unwrap(),
                Cleanup::Pending
            );
            data.pause_owner_lookup.store(false, Ordering::SeqCst);
            let result = startup.wait_cleanup(Duration::from_secs(4)).await.unwrap();
            // The actual adapter may finish setup then see stop, or refuse the
            // revoked controller. Both outcomes must retire; refusal is not success.
            assert!(matches!(result, Cleanup::Joined | Cleanup::FailedRetired));
            for index in 0..data.count() {
                assert!(data.released(index));
            }
            assert_eq!(
                startup.wait_cleanup(Duration::from_secs(1)).await.unwrap(),
                result
            );
            drop(startup);
            drop(service);
            drop(bus);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_startup_refusal_still_joins_both_owned_workers() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            data.refuse_inhibit.store(true, Ordering::SeqCst);
            let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
            let mut startup = NativeLogindStartupV1::from_binding(
                controller,
                Ok((guard, started)),
                Instant::now() + STARTUP_LIMIT,
            );
            assert!(startup.wait_ready().await.is_err());
            assert_eq!(
                startup.wait_cleanup(Duration::from_secs(2)).await.unwrap(),
                Cleanup::FailedRetired
            );
            assert_eq!(data.count(), 0);
            drop(startup);
            drop(service);
            drop(bus);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_startup_transfer_or_refusal_retains_exact_child_cleanup() {
    use super::super::NativeProfileCleanupStateV1;
    use std::os::unix::process::ExitStatusExt;
    use wobbegong_secure_client_session::{LinuxClientAttachmentV1, StoragePoolV1};
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for ready in [false, true] {
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
                let mut startup = NativeLogindStartupV1::from_binding(
                    controller,
                    Ok((guard, started)),
                    Instant::now() + STARTUP_LIMIT,
                );
                if ready {
                    startup.wait_ready().await.unwrap();
                }
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment =
                    LinuxClientAttachmentV1::start(owned_peer(), pool.attach().unwrap());
                assert!(!attachment.is_closed());
                assert!(attachment.poll_exit().unwrap().is_none());
                if ready {
                    let mut supervisor = startup.take_profile_supervisor(&mut attachment).unwrap();
                    drop(startup);
                    // This transfer tests ownership only: the driver is never polled,
                    // so no fixed-system fallback or profile/application work runs.
                    drop(
                        supervisor.run_with_peer_renderer_startup(&local, Duration::from_secs(10)),
                    );
                    assert_eq!(
                        supervisor
                            .wait_cleanup(Duration::from_secs(2))
                            .await
                            .unwrap(),
                        NativeProfileCleanupStateV1::Joined
                    );
                    drop(supervisor);
                } else {
                    assert!(startup.take_profile_supervisor(&mut attachment).is_err());
                    assert!(attachment.is_closed());
                    assert!(
                        startup
                            .wait_cleanup(Duration::from_secs(2))
                            .await
                            .unwrap()
                            .is_retired()
                    );
                    drop(startup);
                }
                assert!(attachment.is_closed());
                let exit = timeout(Duration::from_secs(2), async {
                    loop {
                        if let Some(exit) = attachment.poll_exit().unwrap() {
                            break exit;
                        }
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(exit.signal(), Some(9));
                for index in 0..data.count() {
                    assert!(data.released(index));
                }
                drop(attachment);
                pool.close();
                drop(service);
                drop(bus);
            }
        }))
        .await;
}
