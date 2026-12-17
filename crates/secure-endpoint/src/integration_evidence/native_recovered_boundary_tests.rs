//! Actual native recovered-owner cancellation and trusted manual lifecycle cases.
//! Not graphical login1, process death, power loss or physical erasure evidence.

use super::*;
use crate::integration_evidence::NativeRecoveredLifecycleControllerV1;
use crate::integration_evidence::recovery_faults::{self, Point};
use std::future::Future;

async fn cancel_at(point: Point, operation: impl Future) {
    let (guard, reached) = recovery_faults::arm(point);
    let mut operation = Box::pin(operation);
    checked(
        timeout(BOUND, async {
            tokio::select! { biased;
                result = reached => checked(result),
                _ = &mut operation => panic!("recovered operation returned before its fixed cut"),
            }
        })
        .await,
    );
    drop(operation);
    drop(guard);
}

async fn unchanged(config: &NativeRepositoryConfig, id: u8, before: &[u8]) {
    released(id).await;
    let repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
    assert!(
        snapshot(&repository) == before,
        "recovered fixture snapshot changed"
    );
    drop(repository);
    released(id).await;
}

async fn native_reopen(
    config: &NativeRepositoryConfig,
    id: u8,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
) {
    let mut owner = NativeRecoveredDeviceSessionV1::locked();
    checked(owner.unlock(config.clone()).await);
    recovered_projection(&mut owner, history, device).await;
    owner.lock();
    assert!(owner.test_has_no_held_state());
    released(id).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovered_unlock_and_refresh_cancellation_cut_matrix() {
    let marker = "native-recovered-interruptions.ready";
    let Some(root) = test_root(marker) else {
        return;
    };
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let (config, history, device, before) =
                Box::pin(recovered_native_fixture(&root, 80)).await;
            for (point, refresh) in [
                (Point::RecoveredUnlockBegun, false),
                (Point::RecoveredUnlockOpened, false),
                (Point::RecoveredUnlockChecked, false),
                (Point::RecoveredRefreshBegun, true),
                (Point::RecoveredRefreshChecked, true),
            ] {
                let mut owner = NativeRecoveredDeviceSessionV1::locked();
                if refresh {
                    checked(owner.unlock(config.clone()).await);
                    recovered_projection(&mut owner, &history, device).await;
                    cancel_at(point, owner.refresh()).await;
                } else {
                    cancel_at(point, owner.unlock(config.clone())).await;
                }
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                assert!(owner.test_has_no_held_state());
                owner.lock();
                assert!(owner.unlock(config.clone()).await.is_err());
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                unchanged(&config, 81, &before).await;
                native_reopen(&config, 81, &history, device).await;
            }
        }))
        .await,
    );
    complete(&root, marker, b"native-recovered-interruptions-v1:5\n");
}

fn controller(
    local: &LocalSet,
    idle: Duration,
) -> (
    NativeRecoveredLifecycleControllerV1,
    NativeLifecycleObserverV1,
) {
    let (owner, observer) = checked(NativeRecoveredLifecycleControllerV1::start_in(local, idle));
    observer.observe(NativeLifecycleObservationV1::Active);
    (owner, observer)
}

async fn projections(
    owner: &NativeRecoveredLifecycleControllerV1,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
) {
    assert_eq!(checked(owner.identity_history().await), *history);
    assert_eq!(
        checked(owner.manifest().await),
        *history.current_manifest().manifest()
    );
    assert_eq!(checked(owner.local_device().await), device);
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
}

async fn deny_observation(
    local: &LocalSet,
    config: &NativeRepositoryConfig,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    observation: NativeLifecycleObservationV1,
) {
    let (owner, observer) = controller(local, Duration::from_secs(60));
    checked(owner.unlock(config.clone()).await);
    projections(&owner, history, device).await;
    let mut views = checked(owner.subscribe_state());
    assert_eq!(
        views.next().await.unwrap().state(),
        FirstDeviceUnlockStateV1::Unlocked
    );
    observer.observe(observation);
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
    assert_eq!(
        views.next().await.unwrap().state(),
        FirstDeviceUnlockStateV1::Locked
    );
    released(83).await;
    assert!(matches!(
        owner.local_device().await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert_ne!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
    assert!(owner.manifest().await.is_err());
    checked(owner.unlock(config.clone()).await);
    projections(&owner, history, device).await;
    owner.shutdown().await;
    released(83).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovered_lifecycle_observation_idle_source_and_drop_matrix() {
    let marker = "native-recovered-lifecycle.ready";
    let Some(root) = test_root(marker) else {
        return;
    };
    let local = LocalSet::new();
    checked(
        timeout(
            CASE_BOUND,
            local.run_until(Box::pin(async {
                let (config, history, device, before) =
                    Box::pin(recovered_native_fixture(&root, 82)).await;
                for observation in [
                    NativeLifecycleObservationV1::Unknown,
                    NativeLifecycleObservationV1::SessionLocked,
                    NativeLifecycleObservationV1::SessionInactive,
                    NativeLifecycleObservationV1::Idle,
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                ] {
                    deny_observation(&local, &config, &history, device, observation).await;
                    unchanged(&config, 83, &before).await;
                }
                // Terminal observation loss is not resume or an automatic role reset.
                let (owner, observer) = controller(&local, Duration::from_secs(60));
                checked(owner.unlock(config.clone()).await);
                let mut views = checked(owner.subscribe_state());
                assert!(!views.next().await.unwrap().is_terminal());
                observer.observe(NativeLifecycleObservationV1::SourceLost);
                assert!(views.next().await.unwrap().is_terminal());
                released(83).await;
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unavailable);
                observer.observe(NativeLifecycleObservationV1::Active);
                assert!(owner.unlock(config.clone()).await.is_err());
                owner.shutdown().await;
                unchanged(&config, 83, &before).await;

                // A real timer and native handle; precise timer/coalescing semantics
                // are separately exercised with paused-time socket-free fixtures.
                let (owner, _observer) = controller(&local, Duration::from_secs(2));
                checked(owner.unlock(config.clone()).await);
                projections(&owner, &history, device).await;
                sleep(Duration::from_millis(2_500)).await;
                released(83).await;
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
                assert!(owner.local_device().await.is_err());
                checked(owner.unlock(config.clone()).await);
                owner.shutdown().await;
                unchanged(&config, 83, &before).await;

                // Dropping the public facade destroys its base controller and views,
                // even while the trusted observer clone remains alive.
                let (owner, _observer) = controller(&local, Duration::from_secs(60));
                checked(owner.unlock(config.clone()).await);
                let mut views = checked(owner.subscribe_state());
                assert!(!views.next().await.unwrap().is_terminal());
                drop(owner);
                assert!(views.next().await.unwrap().is_terminal());
                released(83).await;
                unchanged(&config, 83, &before).await;
                native_reopen(&config, 83, &history, device).await;
            })),
        )
        .await,
    );
    complete(&root, marker, b"native-recovered-lifecycle-v1:9\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovered_controller_cancellation_and_same_poll_revocation_suppress_projection() {
    let marker = "native-recovered-publication.ready";
    let Some(root) = test_root(marker) else {
        return;
    };
    let local = LocalSet::new();
    checked(
        timeout(
            CASE_BOUND,
            local.run_until(Box::pin(async {
                let (config, history, device, before) =
                    Box::pin(recovered_native_fixture(&root, 84)).await;
                for (refresh, cancel_caller) in
                    [(false, true), (true, true), (false, false), (true, false)]
                {
                    let (owner, observer) = controller(&local, Duration::from_secs(60));
                    if refresh {
                        checked(owner.unlock(config.clone()).await);
                    }
                    if cancel_caller {
                        let point = if refresh {
                            Point::RecoveredRefreshChecked
                        } else {
                            Point::RecoveredUnlockChecked
                        };
                        if refresh {
                            cancel_at(point, owner.manifest()).await;
                        } else {
                            cancel_at(point, owner.unlock(config.clone())).await;
                        }
                    } else {
                        let (guard, reached) = if refresh {
                            recovery_faults::revoke_checked_recovered_refresh(observer.clone())
                        } else {
                            recovery_faults::revoke_checked_recovered_unlock(observer.clone())
                        };
                        if refresh {
                            assert!(matches!(
                                owner.manifest().await,
                                Err(NativeLifecycleErrorV1::Interrupted)
                            ));
                        } else {
                            assert!(matches!(
                                owner.unlock(config.clone()).await,
                                Err(NativeLifecycleErrorV1::Interrupted)
                            ));
                        }
                        checked(reached.await);
                        drop(guard);
                    }
                    released(85).await;
                    assert_eq!(
                        owner.state(),
                        if cancel_caller {
                            RecoveredDeviceUnlockStateV1::Fenced
                        } else {
                            RecoveredDeviceUnlockStateV1::Locked
                        }
                    );
                    assert!(owner.identity_history().await.is_err());
                    owner.shutdown().await;
                    unchanged(&config, 85, &before).await;
                    native_reopen(&config, 85, &history, device).await;
                }
            })),
        )
        .await,
    );
    complete(&root, marker, b"native-recovered-publication-v1:4\n");
}

#[tokio::test(flavor = "current_thread")]
async fn fixture_recovered_controller_custody_refusal_revokes_and_preserves_identity() {
    let marker = "native-recovered-controller-custody.ready";
    let Some(root) = test_root(marker) else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    let local = LocalSet::new();
    checked(
        timeout(
            CASE_BOUND,
            local.run_until(Box::pin(async {
                let (config, history, device, before) =
                    Box::pin(recovered_native_fixture(&root, 86)).await;
                for (mode, fenced) in [("locked", false), ("unavailable", false), ("missing", true)]
                {
                    let (owner, _observer) = controller(&local, Duration::from_secs(60));
                    checked(owner.unlock(config.clone()).await);
                    projections(&owner, &history, device).await;
                    let mut reset = FixtureReset(true);
                    fixture_mode(mode).await;
                    assert!(matches!(
                        owner.manifest().await,
                        Err(NativeLifecycleErrorV1::RecoveredSession(_))
                    ));
                    released(87).await;
                    assert_eq!(
                        owner.state(),
                        if fenced {
                            RecoveredDeviceUnlockStateV1::Fenced
                        } else {
                            RecoveredDeviceUnlockStateV1::Locked
                        }
                    );
                    reset.restore().await;
                    if fenced {
                        assert!(owner.unlock(config.clone()).await.is_err());
                    } else {
                        checked(owner.unlock(config.clone()).await);
                        projections(&owner, &history, device).await;
                    }
                    owner.shutdown().await;
                    unchanged(&config, 87, &before).await;
                    native_reopen(&config, 87, &history, device).await;
                }
            })),
        )
        .await,
    );
    complete(&root, marker, b"native-recovered-controller-custody-v1:3\n");
}
