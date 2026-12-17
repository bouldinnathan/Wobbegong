#![cfg(all(feature = "native-linux-integration-evidence", target_os = "linux"))]

use std::path::Path;
use std::time::Duration;

use tokio::task::LocalSet;
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeLifecycleObservationV1, NativeLifecycleObserverV1,
};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{NativeRepositoryConfig, SecretStoreHandle};

fn nonexistent_config() -> NativeRepositoryConfig {
    NativeRepositoryConfig::new(
        Path::new("/tmp/wobbegong-native-lifecycle-nonexistent.db"),
        SecretStoreHandle::from_opaque_bytes([211; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap()
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

#[test]
fn invalid_idle_timeout_is_rejected_before_starting() {
    let local = LocalSet::new();
    assert!(matches!(
        NativeLifecycleControllerV1::start_in(&local, Duration::ZERO),
        Err(NativeLifecycleErrorV1::InvalidIdleTimeout)
    ));
    assert!(matches!(
        NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(24 * 60 * 60 + 1)),
        Err(NativeLifecycleErrorV1::InvalidIdleTimeout)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn starts_locked_unknown_and_nonactive_requests_refuse_without_storage() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_mins(1)).unwrap();
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            let config = nonexistent_config();
            for result in [
                controller.create(config.clone()).await.map(|_| ()),
                controller.unlock(config.clone()).await,
                controller
                    .resume_initialization(config.clone())
                    .await
                    .map(|_| ()),
                controller.manifest().await.map(|_| ()),
                controller.user_activity().await,
            ] {
                assert!(matches!(result, Err(NativeLifecycleErrorV1::NotReady)));
            }
            drop(observer);
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn active_and_resumed_observations_never_auto_unlock() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_mins(1)).unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            observer.observe(NativeLifecycleObservationV1::Resumed);
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            observer.observe(NativeLifecycleObservationV1::Active);
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            for blocked in [
                NativeLifecycleObservationV1::SessionLocked,
                NativeLifecycleObservationV1::SessionInactive,
                NativeLifecycleObservationV1::Idle,
                NativeLifecycleObservationV1::Suspending,
            ] {
                observer.observe(blocked);
                settle().await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                observer.observe(NativeLifecycleObservationV1::Active);
                settle().await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            }
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn source_loss_is_sticky_and_revokes_active_state() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_mins(1)).unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            settle().await;
            observer.observe(NativeLifecycleObservationV1::SourceLost);
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
            observer.observe(NativeLifecycleObservationV1::Active);
            observer.lock();
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn observer_lock_revokes_and_shutdown_is_bounded() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_mins(1)).unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            observer.lock();
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            controller.shutdown().await;
        })
        .await;
}

#[test]
fn lifecycle_debug_is_redacted() {
    let local = LocalSet::new();
    let (controller, observer): (NativeLifecycleControllerV1, NativeLifecycleObserverV1) =
        NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(1)).unwrap();
    assert_eq!(
        format!("{controller:?}"),
        "NativeLifecycleControllerV1([redacted])"
    );
    assert_eq!(
        format!("{observer:?}"),
        "NativeLifecycleObserverV1([redacted])"
    );
    drop(observer);
    drop(controller);
}

#[tokio::test(flavor = "current_thread")]
async fn acknowledged_manual_lock_works_for_both_roles_without_active_authority() {
    use wobbegong_secure_endpoint::integration_evidence::{
        NativeRecoveredLifecycleControllerV1, RecoveredDeviceUnlockStateV1,
    };
    let local = LocalSet::new();
    local
        .run_until(async {
            let (first, first_observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            let (recovered, recovered_observer) =
                NativeRecoveredLifecycleControllerV1::start_in(&local, Duration::from_secs(60))
                    .unwrap();
            for observation in [
                NativeLifecycleObservationV1::Unknown,
                NativeLifecycleObservationV1::SessionLocked,
                NativeLifecycleObservationV1::Suspending,
                NativeLifecycleObservationV1::Resumed,
            ] {
                first_observer.observe(observation);
                recovered_observer.observe(observation);
                first.lock().await.unwrap();
                recovered.lock().await.unwrap();
                assert_eq!(first.state(), FirstDeviceUnlockStateV1::Locked);
                assert_eq!(recovered.state(), RecoveredDeviceUnlockStateV1::Locked);
                assert!(matches!(
                    first.user_activity().await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                assert!(matches!(
                    recovered.user_activity().await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
            }
            drop(first_observer);
            drop(recovered_observer);
            assert!(first.lock().await.is_err());
            assert!(recovered.lock().await.is_err());
            first.shutdown().await;
            recovered.shutdown().await;
        })
        .await;
}
