#![cfg(all(feature = "native-linux-integration-evidence", target_os = "linux"))]

use std::time::Duration;

use tokio::task::LocalSet;
use wobbegong_secure_endpoint::ExpiryBucket;
use wobbegong_secure_endpoint::integration_evidence::{
    ContactInviteRequestV1, FirstDeviceUnlockStateV1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
};
use wobbegong_secure_identity::InviteDirectionV1;

fn request() -> ContactInviteRequestV1 {
    ContactInviteRequestV1::new(
        ExpiryBucket::new(500).unwrap(),
        ExpiryBucket::new(900).unwrap(),
        InviteDirectionV1::Offer,
    )
    .unwrap()
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

#[test]
fn invalid_idle_timeout_is_rejected_without_starting_a_lifecycle_owner() {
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
async fn unknown_and_nonactive_observations_refuse_invites_without_storage() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            for observation in [
                NativeLifecycleObservationV1::Unknown,
                NativeLifecycleObservationV1::SessionInactive,
                NativeLifecycleObservationV1::Idle,
                NativeLifecycleObservationV1::Suspending,
                NativeLifecycleObservationV1::SessionLocked,
            ] {
                observer.observe(observation);
                settle().await;
                assert!(matches!(
                    controller.issue_contact_invite_v1(&request()).await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
            }
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn active_and_resumed_observations_never_unlock_the_session_for_issuance() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            settle().await;
            observer.lock();
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            assert!(matches!(
                controller.issue_contact_invite_v1(&request()).await,
                Err(NativeLifecycleErrorV1::NotReady | NativeLifecycleErrorV1::Session(_))
            ));
            for observation in [
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::Resumed,
                NativeLifecycleObservationV1::Active,
            ] {
                observer.observe(observation);
                settle().await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                let result = controller.issue_contact_invite_v1(&request()).await;
                assert!(matches!(
                    result,
                    Err(NativeLifecycleErrorV1::NotReady | NativeLifecycleErrorV1::Session(_))
                ));
            }
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn source_loss_lock_and_stopped_lifetime_refuse_issuance() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            observer.observe(NativeLifecycleObservationV1::SourceLost);
            settle().await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
            assert!(matches!(
                controller.issue_contact_invite_v1(&request()).await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            observer.lock();
            settle().await;
            assert!(matches!(
                controller.issue_contact_invite_v1(&request()).await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            controller.shutdown().await;
        })
        .await;
}

#[test]
fn public_invite_lifecycle_surface_and_diagnostics_are_redacted() {
    let local = LocalSet::new();
    let (controller, observer): (NativeLifecycleControllerV1, NativeLifecycleObserverV1) =
        NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(1)).unwrap();
    let debug_controller = format!("{controller:?}");
    let debug_observer = format!("{observer:?}");
    assert_eq!(debug_controller, "NativeLifecycleControllerV1([redacted])");
    assert_eq!(debug_observer, "NativeLifecycleObserverV1([redacted])");
    assert!(!format!("{:?}", NativeLifecycleErrorV1::NotReady).contains("500"));
    drop(observer);
    drop(controller);
}
