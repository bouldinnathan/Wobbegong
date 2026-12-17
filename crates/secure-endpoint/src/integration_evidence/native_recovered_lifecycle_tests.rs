//! Shared-loop tests with genuine portable ordinary roles and no native handle.
//!
//! These synthetic owners do not open a repository, keyring, bus or OS session.
//! Terminal task destruction is observed through status, views and operation
//! drop; it is not direct inspection of memory after the owner is destroyed.

use super::*;
use crate::integration_evidence::first_device::recovery_tests::recovered_unlock_fixture;
use crate::integration_evidence::tests::{repository, storage_keys};
use crate::integration_evidence::{
    NativeRecoveredDeviceSessionV1, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    register_recovery_offer_v1,
};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tests::{begin_pending, enqueue, seeded_with_session};
use wobbegong_secure_recovery_wire::{
    RecoverySelectionV1, encode_recovery_selection_v1, recovery_claim_v1,
};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::SecretStoreHandle;

fn recovered_session() -> Session {
    let roles = recovered_unlock_fixture();
    assert_eq!(roles.state(), RecoveredDeviceUnlockStateV1::Unlocked);
    assert!(roles.manifest().is_some());
    assert!(roles.identity_history().is_some());
    assert!(roles.local_device().is_some());
    let owner = NativeRecoveredDeviceSessionV1::test_with_roles(roles);
    assert!(!owner.test_has_no_held_state());
    Session::Recovered(Box::new(owner))
}

fn seeded(
    local: &LocalSet,
    idle: Duration,
) -> (
    NativeRecoveredLifecycleControllerV1,
    NativeLifecycleObserverV1,
) {
    let (inner, observer) = seeded_with_session(local, idle, recovered_session());
    let controller = NativeRecoveredLifecycleControllerV1 { inner };
    assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Unlocked);
    (controller, observer)
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

async fn assert_cleared(controller: &NativeRecoveredLifecycleControllerV1) {
    assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
    // This fixed private test command inspects the actual owner, not only the
    // content-free status projection, and asserts all held roles are absent.
    assert!(matches!(
        controller.inner.request(Command::AssertCleared).await,
        Ok(Response::Done)
    ));
}

fn unused_config() -> NativeRepositoryConfig {
    // Configuration construction validates shape only. No test dispatches an
    // admitted Unlock or a first-device native operation with this path.
    NativeRepositoryConfig::new(
        Path::new("/dev/null/wobbegong-recovered-lifecycle-unused.db"),
        SecretStoreHandle::from_opaque_bytes([211; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap()
}

fn forbidden_command(kind: usize) -> Command {
    match kind {
        0 => Command::Create(unused_config()),
        1 => Command::Resume(unused_config()),
        2 => {
            // A genuine authenticated offer/selection prevents a malformed
            // command payload from explaining the fixed owner-kind refusal.
            let mut model = repository();
            let anchor = model.anchor();
            let offer = register_recovery_offer_v1(&mut model, anchor, 500, 1_000, &storage_keys())
                .unwrap()
                .offer()
                .clone();
            let selection = encode_recovery_selection_v1(
                &RecoverySelectionV1::new(
                    recovery_claim_v1(&offer).unwrap(),
                    vec![[41; 32]],
                    300,
                    500,
                )
                .unwrap(),
            )
            .unwrap();
            Command::ExportRecovery {
                current_bucket: 500,
                offer: Box::new(offer),
                selection: Some(selection),
            }
        }
        _ => unreachable!("fixed test command catalogue"),
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn recovered_facade_defaults_are_typed_locked_nonactive_and_redacted() {
    let local = LocalSet::new();
    for idle in [Duration::ZERO, MAX_IDLE_TIMEOUT + Duration::from_nanos(1)] {
        assert!(matches!(
            NativeRecoveredLifecycleControllerV1::start_in(&local, idle),
            Err(NativeLifecycleErrorV1::InvalidIdleTimeout)
        ));
    }
    local
        .run_until(async {
            let (controller, observer) =
                NativeRecoveredLifecycleControllerV1::start_in(&local, Duration::from_secs(10))
                    .unwrap();
            assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
            assert_eq!(
                format!("{controller:?}"),
                "NativeRecoveredLifecycleControllerV1([redacted])"
            );
            assert_eq!(
                format!("{observer:?}"),
                "NativeLifecycleObserverV1([redacted])"
            );
            let mut view = controller.subscribe_state().unwrap();
            assert_eq!(
                format!("{view:?}"),
                "NativeLifecycleSubscriptionV1([redacted])"
            );
            let initial = view.next().await.unwrap();
            assert_eq!(initial.state(), FirstDeviceUnlockStateV1::Locked);
            assert_eq!(initial.sequence(), 1);
            assert!(!initial.is_terminal());
            for result in [
                controller.unlock(unused_config()).await,
                controller.manifest().await.map(|_| ()),
                controller.identity_history().await.map(|_| ()),
                controller.local_device().await.map(|_| ()),
                controller.user_activity().await,
            ] {
                assert!(matches!(result, Err(NativeLifecycleErrorV1::NotReady)));
            }
            for observation in [
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::Resumed,
                NativeLifecycleObservationV1::Active,
            ] {
                observer.observe(observation);
                settle().await;
                assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
            }
            assert_cleared(&controller).await;
            controller.shutdown().await;
            assert!(view.next().await.unwrap().is_terminal());
            assert!(view.next().await.is_none());
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn every_deny_and_coalesced_active_revokes_genuine_recovered_roles() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for coalesce in [false, true] {
                for observation in [
                    NativeLifecycleObservationV1::Unknown,
                    NativeLifecycleObservationV1::SessionLocked,
                    NativeLifecycleObservationV1::SessionInactive,
                    NativeLifecycleObservationV1::Idle,
                    NativeLifecycleObservationV1::Suspending,
                    NativeLifecycleObservationV1::Resumed,
                ] {
                    let (controller, observer) = seeded(&local, Duration::from_secs(10));
                    let (response, dropped) = begin_pending(&controller.inner).await;
                    observer.observe(observation);
                    if coalesce {
                        observer.observe(NativeLifecycleObservationV1::Active);
                    }
                    // Conservative public invalidation precedes owner polling.
                    assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
                    assert!(matches!(
                        response.await.unwrap(),
                        Err(NativeLifecycleErrorV1::Interrupted)
                    ));
                    assert!(dropped.load(Ordering::SeqCst));
                    observer.observe(NativeLifecycleObservationV1::Active);
                    settle().await;
                    assert_cleared(&controller).await;
                    assert!(matches!(
                        controller.user_activity().await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    controller.shutdown().await;
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn idle_boundary_clears_roles_and_rejects_preexpiry_queued_epoch() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, _observer) = seeded(&local, Duration::from_secs(10));
            controller.user_activity().await.unwrap();
            let (response, dropped) = begin_pending(&controller.inner).await;
            let touches = Arc::new(AtomicUsize::new(0));
            let queued = enqueue(&controller.inner, Command::Touch(touches.clone()));
            tokio::time::advance(Duration::from_secs(9)).await;
            assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Unlocked);
            assert!(!dropped.load(Ordering::SeqCst));
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(matches!(
                response.await.unwrap(),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert!(matches!(
                queued.await.unwrap(),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert!(dropped.load(Ordering::SeqCst));
            assert_eq!(touches.load(Ordering::SeqCst), 0);
            assert_cleared(&controller).await;
            assert!(matches!(
                controller.user_activity().await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn only_explicit_activity_renews_idle_not_views_or_duplicate_active() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) = seeded(&local, Duration::from_secs(10));
            let mut view = controller.subscribe_state().unwrap();
            assert_eq!(
                view.next().await.unwrap().state(),
                FirstDeviceUnlockStateV1::Unlocked
            );
            controller.user_activity().await.unwrap();
            tokio::time::advance(Duration::from_secs(9)).await;
            controller.user_activity().await.unwrap();
            tokio::time::advance(Duration::from_secs(9)).await;
            observer.observe(NativeLifecycleObservationV1::Active);
            let touches = Arc::new(AtomicUsize::new(0));
            assert!(matches!(
                controller
                    .inner
                    .request(Command::Touch(touches.clone()))
                    .await,
                Ok(Response::Done)
            ));
            assert_eq!(touches.load(Ordering::SeqCst), 1);
            let unchanged = view.next().await.unwrap();
            assert_eq!(unchanged.state(), FirstDeviceUnlockStateV1::Unlocked);
            assert_eq!(unchanged.sequence(), 2);
            assert!(!unchanged.is_terminal());
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            assert_cleared(&controller).await;
            let locked = view.next().await.unwrap();
            assert_eq!(locked.state(), FirstDeviceUnlockStateV1::Locked);
            assert!(locked.sequence() > unchanged.sequence());
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn caller_cancellation_clears_roles_and_bounded_queue_cannot_replay() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, _observer) = seeded(&local, Duration::from_secs(10));
            let (response, dropped) = begin_pending(&controller.inner).await;
            let touches = Arc::new(AtomicUsize::new(0));
            let queued = enqueue(&controller.inner, Command::Touch(touches.clone()));
            assert!(matches!(
                controller.user_activity().await,
                Err(NativeLifecycleErrorV1::Busy)
            ));
            let before = Instant::now();
            drop(response);
            assert!(matches!(
                queued.await.unwrap(),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert_eq!(Instant::now(), before);
            assert!(dropped.load(Ordering::SeqCst));
            assert_eq!(touches.load(Ordering::SeqCst), 0);
            assert_cleared(&controller).await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn same_poll_revocation_suppresses_success_and_clears_recovered_roles() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) = seeded(&local, Duration::from_secs(10));
            assert!(matches!(
                controller
                    .inner
                    .request(Command::RevokeOnComplete(observer.clone()))
                    .await,
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert_cleared(&controller).await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn operation_deadline_without_idle_activity_drops_pending_and_roles() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, _observer) = seeded(&local, Duration::from_secs(10));
            let (response, dropped) = begin_pending(&controller.inner).await;
            tokio::time::advance(
                OPERATION_TIMEOUT
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap(),
            )
            .await;
            assert!(!dropped.load(Ordering::SeqCst));
            assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Unlocked);
            tokio::time::advance(Duration::from_nanos(1)).await;
            assert!(matches!(
                response.await.unwrap(),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert!(dropped.load(Ordering::SeqCst));
            assert_cleared(&controller).await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn source_loss_drop_and_shutdown_cancel_work_and_terminate_views() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for mode in 0..4 {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                let mut view = controller.subscribe_state().unwrap();
                assert_eq!(
                    view.next().await.unwrap().state(),
                    FirstDeviceUnlockStateV1::Unlocked
                );
                let (response, dropped) = begin_pending(&controller.inner).await;
                let before = Instant::now();
                match mode {
                    0 | 1 => {
                        if mode == 0 {
                            observer.observe(NativeLifecycleObservationV1::SourceLost);
                            observer.observe(NativeLifecycleObservationV1::Active);
                        } else {
                            drop(observer);
                        }
                        assert!(matches!(
                            response.await.unwrap(),
                            Err(NativeLifecycleErrorV1::Interrupted)
                        ));
                        settle().await;
                        assert_eq!(
                            controller.state(),
                            RecoveredDeviceUnlockStateV1::Unavailable
                        );
                        assert_eq!(
                            controller.inner.status.borrow().state,
                            FirstDeviceUnlockStateV1::Locked
                        );
                        assert!(controller.inner.status.has_changed().is_err());
                        assert!(matches!(
                            controller.subscribe_state(),
                            Err(NativeLifecycleSubscriptionErrorV1::Stopped)
                        ));
                        controller.shutdown().await;
                    }
                    2 => {
                        drop(controller);
                        assert!(response.await.is_err());
                    }
                    _ => {
                        controller.shutdown().await;
                        assert!(response.await.is_err());
                    }
                }
                assert!(dropped.load(Ordering::SeqCst));
                assert_eq!(Instant::now(), before);
                let terminal = view.next().await.unwrap();
                assert!(terminal.is_terminal());
                assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert_eq!(terminal.sequence(), 2);
                assert!(view.next().await.is_none());
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn recovered_views_keep_exact_capacity_and_coalesced_revocation_invalidations() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) = seeded(&local, Duration::from_secs(10));
            let mut views = Vec::new();
            for _ in 0..MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1 {
                let mut view = controller.subscribe_state().unwrap();
                assert_eq!(view.next().await.unwrap().sequence(), 1);
                views.push(view);
            }
            assert_eq!(views.len(), 8);
            assert!(matches!(
                controller.subscribe_state(),
                Err(NativeLifecycleSubscriptionErrorV1::Capacity)
            ));
            drop(views.pop().unwrap());
            let mut replacement = controller.subscribe_state().unwrap();
            assert_eq!(replacement.next().await.unwrap().sequence(), 1);
            views.push(replacement);
            let touches = Arc::new(AtomicUsize::new(0));
            let epoch = controller.inner.status.borrow().epoch;
            let stale = enqueue(&controller.inner, Command::Touch(touches.clone()));
            observer.observe(NativeLifecycleObservationV1::SessionLocked);
            observer.observe(NativeLifecycleObservationV1::Active);
            // No owner poll yet: the observation revision already invalidates
            // every older view, even though Active is the coalesced value.
            for view in &mut views {
                let invalidated = view.next().await.unwrap();
                assert_eq!(invalidated.sequence(), 2);
                assert_eq!(invalidated.state(), FirstDeviceUnlockStateV1::Locked);
                assert!(!invalidated.is_terminal());
            }
            settle().await;
            assert!(matches!(
                stale.await.unwrap(),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert_eq!(touches.load(Ordering::SeqCst), 0);
            // No in-flight cancellation or idle expiry changed the epoch:
            // this queued command is refused by observation revision alone.
            assert_eq!(controller.inner.status.borrow().epoch, epoch);
            assert_cleared(&controller).await;
            controller.shutdown().await;
            for view in &mut views {
                assert!(view.next().await.unwrap().is_terminal());
                assert!(view.next().await.is_none());
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fixed_recovered_owner_denies_admin_commands_and_loop_clears_roles() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for kind in 0..3 {
                let mut session = recovered_session();
                assert!(matches!(
                    Box::pin(session.execute(forbidden_command(kind))).await,
                    Err(NativeLifecycleErrorV1::RoleDenied)
                ));
                // Direct dispatch refuses before changing owner kind or
                // touching custody. Cleanup belongs to the enclosing loop.
                let Session::Recovered(owner) = &session else {
                    panic!("fixed recovered owner changed kind");
                };
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
                assert!(!owner.test_has_no_held_state());
                session.lock();
                session.assert_cleared();

                let (controller, _observer) = seeded(&local, Duration::from_secs(10));
                assert!(matches!(
                    controller.inner.request(forbidden_command(kind)).await,
                    Err(NativeLifecycleErrorV1::RoleDenied)
                ));
                assert_cleared(&controller).await;
                assert!(matches!(
                    controller.user_activity().await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                controller.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn public_native_projections_refuse_cached_portable_roles_without_repository() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for projection in 0..3 {
                let (controller, _observer) = seeded(&local, Duration::from_secs(10));
                let result = match projection {
                    0 => controller.manifest().await.map(|_| ()),
                    1 => controller.identity_history().await.map(|_| ()),
                    _ => controller.local_device().await.map(|_| ()),
                };
                assert!(matches!(
                    result,
                    Err(NativeLifecycleErrorV1::RecoveredSession(
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable)
                    ))
                ));
                assert_cleared(&controller).await;
                controller.shutdown().await;
            }
        })
        .await;
}
