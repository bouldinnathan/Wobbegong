#![cfg(all(feature = "native-linux-integration-evidence", target_os = "linux"))]

//! Public, socket-free lifecycle view tests. No native store or GUI is opened.

use std::future::Future;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::task::LocalSet;
use tokio::time::timeout;
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
    NativeLifecycleSubscriptionErrorV1, NativeLifecycleSubscriptionV1, NativeLifecycleViewV1,
};

fn controller(local: &LocalSet) -> (NativeLifecycleControllerV1, NativeLifecycleObserverV1) {
    NativeLifecycleControllerV1::start_in(local, Duration::from_secs(30)).unwrap()
}

fn next_now(subscription: &mut NativeLifecycleSubscriptionV1) -> Option<NativeLifecycleViewV1> {
    let mut future = std::pin::pin!(subscription.next());
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(view) => view,
        Poll::Pending => panic!("expected an immediately available lifecycle view"),
    }
}

fn assert_pending(subscription: &mut NativeLifecycleSubscriptionV1) {
    let mut future = std::pin::pin!(subscription.next());
    let mut context = Context::from_waker(Waker::noop());
    assert!(future.as_mut().poll(&mut context).is_pending());
}

fn assert_view(view: NativeLifecycleViewV1, sequence: u64, terminal: bool) {
    assert_eq!(view.sequence(), sequence);
    assert_eq!(view.is_terminal(), terminal);
    assert_eq!(
        view.state(),
        if terminal {
            FirstDeviceUnlockStateV1::Unavailable
        } else {
            FirstDeviceUnlockStateV1::Locked
        }
    );
}

fn assert_fused(subscription: &mut NativeLifecycleSubscriptionV1) {
    for _ in 0..3 {
        assert!(next_now(subscription).is_none());
    }
}

async fn settle() {
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

#[test]
fn first_snapshot_is_immediate_without_driving_the_owner() {
    let local = LocalSet::new();
    let (controller, _observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    assert_pending(&mut subscription);
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
}

#[test]
fn initial_snapshot_coalesces_earlier_observations_without_replaying_them() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.observe(NativeLifecycleObservationV1::SessionLocked);
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.lock();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    assert_pending(&mut subscription);
}

#[test]
fn coalesced_lock_active_notifications_invalidate_unchanged_locked_views() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.observe(NativeLifecycleObservationV1::SessionLocked);
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.lock();
    assert_view(next_now(&mut subscription).unwrap(), 2, false);
    assert_pending(&mut subscription);
    observer.lock();
    assert_view(next_now(&mut subscription).unwrap(), 3, false);
    assert_pending(&mut subscription);
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
}

#[test]
fn slow_reader_keeps_one_projection_and_its_own_delivered_sequence() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut slow = controller.subscribe_state().unwrap();
    let mut fast = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut slow).unwrap(), 1, false);
    assert_view(next_now(&mut fast).unwrap(), 1, false);
    for sequence in 2..=65 {
        observer.lock();
        assert_view(next_now(&mut fast).unwrap(), sequence, false);
    }
    // Sixty-four hidden updates are one invalidation, not an event count.
    assert_view(next_now(&mut slow).unwrap(), 2, false);
    assert_pending(&mut slow);
    assert_pending(&mut fast);
}

#[test]
fn capacity_is_exact_and_dropping_a_subscription_releases_one_slot() {
    assert_eq!(MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1, 8);
    let local = LocalSet::new();
    let (controller, _observer) = controller(&local);
    let mut subscriptions = (0..MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1)
        .map(|_| controller.subscribe_state().unwrap())
        .collect::<Vec<_>>();
    for subscription in &mut subscriptions {
        assert_view(next_now(subscription).unwrap(), 1, false);
    }
    for _ in 0..3 {
        assert!(matches!(
            controller.subscribe_state(),
            Err(NativeLifecycleSubscriptionErrorV1::Capacity)
        ));
    }
    drop(subscriptions.pop().unwrap());
    let mut replacement = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut replacement).unwrap(), 1, false);
    assert!(matches!(
        controller.subscribe_state(),
        Err(NativeLifecycleSubscriptionErrorV1::Capacity)
    ));
    drop(replacement);
    drop(subscriptions);
    for _ in 0..32 {
        // Unpolled subscriptions release their slot too.
        drop(controller.subscribe_state().unwrap());
    }
    let all_slots = (0..MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1)
        .map(|_| controller.subscribe_state().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(all_slots.len(), 8);
}

#[test]
fn controllers_have_independent_capacity_sequences_and_lifetimes() {
    let local = LocalSet::new();
    let (first, _first_observer) = controller(&local);
    let (second, second_observer) = controller(&local);
    let mut first_views = (0..8)
        .map(|_| first.subscribe_state().unwrap())
        .collect::<Vec<_>>();
    let mut second_views = (0..8)
        .map(|_| second.subscribe_state().unwrap())
        .collect::<Vec<_>>();
    assert_view(next_now(&mut first_views[0]).unwrap(), 1, false);
    assert_view(next_now(&mut second_views[0]).unwrap(), 1, false);
    drop(first_views.pop().unwrap());
    let _replacement = first.subscribe_state().unwrap();
    assert!(matches!(
        second.subscribe_state(),
        Err(NativeLifecycleSubscriptionErrorV1::Capacity)
    ));
    drop(first);
    assert_view(next_now(&mut first_views[0]).unwrap(), 2, true);
    assert_fused(&mut first_views[0]);
    assert_pending(&mut second_views[0]);
    second_observer.lock();
    assert_view(next_now(&mut second_views[0]).unwrap(), 2, false);
    assert_eq!(second.state(), FirstDeviceUnlockStateV1::Locked);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_pending_timeouts_consume_neither_notification_nor_sequence() {
    let local = LocalSet::new();
    // Deliberately do not drive this LocalSet: only watched observations change.
    let (controller, observer) = controller(&local);
    let mut cancelled = controller.subscribe_state().unwrap();
    let mut control = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut cancelled).unwrap(), 1, false);
    assert_view(next_now(&mut control).unwrap(), 1, false);
    for sequence in 2..=4 {
        for _ in 0..3 {
            assert!(
                timeout(Duration::from_millis(1), cancelled.next())
                    .await
                    .is_err()
            );
        }
        assert_pending(&mut control);
        observer.lock();
        let view = timeout(Duration::from_secs(1), cancelled.next())
            .await
            .unwrap()
            .unwrap();
        assert_view(view, sequence, false);
        assert_eq!(view, next_now(&mut control).unwrap());
        assert_pending(&mut cancelled);
    }
}

#[test]
fn cancelling_after_notification_arrives_preserves_it_for_the_next_wait() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    {
        let mut waiting = std::pin::pin!(subscription.next());
        let mut context = Context::from_waker(Waker::noop());
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        observer.lock();
        // Drop the pending future without polling the newly arrived update.
    }
    assert_view(next_now(&mut subscription).unwrap(), 2, false);
    assert_pending(&mut subscription);
}

#[test]
fn source_loss_is_immediate_sticky_terminal_and_refuses_new_subscriptions() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    observer.observe(NativeLifecycleObservationV1::SourceLost);
    assert!(matches!(
        controller.subscribe_state(),
        Err(NativeLifecycleSubscriptionErrorV1::Stopped)
    ));
    assert_view(next_now(&mut subscription).unwrap(), 2, true);
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.lock();
    assert_fused(&mut subscription);
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
}

#[test]
fn source_loss_before_first_read_replaces_the_initial_snapshot_with_terminal() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    observer.observe(NativeLifecycleObservationV1::SourceLost);
    assert_view(next_now(&mut subscription).unwrap(), 1, true);
    assert_fused(&mut subscription);
}

#[test]
fn only_last_observer_drop_closes_the_subscription_without_owner_progress() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let last_observer = observer.clone();
    let mut subscription = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    drop(observer);
    assert_pending(&mut subscription);
    last_observer.lock();
    assert_view(next_now(&mut subscription).unwrap(), 2, false);
    drop(last_observer);
    assert_view(next_now(&mut subscription).unwrap(), 3, true);
    assert_fused(&mut subscription);
    assert!(matches!(
        controller.subscribe_state(),
        Err(NativeLifecycleSubscriptionErrorV1::Stopped)
    ));
}

#[test]
fn dropping_controller_is_terminal_without_polling_its_aborted_owner() {
    let local = LocalSet::new();
    let (controller, observer) = controller(&local);
    let mut read = controller.subscribe_state().unwrap();
    let mut unread = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut read).unwrap(), 1, false);
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.lock();
    drop(controller);
    // Keep both the LocalSet and observation writer alive and unpolled.
    assert_view(next_now(&mut read).unwrap(), 2, true);
    assert_view(next_now(&mut unread).unwrap(), 1, true);
    observer.observe(NativeLifecycleObservationV1::Active);
    observer.lock();
    assert_fused(&mut read);
    assert_fused(&mut unread);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn shutdown_delivers_one_terminal_then_fuses_surviving_subscribers() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) = controller(&local);
            settle().await;
            let mut subscription = controller.subscribe_state().unwrap();
            assert_view(next_now(&mut subscription).unwrap(), 1, false);
            timeout(Duration::from_secs(1), controller.shutdown())
                .await
                .unwrap();
            assert_view(next_now(&mut subscription).unwrap(), 2, true);
            observer.lock();
            assert_fused(&mut subscription);
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn losing_the_owner_local_set_is_terminal_even_if_controller_survives() {
    let local = LocalSet::new();
    let (controller, _observer) = controller(&local);
    local.run_until(settle()).await;
    let mut subscription = controller.subscribe_state().unwrap();
    assert_view(next_now(&mut subscription).unwrap(), 1, false);
    drop(local);
    assert_view(next_now(&mut subscription).unwrap(), 2, true);
    assert_fused(&mut subscription);
    assert!(matches!(
        controller.subscribe_state(),
        Err(NativeLifecycleSubscriptionErrorV1::Stopped)
    ));
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn view_reads_and_elapsed_time_never_unlock_or_make_user_activity_ready() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) = controller(&local);
            let mut subscription = controller.subscribe_state().unwrap();
            assert_view(next_now(&mut subscription).unwrap(), 1, false);
            let observations = [
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::SessionLocked,
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::Resumed,
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::SessionInactive,
                NativeLifecycleObservationV1::Idle,
                NativeLifecycleObservationV1::Suspending,
                NativeLifecycleObservationV1::Unknown,
            ];
            let mut sequence = 1;
            for observation in observations {
                observer.observe(observation);
                settle().await;
                let view = timeout(Duration::from_secs(1), subscription.next())
                    .await
                    .unwrap()
                    .unwrap();
                sequence += 1;
                assert_view(view, sequence, false);
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                tokio::time::advance(Duration::from_secs(31)).await;
                settle().await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            }
            observer.observe(NativeLifecycleObservationV1::Active);
            settle().await;
            assert!(matches!(
                controller.user_activity().await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            controller.shutdown().await;
        })
        .await;
}

#[test]
fn subscription_is_not_cloneable() {
    // This inference becomes ambiguous if the subscription ever implements
    // Clone, without requiring a runtime clone attempt or another dependency.
    trait AmbiguousIfClone<A> {
        fn probe() {}
    }
    impl<T> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}
    let _ = <NativeLifecycleSubscriptionV1 as AmbiguousIfClone<_>>::probe;
}

#[test]
fn debug_and_errors_are_fixed_content_free_labels() {
    let local = LocalSet::new();
    let (controller, _observer) = controller(&local);
    let mut subscription = controller.subscribe_state().unwrap();
    assert_eq!(
        format!("{subscription:?}"),
        "NativeLifecycleSubscriptionV1([redacted])"
    );
    let view = next_now(&mut subscription).unwrap();
    assert_eq!(format!("{view:?}"), "NativeLifecycleViewV1([redacted])");
    drop(controller);
    let terminal = next_now(&mut subscription).unwrap();
    assert_eq!(format!("{terminal:?}"), "NativeLifecycleViewV1([redacted])");
    for (error, message, debug) in [
        (
            NativeLifecycleSubscriptionErrorV1::Capacity,
            "native lifecycle subscription: capacity",
            "Capacity",
        ),
        (
            NativeLifecycleSubscriptionErrorV1::Stopped,
            "native lifecycle subscription: stopped",
            "Stopped",
        ),
    ] {
        assert_eq!(error.to_string(), message);
        assert_eq!(format!("{error:?}"), debug);
        assert!(std::error::Error::source(&error).is_none());
    }
}
