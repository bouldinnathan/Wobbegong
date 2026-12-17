//! Opt-in passive selected-profile observations over the existing private bus.
//! Registry bytes and service signals are fixture evidence, never GUI authority.

use super::super::super::super::{
    NativeLifecycleSubscriptionErrorV1, NativeLifecycleViewV1, NativeProfileLifecycleSubscriptionV1,
};
use super::*;

async fn next_view(
    subscription: &mut NativeProfileLifecycleSubscriptionV1,
) -> NativeLifecycleViewV1 {
    timeout(Duration::from_secs(2), subscription.next())
        .await
        .expect("selected-profile observation is bounded")
        .expect("selected-profile stream has another view")
}

fn locked(view: NativeLifecycleViewV1) {
    assert_eq!(view.state(), FirstDeviceUnlockStateV1::Locked);
    assert!(!view.is_terminal());
}

async fn terminal_once(subscription: &mut NativeProfileLifecycleSubscriptionV1, previous: u64) {
    let terminal = next_view(subscription).await;
    assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert!(terminal.is_terminal());
    assert!(terminal.sequence() > previous);
    for _ in 0..2 {
        assert!(
            timeout(Duration::from_secs(2), subscription.next())
                .await
                .expect("terminal observation never waits for another event")
                .is_none()
        );
    }
}

async fn sleep_transition(service: &Connection, data: &Fixture, sleeping: bool) {
    data.sleeping.store(sleeping, Ordering::SeqCst);
    service
        .emit_signal(
            None::<&str>,
            MANAGER_PATH,
            MANAGER,
            "PrepareForSleep",
            &(sleeping,),
        )
        .await
        .unwrap();
    if sleeping {
        wait_until(|| data.released(0)).await;
    } else {
        wait_until(|| data.count() == 2).await;
        assert!(!data.released(1));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_subscription_coalesces_lock_sleep_resume_without_unlock() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[(0, "profile.db", ProfileSlotIntentV1::OpenExisting)],
            );
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            wait_until(|| data.count() == 1).await;
            let mut fast = owner.subscribe_state().unwrap();
            let mut slow = owner.subscribe_state().unwrap();
            let initial = next_view(&mut fast).await;
            locked(initial);
            assert_eq!(initial.sequence(), 1);
            let slow_initial = next_view(&mut slow).await;
            locked(slow_initial);
            assert_eq!(slow_initial.sequence(), 1);

            data.locked.store(true, Ordering::SeqCst);
            service
                .emit_signal(None::<&str>, FIXTURE_PATH, SESSION, "Lock", &())
                .await
                .unwrap();
            let lock = next_view(&mut fast).await;
            locked(lock);
            assert!(lock.sequence() > initial.sequence());
            sleep_transition(&service, &data, true).await;
            let suspended = next_view(&mut fast).await;
            locked(suspended);
            assert!(suspended.sequence() > lock.sequence());
            data.locked.store(false, Ordering::SeqCst);
            sleep_transition(&service, &data, false).await;
            let resumed = next_view(&mut fast).await;
            locked(resumed);
            assert!(resumed.sequence() > suspended.sequence());
            assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);

            // The real source released and reacquired its inhibitor while this
            // reader was idle. Its next sequence counts one delivery, not the
            // intervening lock/sleep/resume events or native acknowledgements.
            let coalesced = next_view(&mut slow).await;
            locked(coalesced);
            assert_eq!(coalesced.sequence(), 2);
            let returned = owner.detach().await.unwrap();
            assert!(data.released(1));
            terminal_once(&mut fast, resumed.sequence()).await;
            terminal_once(&mut slow, coalesced.sequence()).await;
            assert_eq!(returned.selection().unwrap(), None);
            drop(returned);
            drop(service);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_subscription_cannot_retain_or_retarget_detached_lease() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[(0, "profile.db", ProfileSlotIntentV1::OpenExisting)],
            );
            let mut competitor = registry.attach().unwrap();
            let initial = registry.attach().unwrap();
            let identity = initial.observe_lifetime().unwrap();
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                initial,
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut old = owner.subscribe_state().unwrap();
            let initial_view = next_view(&mut old).await;
            locked(initial_view);
            assert_eq!(initial_view.sequence(), 1);
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );

            // Do not poll or drop the subscriber to assist either actual join.
            let returned = owner.detach().await.unwrap();
            assert!(data.released(0));
            assert!(identity.observes_owner(&returned).unwrap());
            assert_eq!(returned.selection().unwrap(), None);
            assert_eq!(
                competitor.select(ProfileSlotV1::One).unwrap().slot(),
                ProfileSlotV1::One
            );
            competitor.deselect().unwrap();
            terminal_once(&mut old, initial_view.sequence()).await;

            // The same attachment and slot get a new, actual source-bound
            // facade. The old stream must not silently follow that selection.
            let (replacement, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                returned,
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            wait_until(|| data.count() == 2).await;
            let mut fresh = replacement.subscribe_state().unwrap();
            let fresh_view = next_view(&mut fresh).await;
            locked(fresh_view);
            assert_eq!(fresh_view.sequence(), 1);
            assert!(
                timeout(Duration::from_secs(2), old.next())
                    .await
                    .unwrap()
                    .is_none()
            );
            let returned = replacement.detach().await.unwrap();
            assert!(data.released(1));
            terminal_once(&mut fresh, fresh_view.sequence()).await;
            assert!(identity.observes_owner(&returned).unwrap());
            drop(returned);
            drop(service);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_subscription_service_loss_is_terminal_once() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[(0, "profile.db", ProfileSlotIntentV1::OpenExisting)],
            );
            let mut competitor = registry.attach().unwrap();
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut subscription = owner.subscribe_state().unwrap();
            let initial = next_view(&mut subscription).await;
            locked(initial);

            service.release_name(SERVICE).await.unwrap();
            wait_until(|| data.released(0)).await;
            // No owner check or explicit stop manufactures the terminal view.
            terminal_once(&mut subscription, initial.sequence()).await;
            assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
            assert!(matches!(
                owner.subscribe_state(),
                Err(NativeLifecycleSubscriptionErrorV1::Stopped)
            ));
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            assert_eq!(
                owner.wait_for_cleanup(Duration::from_secs(3)).await,
                Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
            );
            drop(owner);
            released_selection(&mut competitor).await;
            competitor.deselect().unwrap();
            assert!(
                timeout(Duration::from_secs(2), subscription.next())
                    .await
                    .unwrap()
                    .is_none()
            );
            drop(service);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_subscription_capacity_is_two_and_drop_releases_slot() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[(0, "profile.db", ProfileSlotIntentV1::OpenExisting)],
            );
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            let mut first = owner.subscribe_state().unwrap();
            let mut second = owner.subscribe_state().unwrap();
            locked(next_view(&mut first).await);
            locked(next_view(&mut second).await);
            for _ in 0..2 {
                assert!(matches!(
                    owner.subscribe_state(),
                    Err(NativeLifecycleSubscriptionErrorV1::Capacity)
                ));
            }
            drop(first);
            let mut replacement = owner.subscribe_state().unwrap();
            let replacement_view = next_view(&mut replacement).await;
            locked(replacement_view);
            assert_eq!(replacement_view.sequence(), 1);
            assert!(matches!(
                owner.subscribe_state(),
                Err(NativeLifecycleSubscriptionErrorV1::Capacity)
            ));
            let returned = owner.detach().await.unwrap();
            assert!(data.released(0));
            terminal_once(&mut second, 1).await;
            terminal_once(&mut replacement, replacement_view.sequence()).await;
            assert_eq!(returned.selection().unwrap(), None);
            drop(returned);
            drop(service);
        })
        .await;
}
