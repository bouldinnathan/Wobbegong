//! Opt-in locked-profile ownership tests against the private login1 fixture.
//! Synthetic registry bytes are never opened as a store and confer no authority.
#![allow(clippy::await_holding_lock)]

use super::super::super::profiles::{
    NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1,
    tests::{Files, PROFILE_TEST, registry},
};
use super::*;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::{
    task::LocalSet,
    time::{Duration, sleep, timeout},
};
use wobbegong_secure_repository_linux::{
    NativeProfileAttachmentV1, ProfileRegistryErrorV1, ProfileSlotIntentV1, ProfileSlotV1,
};

#[path = "profile_view_fixture_tests.rs"]
mod profile_views;

async fn released_selection(attachment: &mut NativeProfileAttachmentV1) {
    timeout(Duration::from_secs(5), async {
        loop {
            match attachment.select(ProfileSlotV1::One) {
                Ok(_) => return,
                Err(ProfileRegistryErrorV1::Busy) => sleep(Duration::from_millis(10)).await,
                Err(error) => panic!("profile fixture selection became unavailable: {error:?}"),
            }
        }
    })
    .await
    .expect("profile fixture lease release is bounded");
}

fn poll_pending<F: Future>(future: Pin<&mut F>) {
    assert!(matches!(
        future.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn retained_selected_cleanup_survives_cancelled_waits_and_keeps_exact_lease() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for poll_first_wait in [false, true] {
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
                assert!(!identity.observes_owner(&competitor).unwrap());
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                    &local,
                    initial,
                    bus.connect().await,
                    uid,
                );
                started.await.unwrap().unwrap();
                wait_until(|| data.count() == 1).await;
                let baseline = data.owner_lookups.load(Ordering::SeqCst);
                data.pause_owner_lookup.store(true, Ordering::SeqCst);
                wait_until(|| data.owner_lookups.load(Ordering::SeqCst) > baseline).await;
                let held_lookup = data.owner_lookups.load(Ordering::SeqCst);
                let native_task = owner.fixture_native_abort_handle();

                let mut observation = Box::pin(owner.wait_for_cleanup(Duration::from_secs(1)));
                if poll_first_wait {
                    poll_pending(observation.as_mut());
                }
                drop(observation);
                // Creating even the unpolled wait must close the native
                // projection without transferring the selected registry lease.
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert!(owner.selection().is_err());
                wait_until(|| native_task.is_finished()).await;
                assert!(!data.released(0));
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );

                let mut observation = Box::pin(owner.wait_for_cleanup(Duration::from_secs(1)));
                poll_pending(observation.as_mut());
                drop(observation);
                assert_eq!(
                    owner.wait_for_cleanup(Duration::from_millis(20)).await,
                    Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
                );
                assert_eq!(data.owner_lookups.load(Ordering::SeqCst), held_lookup);
                assert!(!data.released(0), "short observation released held source");
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );

                // Release this exact private service call before asserting the
                // resumed join result. No timeout or cancelled wait creates it.
                data.pause_owner_lookup.store(false, Ordering::SeqCst);
                let resumed = owner.wait_for_cleanup(Duration::from_secs(3)).await;
                assert_eq!(resumed, Ok(()));
                assert!(native_task.is_finished());
                assert!(data.released(0));
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy),
                    "observing joined cleanup released the facade's lease"
                );
                assert_eq!(
                    owner.wait_for_cleanup(Duration::from_millis(20)).await,
                    Ok(())
                );

                let returned = owner.detach().await.unwrap();
                assert!(identity.observes_owner(&returned).unwrap());
                assert_eq!(returned.selection().unwrap(), None);
                assert_eq!(
                    returned.configured_slots().unwrap(),
                    [true, false, false, false]
                );
                assert_eq!(
                    competitor.select(ProfileSlotV1::One).unwrap().slot(),
                    ProfileSlotV1::One
                );
                competitor.deselect().unwrap();
                drop(returned);
                drop(service);
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn retained_selected_cleanup_preserves_actual_source_failure_until_owner_drop() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["startup", "service-loss"] {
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
                if fault == "startup" {
                    data.refuse_inhibit.store(true, Ordering::SeqCst);
                }
                let (mut owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                    &local,
                    registry.attach().unwrap(),
                    bus.connect().await,
                    uid,
                );
                let native_task = owner.fixture_native_abort_handle();
                if fault == "startup" {
                    assert!(started.await.unwrap().is_err());
                } else {
                    started.await.unwrap().unwrap();
                    wait_until(|| data.count() == 1).await;
                    service.release_name(SERVICE).await.unwrap();
                }
                wait_until(|| owner.selection().is_err()).await;
                for _ in 0..2 {
                    assert_eq!(
                        owner.wait_for_cleanup(Duration::from_secs(3)).await,
                        Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
                    );
                    assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
                    assert_eq!(
                        competitor.select(ProfileSlotV1::One),
                        Err(ProfileRegistryErrorV1::Busy)
                    );
                }
                assert!(native_task.is_finished());
                if fault == "service-loss" {
                    assert!(data.released(0));
                } else {
                    assert_eq!(data.count(), 0);
                }
                drop(owner);
                released_selection(&mut competitor).await;
                competitor.deselect().unwrap();
                drop(service);
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_detach_joins_source_before_releasing_selection() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
            let mut competitor = registry.attach().unwrap();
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
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );

            let returned = owner.detach().await.unwrap();
            assert!(returned.selection().unwrap().is_none());
            assert_eq!(
                returned.configured_slots().unwrap(),
                [true, false, false, false]
            );
            assert!(data.released(0), "successful detach retained inhibitor");
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            competitor.deselect().unwrap();
            drop(returned);
            drop(service);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_drop_and_cancel_hold_lease_until_tasks_run() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for mode in ["owner-drop", "detach-unpolled", "detach-polled"] {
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
                let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                    &local,
                    registry.attach().unwrap(),
                    bus.connect().await,
                    uid,
                );
                started.await.unwrap().unwrap();
                wait_until(|| data.count() == 1).await;

                match mode {
                    "owner-drop" => drop(owner),
                    "detach-unpolled" => drop(owner.detach()),
                    "detach-polled" => {
                        let mut detach = Box::pin(owner.detach());
                        poll_pending(detach.as_mut());
                        drop(detach);
                    }
                    _ => unreachable!(),
                }
                // Neither retained task has been driven since cancellation.
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                wait_until(|| data.released(0)).await;
                released_selection(&mut competitor).await;
                competitor.deselect().unwrap();
                drop(service);
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_startup_or_service_loss_never_reports_success() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["startup", "service-loss"] {
        let local = LocalSet::new();
        local
            .run_until(async {
                let files = Files::new();
                let registry =
                    registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
                let mut competitor = registry.attach().unwrap();
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                if fault == "startup" {
                    data.refuse_inhibit.store(true, Ordering::SeqCst);
                }
                let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                    &local,
                    registry.attach().unwrap(),
                    bus.connect().await,
                    uid,
                );
                if fault == "startup" {
                    assert!(started.await.unwrap().is_err());
                } else {
                    started.await.unwrap().unwrap();
                    wait_until(|| data.count() == 1).await;
                    service.release_name(SERVICE).await.unwrap();
                }
                wait_until(|| owner.selection().is_err()).await;
                assert_eq!(
                    competitor.select(ProfileSlotV1::One),
                    Err(ProfileRegistryErrorV1::Busy)
                );
                assert!(matches!(
                    owner.detach().await,
                    Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
                ));
                if data.count() != 0 {
                    wait_until(|| data.released(0)).await;
                }
                released_selection(&mut competitor).await;
                competitor.deselect().unwrap();
                drop(service);
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn pending_private_bus_source_keeps_profile_lease_after_native_cancellation() {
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
            let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            wait_until(|| data.count() == 1).await;

            let baseline = data.owner_lookups.load(Ordering::SeqCst);
            data.pause_owner_lookup.store(true, Ordering::SeqCst);
            wait_until(|| data.owner_lookups.load(Ordering::SeqCst) > baseline).await;
            let native_task = owner.fixture_native_abort_handle();
            let mut detach = Box::pin(owner.detach());
            poll_pending(detach.as_mut());
            drop(detach);
            wait_until(|| native_task.is_finished()).await;
            assert_eq!(
                competitor.select(ProfileSlotV1::One),
                Err(ProfileRegistryErrorV1::Busy)
            );
            assert!(!data.released(0), "blocked source released inhibitor early");

            data.pause_owner_lookup.store(false, Ordering::SeqCst);
            wait_until(|| data.released(0)).await;
            released_selection(&mut competitor).await;
            competitor.deselect().unwrap();
            drop(service);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_profile_detach_timeout_retains_both_undriven_tasks() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "profile.db", ProfileSlotIntentV1::CreateNew)]);
    let mut competitor = registry.attach().unwrap();
    let local = LocalSet::new();
    let (owner, bus, service, data) = local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (owner, started) = NativeProfileLifecycleV1::start_fixture_in(
                &local,
                registry.attach().unwrap(),
                bus.connect().await,
                uid,
            );
            started.await.unwrap().unwrap();
            assert_eq!(data.count(), 1);
            (owner, bus, service, data)
        })
        .await;
    let native_task = owner.fixture_native_abort_handle();
    // Stop driving the LocalSet before advancing the waiter's original clock.
    // No fixture RPC or task destructor can supply a cleanup success here.
    tokio::time::pause();
    let mut detach = Box::pin(owner.detach());
    poll_pending(detach.as_mut());
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(matches!(
        detach.await,
        Err(NativeProfileLifecycleErrorV1::CleanupUnconfirmed)
    ));
    assert!(!native_task.is_finished());
    assert!(!data.released(0));
    assert_eq!(
        competitor.select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    tokio::time::resume();
    local
        .run_until(async {
            wait_until(|| native_task.is_finished() && data.released(0)).await;
            released_selection(&mut competitor).await;
            competitor.deselect().unwrap();
        })
        .await;
    assert!(!files.path("profile.db").exists());
    drop(service);
    drop(bus);
}
