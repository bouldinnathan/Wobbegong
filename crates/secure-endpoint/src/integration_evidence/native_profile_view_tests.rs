//! Isolated weak-scope tests. The synthetic source task is never a public source.
#![allow(clippy::await_holding_lock)]
use super::super::super::NativeLifecycleObservationV1;
use super::super::tests::{Files, PROFILE_TEST, registry};
use super::*;
use std::{
    future::pending,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Wake, Waker},
    time::Duration,
};
use tokio::task::{JoinHandle, LocalSet};
use wobbegong_secure_repository_linux::{
    NativeProfileRegistryV1, ProfileRegistryErrorV1, ProfileSlotIntentV1, ProfileSlotV1,
};

fn prepared(
    local: &LocalSet,
    registry: &NativeProfileRegistryV1,
) -> (
    NativeProfileLifecycleV1,
    super::super::super::NativeLifecycleObserverV1,
) {
    NativeProfileLifecycleV1::prepare(
        local,
        Duration::from_secs(30),
        registry.attach().unwrap(),
        ProfileSlotV1::One,
    )
    .unwrap()
}

// Private tests can supply an owned pending task solely to exercise passive
// liveness bookkeeping. The public constructor rejects this source-less owner.
fn subscribe(
    owner: &NativeProfileLifecycleV1,
    source: &JoinHandle<()>,
) -> Result<NativeProfileLifecycleSubscriptionV1, NativeLifecycleSubscriptionErrorV1> {
    owner.views.as_ref().unwrap().subscribe(
        owner.controller.as_ref().unwrap(),
        owner.binding.as_ref().unwrap(),
        source.abort_handle(),
    )
}

async fn cleanup(local: &LocalSet, owner: NativeProfileLifecycleV1, source: JoinHandle<()>) {
    source.abort();
    local
        .run_until(async {
            owner.detach().await.unwrap();
            assert!(source.await.unwrap_err().is_cancelled());
        })
        .await;
}

fn pending_once<F: Future>(future: std::pin::Pin<&mut F>, waker: &Waker) {
    assert!(future.poll(&mut Context::from_waker(waker)).is_pending());
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_public_admission_refuses_prepared_source_less_owner() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (owner, _observer) = prepared(&local, &registry);
    assert_eq!(
        owner.subscribe_state().unwrap_err(),
        NativeLifecycleSubscriptionErrorV1::Stopped
    );
    let source = local.spawn_local(pending());
    cleanup(&local, owner, source).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_both_capacity_limits_and_drop_release_exact_slots() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (owner, _observer) = prepared(&local, &registry);
    let source = local.spawn_local(pending());
    let controller = owner.controller.as_ref().unwrap();
    let mut raw: Vec<_> = (0..7)
        .map(|_| controller.subscribe_state().unwrap())
        .collect();
    let first = subscribe(&owner, &source).unwrap();
    assert_eq!(
        subscribe(&owner, &source).unwrap_err(),
        NativeLifecycleSubscriptionErrorV1::Capacity
    );
    assert_eq!(owner.views.as_ref().unwrap().count.get(), 1);
    drop(raw.pop());
    let second = subscribe(&owner, &source).unwrap();
    assert_eq!(
        subscribe(&owner, &source).unwrap_err(),
        NativeLifecycleSubscriptionErrorV1::Capacity
    );
    assert_eq!(owner.views.as_ref().unwrap().count.get(), 2);
    drop(first);
    let third = subscribe(&owner, &source).unwrap();
    drop((second, third, raw));
    assert_eq!(owner.views.as_ref().unwrap().count.get(), 0);
    let all: Vec<_> = (0..8)
        .map(|_| controller.subscribe_state().unwrap())
        .collect();
    assert_eq!(
        controller.subscribe_state().unwrap_err(),
        NativeLifecycleSubscriptionErrorV1::Capacity
    );
    drop(all);
    cleanup(&local, owner, source).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_cancelled_wait_coalesces_without_activity_or_sequence_consumption() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (owner, observer) = prepared(&local, &registry);
    let source = local.spawn_local(pending());
    let mut view = subscribe(&owner, &source).unwrap();
    let strong = Rc::strong_count(owner.binding.as_ref().unwrap());
    let initial = view.next().await.unwrap();
    assert_eq!(initial.sequence(), 1);
    assert_eq!(initial.state(), FirstDeviceUnlockStateV1::Locked);
    assert!(!initial.is_terminal());
    let before = *owner.controller.as_ref().unwrap().status.borrow();
    for _ in 0..4 {
        let mut wait = Box::pin(view.next());
        pending_once(wait.as_mut(), Waker::noop());
        assert_eq!(Rc::strong_count(owner.binding.as_ref().unwrap()), strong);
        drop(wait);
    }
    observer.observe(NativeLifecycleObservationV1::SessionLocked);
    observer.observe(NativeLifecycleObservationV1::Suspending);
    observer.observe(NativeLifecycleObservationV1::Active);
    let update = view.next().await.unwrap();
    assert_eq!(update.sequence(), 2);
    assert_eq!(update.state(), FirstDeviceUnlockStateV1::Locked);
    assert!(!update.is_terminal());
    let mut wait = Box::pin(view.next());
    pending_once(wait.as_mut(), Waker::noop());
    drop(wait);
    let after = *owner.controller.as_ref().unwrap().status.borrow();
    assert_eq!(before.idle_deadline, after.idle_deadline);
    assert_eq!(before.epoch, after.epoch);
    assert_eq!(owner.controller.as_ref().unwrap().requests.capacity(), 1);
    drop(view);
    cleanup(&local, owner, source).await;
}

struct WakeCount(AtomicUsize);

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_fenced_update_retires_without_waiting_for_source_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (mut owner, _observer) = prepared(&local, &registry);
    let source = local.spawn_local(pending());
    // A private status sender isolates the projection boundary; it is never
    // returned by the production owner or accepted by public subscription APIs.
    let mut status = *owner.controller.as_ref().unwrap().status.borrow();
    let (sender, receiver) = watch::channel(status);
    owner.controller.as_mut().unwrap().status = receiver;
    let mut view = subscribe(&owner, &source).unwrap();
    assert_eq!(view.next().await.unwrap().sequence(), 1);
    status.state = FirstDeviceUnlockStateV1::Fenced;
    sender.send_replace(status);
    let terminal = view.next().await.unwrap();
    assert_eq!(terminal.sequence(), 2);
    assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(terminal.is_terminal());
    assert_eq!(view.next().await, None);
    assert_eq!(owner.views.as_ref().unwrap().count.get(), 0);
    assert_eq!(
        format!("{view:?}"),
        "NativeProfileLifecycleSubscriptionV1([redacted])"
    );
    cleanup(&local, owner, source).await;
}

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_facade_close_wakes_without_driving_owned_cleanup() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (owner, _observer) = prepared(&local, &registry);
    let source = local.spawn_local(pending());
    let native_task = owner.fixture_native_abort_handle();
    let binding = Rc::downgrade(owner.binding.as_ref().unwrap());
    let mut view = subscribe(&owner, &source).unwrap();
    view.next().await.unwrap();
    let wake = Arc::new(WakeCount(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wake));
    let mut wait = Box::pin(view.next());
    pending_once(wait.as_mut(), &waker);
    let mut competitor = registry.attach().unwrap();
    drop(owner);
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert!(!native_task.is_finished());
    assert!(binding.upgrade().is_some());
    let terminal = wait.await.unwrap();
    assert_eq!(terminal.sequence(), 2);
    assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert!(terminal.is_terminal());
    assert_eq!(view.next().await, None);
    assert!(view.native.is_none() && view.permit.is_none());
    assert_eq!(
        competitor.select(ProfileSlotV1::One),
        Err(ProfileRegistryErrorV1::Busy)
    );
    source.abort();
    local
        .run_until(async {
            assert!(source.await.unwrap_err().is_cancelled());
        })
        .await;
    assert!(native_task.is_finished());
    assert!(binding.upgrade().is_none());
    assert!(competitor.select(ProfileSlotV1::One).is_ok());
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_registry_loss_rechecked_before_initial_and_pending_delivery() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for initial in [true, false] {
        let files = Files::new();
        let registry = registry(
            &files,
            &[(0, "profile.db", ProfileSlotIntentV1::OpenExisting)],
        );
        let local = LocalSet::new();
        let (owner, observer) = prepared(&local, &registry);
        let source = local.spawn_local(pending());
        let mut view = subscribe(&owner, &source).unwrap();
        if !initial {
            assert_eq!(view.next().await.unwrap().sequence(), 1);
        }
        let mut wait = Box::pin(view.next());
        if !initial {
            pending_once(wait.as_mut(), Waker::noop());
        }
        std::fs::rename(files.path("profile.db"), files.path("old.db")).unwrap();
        observer.observe(NativeLifecycleObservationV1::Active);
        let terminal = wait.await.unwrap();
        assert_eq!(terminal.sequence(), if initial { 1 } else { 2 });
        assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(terminal.is_terminal());
        assert_eq!(view.next().await, None);
        assert_eq!(owner.views.as_ref().unwrap().count.get(), 0);
        let native_task = owner.fixture_native_abort_handle();
        drop(owner);
        source.abort();
        local
            .run_until(async {
                assert!(source.await.unwrap_err().is_cancelled());
            })
            .await;
        assert!(native_task.is_finished());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_same_slot_reselection_never_retargets_old_subscription() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (owner, _observer) = prepared(&local, &registry);
    let source = local.spawn_local(pending());
    let old_binding = Rc::downgrade(owner.binding.as_ref().unwrap());
    let old_selection = owner.selection().unwrap();
    let mut old = subscribe(&owner, &source).unwrap();
    old.next().await.unwrap();
    let returned = local.run_until(owner.detach()).await.unwrap();
    assert!(old_binding.upgrade().is_none());
    let (new_owner, _observer) = NativeProfileLifecycleV1::prepare(
        &local,
        Duration::from_secs(30),
        returned,
        ProfileSlotV1::One,
    )
    .unwrap();
    assert_eq!(old_selection, new_owner.selection().unwrap());
    let mut new_view = subscribe(&new_owner, &source).unwrap();
    assert_eq!(new_view.next().await.unwrap().sequence(), 1);
    let terminal = old.next().await.unwrap();
    assert!(terminal.is_terminal());
    assert_eq!(terminal.sequence(), 2);
    assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert_eq!(old.next().await, None);
    assert_eq!(new_owner.views.as_ref().unwrap().count.get(), 1);
    drop(new_view);
    cleanup(&local, new_owner, source).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_finished_source_and_unpolled_cleanup_end_initial_stream() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for source_failure in [true, false] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
        let local = LocalSet::new();
        let (mut owner, _observer) = prepared(&local, &registry);
        let source = local.spawn_local(pending());
        let mut view = subscribe(&owner, &source).unwrap();
        if source_failure {
            source.abort();
            local
                .run_until(async {
                    for _ in 0..8 {
                        tokio::task::yield_now().await;
                    }
                })
                .await;
            assert!(source.is_finished());
        } else {
            drop(owner.wait_for_cleanup(Duration::ZERO));
            assert!(owner.subscribe_state().is_err());
        }
        let terminal = view.next().await.unwrap();
        assert_eq!(terminal.sequence(), 1);
        assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(terminal.is_terminal());
        assert_eq!(view.next().await, None);
        cleanup(&local, owner, source).await;
    }
}

#[cfg(feature = "native-linux-core-profile-evidence")]
#[tokio::test(flavor = "current_thread")]
async fn native_profile_view_facade_retirement_closes_before_retained_owner_cleanup() {
    use super::super::SelectedRetirement;
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "new.db", ProfileSlotIntentV1::CreateNew)]);
    let local = LocalSet::new();
    let (mut owner, _observer) = prepared(&local, &registry);
    let source = local.spawn_local(pending());
    let retirement = SelectedRetirement::new();
    owner.retirement = Some(retirement.reserve().unwrap());
    let binding = Rc::downgrade(owner.binding.as_ref().unwrap());
    let mut view = subscribe(&owner, &source).unwrap();
    view.next().await.unwrap();
    drop(owner);
    assert!(retirement.0.borrow().pending.is_some());
    assert!(binding.upgrade().is_some());
    let terminal = view.next().await.unwrap();
    assert!(terminal.is_terminal());
    assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert_eq!(view.next().await, None);
    retirement.begin_cleanup();
    source.abort();
    local
        .run_until(async {
            tokio::time::timeout(
                Duration::from_secs(1),
                poll_fn(|cx| {
                    if retirement.poll(cx) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                }),
            )
            .await
            .unwrap();
            assert!(source.await.unwrap_err().is_cancelled());
        })
        .await;
    assert!(!retirement.failed() && !retirement.late());
    assert!(binding.upgrade().is_none());
    assert!(
        registry
            .attach()
            .unwrap()
            .select(ProfileSlotV1::One)
            .is_ok()
    );
}
