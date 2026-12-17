//! Owned-worker observations; synthetic readiness never grants native authority.
use super::*;
use std::{cell::Cell, rc::Rc};
use tokio::sync::mpsc;

type Release = oneshot::Sender<Result<()>>;

struct Dropped(Rc<Cell<bool>>);
impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

fn fixture(local: &LocalSet) -> (NativeLogindStartupV1, Release, Rc<Cell<bool>>) {
    let (controller, observer) =
        NativeLifecycleControllerV1::start_in(local, Duration::from_secs(10)).unwrap();
    let (stop, stopped) = oneshot::channel();
    let (ready, started) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let (client, queries) = mpsc::channel(1);
    let dropped = Rc::new(Cell::new(false));
    let marker = Dropped(dropped.clone());
    let task = local.spawn_local(async move {
        let _marker = marker;
        let _queries = queries;
        let _stopped = stopped;
        released
            .await
            .unwrap_or(Err(NativeLogindErrorV1::SourceLost))
    });
    let guard = NativeLogindGuardV1 {
        observer,
        stop: Some(stop),
        task: Some(task),
        client,
        status: controller.status.clone(),
        owner: controller.requests.downgrade(),
    };
    ready.send(Ok(())).unwrap();
    let owner = NativeLogindStartupV1::from_binding(
        controller,
        Ok((guard, started)),
        Instant::now() + STARTUP_LIMIT,
    );
    (owner, release, dropped)
}

async fn observe(owner: &mut NativeLogindStartupV1) -> NativeLogindStartupCleanupV1 {
    owner.wait_cleanup(Duration::from_millis(30)).await.unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unpolled_readiness_stops_but_retains_both_workers_and_partial_joins() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, release, dropped) = fixture(&local);
            drop(owner.wait_ready());
            let deadline = owner.cleanup.as_ref().unwrap().deadline;
            assert!(owner.controller.as_ref().unwrap().task.is_some());
            assert!(owner.guard.as_ref().unwrap().task.is_some());
            assert!(owner.guard.as_ref().unwrap().stop.is_none());
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::Pending
            );
            assert_eq!(owner.cleanup.as_ref().unwrap().controller, Some(true));
            assert!(!dropped.get());
            drop(owner.wait_cleanup(Duration::from_secs(1)));
            assert_eq!(owner.cleanup.as_ref().unwrap().deadline, deadline);
            release.send(Ok(())).unwrap();
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::Joined
            );
            assert!(dropped.get());
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::Joined
            );
            assert!(owner.wait_ready().await.is_err());
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn ready_owner_retains_workers_for_spawn_failure_cleanup() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, release, dropped) = fixture(&local);
            owner.wait_ready().await.unwrap();
            assert!(owner.phase == Phase::Ready && owner.cleanup.is_none());
            assert!(owner.guard.as_ref().unwrap().task.is_some());
            release.send(Ok(())).unwrap();
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::Joined
            );
            assert!(dropped.get());
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_pending_readiness_cannot_restart_or_renew_deadline() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, release, _) = fixture(&local);
            let (_ready, started) = oneshot::channel();
            owner.started = Some(started);
            let original = owner.deadline;
            assert!(
                tokio::time::timeout(Duration::from_millis(10), owner.wait_ready())
                    .await
                    .is_err()
            );
            assert_eq!(owner.deadline, original);
            assert!(owner.cleanup.is_some());
            assert!(owner.wait_ready().await.is_err());
            release.send(Ok(())).unwrap();
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::Joined
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn source_error_is_sticky_and_both_joins_are_observed() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, release, dropped) = fixture(&local);
            release
                .send(Err(NativeLogindErrorV1::CleanupUnconfirmed))
                .unwrap();
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::FailedRetired
            );
            assert_eq!(owner.cleanup.as_ref().unwrap().controller, Some(true));
            assert_eq!(owner.cleanup.as_ref().unwrap().source, Some(false));
            assert!(dropped.get());
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::FailedRetired
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn controller_panic_does_not_hide_pending_source() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, release, _) = fixture(&local);
            let controller = owner.controller.as_mut().unwrap();
            let old = controller.task.take().unwrap();
            old.abort();
            assert!(old.await.unwrap_err().is_cancelled());
            controller.task =
                Some(local.spawn_local(async { panic!("owned controller test fault") }));
            tokio::task::yield_now().await;
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::FailedPending
            );
            release.send(Ok(())).unwrap();
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::FailedRetired
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn expired_readiness_and_forced_source_abort_never_become_success() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, _release, dropped) = fixture(&local);
            owner.deadline = Instant::now();
            assert!(owner.wait_ready().await.is_err());
            let original_stop = owner.cleanup.as_ref().unwrap().deadline;
            tokio::time::advance(CLEANUP_LIMIT).await;
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::FailedRetired
            );
            assert!(dropped.get());
            assert_eq!(owner.cleanup.as_ref().unwrap().deadline, original_stop);
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::FailedRetired
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn invalid_cleanup_budgets_still_fence_and_late_join_stays_late() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (mut owner, release, _) = fixture(&local);
            for budget in [Duration::ZERO, Duration::from_secs(61)] {
                assert!(owner.wait_cleanup(budget).await.is_err());
                assert!(owner.cleanup.is_some());
            }
            release.send(Ok(())).unwrap();
            tokio::task::yield_now().await;
            tokio::time::advance(CLEANUP_LIMIT).await;
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::JoinedAfterDeadline
            );
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn missing_source_after_binding_refusal_retains_controller() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, _) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
            let mut owner = NativeLogindStartupV1::from_binding(
                controller,
                Err(NativeLogindErrorV1::SourceUnavailable),
                Instant::now() + STARTUP_LIMIT,
            );
            assert_eq!(
                owner.wait_ready().await,
                Err(NativeLogindErrorV1::SourceUnavailable)
            );
            assert_eq!(
                observe(&mut owner).await,
                NativeLogindStartupCleanupV1::Joined
            );
            assert!(!owner.source_created);
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn real_fixed_system_startup_retains_handles_before_any_os_poll() {
    let local = LocalSet::new();
    assert!(NativeLogindStartupV1::begin(&local, Duration::ZERO).is_err());
    let mut owner = NativeLogindStartupV1::begin(&local, Duration::from_secs(10)).unwrap();
    assert!(owner.controller.as_ref().unwrap().task.is_some());
    assert!(owner.guard.as_ref().unwrap().task.is_some());
    drop(owner.wait_ready());
    // The LocalSet is never driven: no system bus, keyring, store or desktop I/O.
    drop(local);
    assert_eq!(
        observe(&mut owner).await,
        NativeLogindStartupCleanupV1::FailedRetired
    );
}
