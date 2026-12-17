//! Memory-only admission-to-consumption deadline tests for both lifecycle roles.
//!
//! These fixtures exercise Tokio time and the private owner queue only. A caller
//! timeout is not evidence of rollback, cleanup, durability, or native execution.

use super::tests::{DropFlag, enqueue, seeded, seeded_with_session};
use super::*;
use crate::integration_evidence::first_device::recovery_tests::recovered_unlock_fixture;
use crate::integration_evidence::{NativeRecoveredDeviceSessionV1, RecoveredDeviceUnlockStateV1};
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::task::{Context, Poll, Waker};

type Reply<'a> = Pin<Box<dyn Future<Output = Result<Response, NativeLifecycleErrorV1>> + 'a>>;

fn role_seeded(
    local: &LocalSet,
    recovered: bool,
) -> (NativeLifecycleControllerV1, NativeLifecycleObserverV1) {
    if recovered {
        let roles = recovered_unlock_fixture();
        assert_eq!(roles.state(), RecoveredDeviceUnlockStateV1::Unlocked);
        let owner = NativeRecoveredDeviceSessionV1::test_with_roles(roles);
        seeded_with_session(
            local,
            Duration::from_secs(3_600),
            Session::Recovered(Box::new(owner)),
        )
    } else {
        seeded(local, Duration::from_secs(3_600))
    }
}

fn admit<'a>(controller: &'a NativeLifecycleControllerV1, command: Command) -> Reply<'a> {
    let mut reply: Reply<'a> = Box::pin(controller.request(command));
    assert!(
        reply
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    reply
}

fn expect_interrupted(reply: &mut Reply<'_>) {
    assert!(matches!(
        reply.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
    ));
}

async fn settle_owner() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn queued_unstarted_request_expires_at_original_admission_without_touch_or_revocation() {
    for recovered in [false, true] {
        for elapsed in [
            OPERATION_TIMEOUT,
            OPERATION_TIMEOUT + Duration::from_secs(1),
        ] {
            let local = LocalSet::new();
            let (controller, _observer) = role_seeded(&local, recovered);
            local.run_until(controller.user_activity()).await.unwrap();
            let idle_deadline = controller.status.borrow().idle_deadline;
            let epoch = controller.status.borrow().epoch;
            let touches = Arc::new(AtomicUsize::new(0));
            let response = enqueue(&controller, Command::Touch(Arc::clone(&touches)));

            // The owner LocalSet has not been driven since queue admission.
            tokio::time::advance(elapsed).await;
            assert!(matches!(
                local.run_until(response).await.unwrap(),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            assert_eq!(touches.load(Ordering::SeqCst), 0);
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
            assert_eq!(controller.status.borrow().epoch, epoch);
            assert_eq!(controller.status.borrow().idle_deadline, idle_deadline);
            // Unlike Touch, activity checks the actual held Session state.
            local.run_until(controller.user_activity()).await.unwrap();
            local.run_until(controller.shutdown()).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn admitted_request_times_out_while_owner_localset_is_undriven_and_never_executes_later() {
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = role_seeded(&local, recovered);
        let touches = Arc::new(AtomicUsize::new(0));
        let mut reply = admit(&controller, Command::Touch(Arc::clone(&touches)));

        tokio::time::advance(OPERATION_TIMEOUT).await;
        expect_interrupted(&mut reply);
        drop(reply);
        local.run_until(settle_owner()).await;
        assert_eq!(touches.load(Ordering::SeqCst), 0);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        local.run_until(controller.user_activity()).await.unwrap();
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn active_work_uses_admission_deadline_at_release_before_at_and_after_boundary() {
    for recovered in [false, true] {
        for release_at in [29_u64, 30, 31] {
            let local = LocalSet::new();
            let (controller, _observer) = role_seeded(&local, recovered);
            let (started, ready) = oneshot::channel();
            let (release, proceed) = oneshot::channel();
            let dropped = Arc::new(AtomicBool::new(false));
            let touches = Arc::new(AtomicUsize::new(0));
            let response = enqueue(
                &controller,
                Command::WaitForRelease {
                    started,
                    release: proceed,
                    dropped: DropFlag(Arc::clone(&dropped)),
                    touches: Arc::clone(&touches),
                },
            );

            tokio::time::advance(Duration::from_secs(20)).await;
            local.run_until(ready).await.unwrap();
            tokio::time::advance(Duration::from_secs(release_at - 20)).await;
            assert!(release.send(()).is_ok());
            let result = local.run_until(response).await.unwrap();
            assert!(dropped.load(Ordering::SeqCst));
            if release_at < 30 {
                assert!(matches!(result, Ok(Response::Done)));
                assert_eq!(touches.load(Ordering::SeqCst), 1);
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
            } else {
                assert!(matches!(result, Err(NativeLifecycleErrorV1::Interrupted)));
                assert_eq!(touches.load(Ordering::SeqCst), 0);
                // Publication follows operation-future destruction and owned-state revocation.
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                assert!(matches!(
                    local
                        .run_until(controller.request(Command::AssertCleared))
                        .await,
                    Ok(Response::Done)
                ));
            }
            local.run_until(controller.shutdown()).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_owner_success_still_expires_at_original_caller_response_deadline() {
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = role_seeded(&local, recovered);
        let touches = Arc::new(AtomicUsize::new(0));
        let mut reply = admit(&controller, Command::Touch(Arc::clone(&touches)));
        local.run_until(settle_owner()).await;
        assert_eq!(touches.load(Ordering::SeqCst), 1);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        local.run_until(controller.user_activity()).await.unwrap();

        // Owner work and reply publication completed, but the caller did not consume it.
        tokio::time::advance(OPERATION_TIMEOUT).await;
        expect_interrupted(&mut reply);
        drop(reply);
        assert_eq!(touches.load(Ordering::SeqCst), 1);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn closed_queued_caller_does_not_revoke_valid_existing_roles() {
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = role_seeded(&local, recovered);
        let epoch = controller.status.borrow().epoch;
        let (started, ready) = oneshot::channel();
        let (release, proceed) = oneshot::channel();
        let active_dropped = Arc::new(AtomicBool::new(false));
        let active_touches = Arc::new(AtomicUsize::new(0));
        let active = enqueue(
            &controller,
            Command::WaitForRelease {
                started,
                release: proceed,
                dropped: DropFlag(Arc::clone(&active_dropped)),
                touches: Arc::clone(&active_touches),
            },
        );
        local.run_until(ready).await.unwrap();

        let abandoned_touches = Arc::new(AtomicUsize::new(0));
        let abandoned = admit(&controller, Command::Touch(Arc::clone(&abandoned_touches)));
        drop(abandoned);
        assert!(release.send(()).is_ok());
        assert!(matches!(
            local.run_until(active).await.unwrap(),
            Ok(Response::Done)
        ));
        local.run_until(settle_owner()).await;

        assert!(active_dropped.load(Ordering::SeqCst));
        assert_eq!(active_touches.load(Ordering::SeqCst), 1);
        assert_eq!(abandoned_touches.load(Ordering::SeqCst), 0);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        assert_eq!(controller.status.borrow().epoch, epoch);
        local.run_until(controller.user_activity()).await.unwrap();
        local.run_until(controller.shutdown()).await;
    }
}

struct CountedReadyOnSecondPoll {
    polls: Arc<AtomicUsize>,
    effects: Arc<AtomicUsize>,
}

impl Future for CountedReadyOnSecondPoll {
    type Output = Result<Response, NativeLifecycleErrorV1>;

    fn poll(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<Self::Output> {
        if self.polls.fetch_add(1, Ordering::SeqCst) == 0 {
            Poll::Pending
        } else {
            self.effects.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(Ok(Response::Done))
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn operation_poll_guard_refuses_before_polling_at_each_strict_deadline() {
    for use_idle_deadline in [false, true] {
        let cutoff = Duration::from_secs(10);
        for elapsed in [
            cutoff.checked_sub(Duration::from_nanos(1)).unwrap(),
            cutoff,
            cutoff + Duration::from_nanos(1),
        ] {
            let start = Instant::now();
            let operation_deadline = if use_idle_deadline {
                start + Duration::from_secs(100)
            } else {
                start + Duration::from_secs(10)
            };
            let idle_deadline = use_idle_deadline.then(|| start + Duration::from_secs(10));
            let polls = Arc::new(AtomicUsize::new(0));
            let effects = Arc::new(AtomicUsize::new(0));
            let operation = CountedReadyOnSecondPoll {
                polls: Arc::clone(&polls),
                effects: Arc::clone(&effects),
            };
            let mut guarded = Box::pin(guard_operation_deadlines(
                operation,
                operation_deadline,
                idle_deadline,
            ));
            assert!(
                guarded
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(polls.load(Ordering::SeqCst), 1);

            tokio::time::advance(elapsed).await;
            let result = guarded
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            if elapsed < cutoff {
                assert!(matches!(result, Poll::Ready(Ok(Response::Done))));
                assert_eq!(polls.load(Ordering::SeqCst), 2);
                assert_eq!(effects.load(Ordering::SeqCst), 1);
            } else {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                ));
                assert_eq!(polls.load(Ordering::SeqCst), 1);
                assert_eq!(effects.load(Ordering::SeqCst), 0);
            }
        }
    }

    for expired_idle in [false, true] {
        let now = Instant::now();
        let polls = Arc::new(AtomicUsize::new(0));
        let effects = Arc::new(AtomicUsize::new(0));
        let operation = CountedReadyOnSecondPoll {
            polls: Arc::clone(&polls),
            effects: Arc::clone(&effects),
        };
        let mut guarded = Box::pin(guard_operation_deadlines(
            operation,
            if expired_idle {
                now + Duration::from_secs(10)
            } else {
                now
            },
            expired_idle.then_some(now),
        ));
        assert!(matches!(
            guarded
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert_eq!(effects.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn caller_timeout_precedes_undriven_owner_cleanup_without_claiming_it() {
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = role_seeded(&local, recovered);
        let epoch = controller.status.borrow().epoch;
        let idle_deadline = controller.status.borrow().idle_deadline;
        let (started, ready) = oneshot::channel();
        let (_release, proceed) = oneshot::channel();
        let dropped = Arc::new(AtomicBool::new(false));
        let touches = Arc::new(AtomicUsize::new(0));
        let mut reply = admit(
            &controller,
            Command::WaitForRelease {
                started,
                release: proceed,
                dropped: DropFlag(Arc::clone(&dropped)),
                touches: Arc::clone(&touches),
            },
        );
        local.run_until(ready).await.unwrap();

        tokio::time::advance(OPERATION_TIMEOUT).await;
        expect_interrupted(&mut reply);
        drop(reply);
        assert!(!dropped.load(Ordering::SeqCst));
        assert_eq!(touches.load(Ordering::SeqCst), 0);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        assert_eq!(controller.status.borrow().epoch, epoch);
        assert_eq!(controller.status.borrow().idle_deadline, idle_deadline);

        local.run_until(settle_owner()).await;
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(touches.load(Ordering::SeqCst), 0);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
        // Deadline revocation and the already-closed reply can each advance the
        // private fence; only monotonic advancement is part of this test seam.
        assert!(controller.status.borrow().epoch > epoch);
        assert!(matches!(
            local
                .run_until(controller.request(Command::AssertCleared))
                .await,
            Ok(Response::Done)
        ));
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn expired_active_request_fences_a_younger_unexpired_queue_entry() {
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = role_seeded(&local, recovered);
        let epoch = controller.status.borrow().epoch;
        let (started, ready) = oneshot::channel();
        let (release, proceed) = oneshot::channel();
        let dropped = Arc::new(AtomicBool::new(false));
        let active_touches = Arc::new(AtomicUsize::new(0));
        let active = enqueue(
            &controller,
            Command::WaitForRelease {
                started,
                release: proceed,
                dropped: DropFlag(Arc::clone(&dropped)),
                touches: Arc::clone(&active_touches),
            },
        );
        local.run_until(ready).await.unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;

        let queued_touches = Arc::new(AtomicUsize::new(0));
        let queued = enqueue(&controller, Command::Touch(Arc::clone(&queued_touches)));
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(matches!(
            local.run_until(active).await.unwrap(),
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        assert!(matches!(
            local.run_until(queued).await.unwrap(),
            Err(NativeLifecycleErrorV1::Interrupted)
        ));

        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(active_touches.load(Ordering::SeqCst), 0);
        assert_eq!(queued_touches.load(Ordering::SeqCst), 0);
        assert!(release.send(()).is_err());
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
        assert_eq!(controller.status.borrow().epoch, epoch + 1);
        assert!(matches!(
            local
                .run_until(controller.request(Command::AssertCleared))
                .await,
            Ok(Response::Done)
        ));
        local.run_until(controller.shutdown()).await;
    }
}
