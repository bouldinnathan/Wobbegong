//! Memory-only response-consumption tests; no native custody or GUI authority.

use super::tests::{begin_pending, seeded};
use super::*;

#[path = "native_reply_retention_tests.rs"]
mod retention;

#[test]
fn ordinary_owner_dispatch_fits_existing_inline_future_limit() {
    fn size<'a, F: std::future::Future>(_: impl FnOnce(&'a mut Session, Command) -> F) -> usize {
        std::mem::size_of::<F>()
    }
    let bytes = size(Session::execute);
    assert!(
        bytes < 16 * 1024,
        "ordinary owner dispatch exceeds existing inline future limit"
    );
    println!("ordinary owner dispatch future bytes {bytes}");
}

#[cfg(feature = "native-linux-file-io-evidence")]
#[test]
fn fixed_file_operations_fit_existing_inline_future_limit() {
    fn check<'a, A: 'a, F: std::future::Future>(
        name: &str,
        _: impl FnOnce(&'a mut file_io::Binding, &'a mut Session, A) -> F,
    ) {
        let bytes = std::mem::size_of::<F>();
        assert!(
            bytes < 16 * 1024,
            "file operation exceeds existing inline future limit"
        );
        println!("fixed file {name} future bytes {bytes}");
    }
    check("attach", file_io::Binding::attach);
    check("call", file_io::Binding::call);
    check("open", file_io::Binding::open);
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    check("prepared", file_io::Binding::prepared);
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[test]
fn fixed_carrier_manifest_attachment_fits_existing_inline_future_limit() {
    fn size<'a, F: std::future::Future>(
        _: impl FnOnce(
            &'a mut carrier::Binding,
            &'a mut Session,
            crate::integration_evidence::ManagedCarrierProxyV1,
        ) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    let bytes = size(carrier::Binding::attach);
    assert!(
        bytes <= 16 * 1024,
        "carrier attachment exceeds existing inline future limit"
    );
    println!("fixed carrier attachment future bytes {bytes}");
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_manifest_and_ordinary_command_preserve_both_locked_owner_refusals() {
    for first in [true, false] {
        let mut direct = if first {
            Session::first()
        } else {
            Session::recovered()
        };
        let mut ordinary = if first {
            Session::first()
        } else {
            Session::recovered()
        };
        let direct_result = direct.manifest().await;
        let ordinary_result = ordinary.execute(Command::Manifest).await;
        if first {
            assert!(matches!(
                direct_result,
                Err(NativeLifecycleErrorV1::Session(_))
            ));
            assert!(matches!(
                ordinary_result,
                Err(NativeLifecycleErrorV1::Session(_))
            ));
        } else {
            assert!(matches!(
                direct_result,
                Err(NativeLifecycleErrorV1::RecoveredSession(_))
            ));
            assert!(matches!(
                ordinary_result,
                Err(NativeLifecycleErrorV1::RecoveredSession(_))
            ));
        }
        assert_eq!(direct.state(), ordinary.state());
        assert_ne!(direct.state(), FirstDeviceUnlockStateV1::Unlocked);
    }
}

#[test]
fn compact_stored_draft_commit_futures_and_receipts_fit_existing_send_ceiling() {
    use crate::integration_evidence::{
        ClientDmCommitEvidenceV1, ClientMessageDraftV1, ClientStoredDraftSendV1,
        NativeRecoveredDeviceSessionV1,
    };
    fn size<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, &'a ClientMessageDraftV1, &'a ClientStoredDraftSendV1) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    for bytes in [
        size(NativeFirstDeviceSessionV1::prepare_and_commit_stored_draft_receipt_v1),
        size(NativeRecoveredDeviceSessionV1::prepare_and_commit_stored_draft_receipt_v1),
    ] {
        assert!(bytes + std::mem::size_of::<ClientDmCommitEvidenceV1>() + 512 <= 32 * 1024);
    }
    // Concrete values only, not aggregate queue/worker/transaction scratch or
    // native backend allocation accounting and not a successful native campaign.
}

#[test]
fn native_stored_draft_send_futures_fit_the_existing_send_ceiling() {
    use crate::integration_evidence::{
        ClientMessageDraftV1, ClientStoredDraftSendV1, NativeRecoveredDeviceSessionV1,
    };
    fn size<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, &'a ClientMessageDraftV1, &'a ClientStoredDraftSendV1) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    for bytes in [
        size(NativeFirstDeviceSessionV1::prepare_and_commit_stored_draft_v1),
        size(NativeRecoveredDeviceSessionV1::prepare_and_commit_stored_draft_v1),
    ] {
        // Concrete future only; queue, transient resolution and output backing
        // still require the fixed adapter's independent aggregate accounting.
        assert!(bytes <= 32 * 1024);
    }
}

#[test]
fn native_route_issuance_future_values_fit_the_existing_send_ceiling() {
    use crate::integration_evidence::{
        NativeRecoveredDeviceSessionV1, OwnedRouteIssueQueryV1, OwnedRouteIssueRequestV1,
    };
    fn issue_size<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, &'a OwnedRouteIssueRequestV1) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    fn status_size<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, &'a OwnedRouteIssueQueryV1) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    for size in [
        issue_size(NativeFirstDeviceSessionV1::issue_route_bundle_v1),
        issue_size(NativeRecoveredDeviceSessionV1::issue_route_bundle_v1),
        status_size(NativeFirstDeviceSessionV1::route_issuance_status_v1),
        status_size(NativeRecoveredDeviceSessionV1::route_issuance_status_v1),
    ] {
        assert!(size <= 32 * 1024);
    }
}

#[test]
fn native_stored_route_future_values_fit_the_existing_send_ceiling() {
    use crate::integration_evidence::{
        NativeRecoveredDeviceSessionV1, OwnedRouteAcceptRequestV1, OwnedRouteQueryV1,
    };
    fn accept_size<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, &'a OwnedRouteAcceptRequestV1<'a>) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    fn select_size<'a, O: 'a, F: std::future::Future>(
        _: impl FnOnce(&'a mut O, &'a OwnedRouteQueryV1) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    for size in [
        accept_size(NativeFirstDeviceSessionV1::accept_route_bundle_v1),
        accept_size(NativeRecoveredDeviceSessionV1::accept_route_bundle_v1),
        select_size(NativeFirstDeviceSessionV1::select_route_bundle_v1),
        select_size(NativeRecoveredDeviceSessionV1::select_route_bundle_v1),
    ] {
        assert!(size <= 32 * 1024);
    }
}

#[test]
fn native_draft_commit_future_values_fit_the_existing_send_ceiling() {
    use crate::integration_evidence::{
        ClientMessageDraftV1, NativeRecoveredDeviceSessionV1, OwnedDmRequestV1,
    };
    fn first_size<'a, F: std::future::Future>(
        _: impl FnOnce(
            &'a mut NativeFirstDeviceSessionV1,
            &'a ClientMessageDraftV1,
            &'a OwnedDmRequestV1<'a>,
        ) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    fn recovered_size<'a, F: std::future::Future>(
        _: impl FnOnce(
            &'a mut NativeRecoveredDeviceSessionV1,
            &'a ClientMessageDraftV1,
            &'a OwnedDmRequestV1<'a>,
        ) -> F,
    ) -> usize {
        std::mem::size_of::<F>()
    }
    // This checks only the concrete future allocation, not a complete adapter,
    // queue or simultaneous reply budget. Those remain separately required.
    for size in [
        first_size(NativeFirstDeviceSessionV1::prepare_and_commit_draft_v1),
        recovered_size(NativeRecoveredDeviceSessionV1::prepare_and_commit_draft_v1),
    ] {
        assert!(size <= 32 * 1024);
    }
}
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll, Waker};

type LockReply<'a> = Pin<Box<dyn Future<Output = Result<(), NativeLifecycleErrorV1>> + 'a>>;

fn begin_lock(controller: &NativeLifecycleControllerV1) -> LockReply<'_> {
    let mut reply: LockReply<'_> = Box::pin(controller.lock());
    assert!(
        reply
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    reply
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_ack_follows_inflight_drop_and_bypasses_full_command_queue() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    local.run_until(controller.user_activity()).await.unwrap();
    let (pending, dropped) = local.run_until(begin_pending(&controller)).await;
    let touches = Arc::new(AtomicUsize::new(0));
    let queued = super::tests::enqueue(&controller, Command::Touch(Arc::clone(&touches)));
    let old_revision = controller.observations.borrow().revision;
    let original_time = Instant::now();
    let lock = begin_lock(&controller);
    // The conservative view clears immediately, but is NOT a cleanup receipt.
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
    assert_eq!(
        controller.status.borrow().state,
        FirstDeviceUnlockStateV1::Unlocked
    );
    assert!(!dropped.load(Ordering::SeqCst));
    local.run_until(lock).await.unwrap();
    assert_eq!(Instant::now(), original_time);
    assert!(dropped.load(Ordering::SeqCst));
    assert!(matches!(
        pending.await.unwrap(),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    assert!(matches!(
        local.run_until(queued).await.unwrap(),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    assert_eq!(touches.load(Ordering::SeqCst), 0);
    assert_eq!(
        controller.observations.borrow().value,
        NativeLifecycleObservationV1::Active
    );
    assert_eq!(controller.observations.borrow().revision, old_revision + 1);
    assert_eq!(controller.status.borrow().revision, old_revision + 1);
    assert!(controller.status.borrow().idle_deadline.is_none());
    local
        .run_until(controller.request(Command::AssertCleared))
        .await
        .unwrap();
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropping_manual_lock_waiter_does_not_retract_issued_revocation() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    drop(begin_lock(&controller));
    local.run_until(settle_cleanup(&controller)).await;
    assert_eq!(
        controller.status.borrow().state,
        FirstDeviceUnlockStateV1::Locked
    );
    local
        .run_until(controller.request(Command::AssertCleared))
        .await
        .unwrap();
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn unpolled_manual_lock_has_no_effect() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    let revision = controller.observations.borrow().revision;
    drop(controller.lock());
    assert_eq!(controller.observations.borrow().revision, revision);
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_waiter_cannot_keep_observation_source_alive() {
    for after_cleanup in [false, true] {
        let local = LocalSet::new();
        let (controller, observer) = seeded(&local, Duration::from_secs(60));
        let lock = begin_lock(&controller);
        if after_cleanup {
            local.run_until(settle_cleanup(&controller)).await;
        }
        drop(observer);
        assert!(controller.observations.has_changed().is_err());
        assert!(matches!(
            lock.await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_refuses_an_already_lost_source() {
    let local = LocalSet::new();
    let (controller, observer) = seeded(&local, Duration::from_secs(60));
    drop(observer);
    assert!(matches!(
        controller.lock().await,
        Err(NativeLifecycleErrorV1::Stopped)
    ));
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_original_deadline_covers_undriven_and_completed_owner() {
    for after_cleanup in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = seeded(&local, Duration::from_secs(60));
        let lock = begin_lock(&controller);
        if after_cleanup {
            local.run_until(settle_cleanup(&controller)).await;
        }
        tokio::time::advance(OPERATION_TIMEOUT).await;
        assert!(matches!(
            lock.await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        assert_eq!(
            controller.status.borrow().state,
            if after_cleanup {
                FirstDeviceUnlockStateV1::Locked
            } else {
                FirstDeviceUnlockStateV1::Unlocked
            }
        );
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_refuses_superseding_observations_even_after_cleanup() {
    for after_cleanup in [false, true] {
        for revocation in [
            Revocation::Lock,
            Revocation::CoalescedLockActive,
            Revocation::Observe(NativeLifecycleObservationV1::SourceLost),
        ] {
            let local = LocalSet::new();
            let (controller, observer) = seeded(&local, Duration::from_secs(60));
            let lock = begin_lock(&controller);
            if after_cleanup {
                local.run_until(settle_cleanup(&controller)).await;
            }
            revocation.apply(&observer);
            assert!(matches!(
                lock.await,
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            local.run_until(controller.shutdown()).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn coalesced_manual_locks_acknowledge_only_the_exact_current_revision() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    let first = begin_lock(&controller);
    let second = begin_lock(&controller);
    assert!(matches!(
        first.await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    local.run_until(second).await.unwrap();
    assert_eq!(
        controller.status.borrow().state,
        FirstDeviceUnlockStateV1::Locked
    );
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_refuses_stopped_owner_without_calling_it_locked() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    let lock = begin_lock(&controller);
    controller.task.as_ref().unwrap().abort();
    local.run_until(settle_cleanup(&controller)).await;
    assert!(controller.status.has_changed().is_err());
    assert!(matches!(
        lock.await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_revision_exhaustion_is_terminal() {
    let local = LocalSet::new();
    let (controller, observer) = seeded(&local, Duration::from_secs(60));
    observer
        .sender
        .send_modify(|current| current.revision = u64::MAX);
    assert!(matches!(
        controller.lock().await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    assert_eq!(
        observer.sender.borrow().value,
        NativeLifecycleObservationV1::SourceLost
    );
    observer.observe(NativeLifecycleObservationV1::Active);
    assert_eq!(
        observer.sender.borrow().value,
        NativeLifecycleObservationV1::SourceLost
    );
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn manual_lock_fences_a_buffered_success_before_native_cleanup() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    let reply = local.run_until(buffer_touch(&controller)).await;
    let lock = begin_lock(&controller);
    assert_eq!(
        controller.status.borrow().state,
        FirstDeviceUnlockStateV1::Unlocked
    );
    consume_interrupted(reply);
    local.run_until(lock).await.unwrap();
    local.run_until(controller.shutdown()).await;
}

type Reply<'a> = Pin<Box<dyn Future<Output = Result<Response, NativeLifecycleErrorV1>> + 'a>>;

// Poll the REAL request once to admit it. Only the owner runs afterward: this
// helper never polls the waiting request again or consumes its oneshot value.
async fn buffer_touch(controller: &NativeLifecycleControllerV1) -> Reply<'_> {
    let touched = Arc::new(AtomicUsize::new(0));
    let mut publication = controller.status.clone();
    publication.borrow_and_update();
    let mut reply: Reply<'_> = Box::pin(controller.request(Command::Touch(Arc::clone(&touched))));
    assert!(
        reply
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(touched.load(Ordering::SeqCst), 0);
    for _ in 0..64 {
        tokio::task::yield_now().await;
        if touched.load(Ordering::SeqCst) == 1 {
            break;
        }
    }
    assert_eq!(touched.load(Ordering::SeqCst), 1);
    // Touch, final status publication and reply.send contain no await. Returning
    // control from that owner poll therefore establishes a buffered response.
    assert!(publication.has_changed().unwrap());
    assert_eq!(
        publication.borrow().state,
        FirstDeviceUnlockStateV1::Unlocked
    );
    tokio::task::yield_now().await;
    assert_eq!(touched.load(Ordering::SeqCst), 1);
    reply
}

fn consume_interrupted(mut reply: Reply<'_>) {
    assert!(matches!(
        reply.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
    ));
}

fn consume_done(mut reply: Reply<'_>) {
    assert!(matches!(
        reply.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(Response::Done))
    ));
}

async fn settle_cleanup(controller: &NativeLifecycleControllerV1) {
    for _ in 0..64 {
        tokio::task::yield_now().await;
        if controller.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked {
            return;
        }
    }
    panic!("memory-only lifecycle owner did not clear held roles");
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fresh_buffered_success_is_consumed_without_renewing_idle() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(10));
    local.run_until(controller.user_activity()).await.unwrap();
    let deadline = controller.status.borrow().idle_deadline;
    assert!(deadline.is_some());
    let reply = local.run_until(buffer_touch(&controller)).await;
    consume_done(reply);
    assert_eq!(controller.status.borrow().idle_deadline, deadline);
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
    local.run_until(controller.shutdown()).await;
}

#[derive(Clone, Copy)]
enum Revocation {
    Lock,
    CoalescedLockActive,
    Observe(NativeLifecycleObservationV1),
}

impl Revocation {
    fn apply(self, observer: &NativeLifecycleObserverV1) {
        match self {
            Self::Lock => observer.lock(),
            Self::CoalescedLockActive => {
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
            }
            Self::Observe(value) => observer.observe(value),
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_refuses_revocation_before_and_after_owner_cleanup() {
    for revocation in [
        Revocation::Lock,
        Revocation::CoalescedLockActive,
        Revocation::Observe(NativeLifecycleObservationV1::SessionLocked),
        Revocation::Observe(NativeLifecycleObservationV1::Suspending),
        Revocation::Observe(NativeLifecycleObservationV1::Resumed),
        Revocation::Observe(NativeLifecycleObservationV1::SourceLost),
    ] {
        for after_cleanup in [false, true] {
            let local = LocalSet::new();
            let (controller, observer) = seeded(&local, Duration::from_secs(60));
            let reply = local.run_until(buffer_touch(&controller)).await;
            let original_revision = controller.observations.borrow().revision;
            revocation.apply(&observer);
            assert_ne!(controller.observations.borrow().revision, original_revision);
            // Outside run_until the LocalSet owner cannot process revocation.
            assert_eq!(
                controller.status.borrow().state,
                FirstDeviceUnlockStateV1::Unlocked
            );
            if after_cleanup {
                local.run_until(settle_cleanup(&controller)).await;
                assert_eq!(
                    controller.status.borrow().state,
                    FirstDeviceUnlockStateV1::Locked
                );
            }
            consume_interrupted(reply);
            local.run_until(controller.shutdown()).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_refuses_closed_observation_source_without_revision_change() {
    for after_cleanup in [false, true] {
        let local = LocalSet::new();
        let (controller, observer) = seeded(&local, Duration::from_secs(60));
        let reply = local.run_until(buffer_touch(&controller)).await;
        let original = *controller.observations.borrow();
        drop(observer);
        assert!(controller.observations.has_changed().is_err());
        assert_eq!(controller.observations.borrow().revision, original.revision);
        assert_eq!(controller.observations.borrow().value, original.value);
        if after_cleanup {
            local.run_until(settle_cleanup(&controller)).await;
            assert!(controller.status.has_changed().is_err());
        }
        consume_interrupted(reply);
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_refuses_aborted_owner_while_observer_stays_active() {
    let local = LocalSet::new();
    let (mut controller, _observer) = seeded(&local, Duration::from_secs(60));
    // Retain the actual owned task separately before the request borrows its
    // controller. Aborting/reaping this task is not a synthetic status mutation.
    let task = controller.task.take().unwrap();
    let reply = local.run_until(buffer_touch(&controller)).await;
    task.abort();
    assert!(local.run_until(task).await.unwrap_err().is_cancelled());
    assert!(controller.status.has_changed().is_err());
    assert_eq!(
        controller.observations.borrow().value,
        NativeLifecycleObservationV1::Active
    );
    consume_interrupted(reply);
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_refuses_local_owner_executor_destruction() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    let reply = local.run_until(buffer_touch(&controller)).await;
    drop(local);
    assert!(controller.status.has_changed().is_err());
    assert_eq!(
        controller.observations.borrow().value,
        NativeLifecycleObservationV1::Active
    );
    consume_interrupted(reply);
    controller.shutdown().await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_refuses_cancellation_epoch_without_observation_change() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(60));
    let reply = local.run_until(buffer_touch(&controller)).await;
    let original_revision = controller.observations.borrow().revision;
    let original_epoch = controller.status.borrow().epoch;
    let (pending, dropped) = local.run_until(begin_pending(&controller)).await;
    drop(pending);
    local.run_until(settle_cleanup(&controller)).await;
    assert!(dropped.load(Ordering::SeqCst));
    assert_eq!(controller.observations.borrow().revision, original_revision);
    assert_eq!(
        controller.observations.borrow().value,
        NativeLifecycleObservationV1::Active
    );
    assert!(controller.status.borrow().epoch > original_epoch);
    consume_interrupted(reply);
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_refuses_current_idle_deadline_before_and_after_owner_cleanup() {
    for after_cleanup in [false, true] {
        let local = LocalSet::new();
        let (controller, _observer) = seeded(&local, Duration::from_secs(10));
        local.run_until(controller.user_activity()).await.unwrap();
        let reply = local.run_until(buffer_touch(&controller)).await;
        let original_epoch = controller.status.borrow().epoch;
        let original_revision = controller.observations.borrow().revision;
        let deadline = controller.status.borrow().idle_deadline.unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(Instant::now(), deadline);
        assert_eq!(controller.status.borrow().epoch, original_epoch);
        assert_eq!(
            controller.status.borrow().state,
            FirstDeviceUnlockStateV1::Unlocked
        );
        if after_cleanup {
            local.run_until(settle_cleanup(&controller)).await;
            assert!(controller.status.borrow().epoch > original_epoch);
            assert!(controller.status.borrow().idle_deadline.is_none());
        }
        assert_eq!(controller.observations.borrow().revision, original_revision);
        consume_interrupted(reply);
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_has_strict_admission_to_consumption_limit() {
    for (elapsed, accepted) in [
        (
            OPERATION_TIMEOUT
                .checked_sub(Duration::from_nanos(1))
                .unwrap(),
            true,
        ),
        (OPERATION_TIMEOUT, false),
        (OPERATION_TIMEOUT + Duration::from_nanos(1), false),
    ] {
        let local = LocalSet::new();
        let (controller, _observer) = seeded(&local, Duration::from_secs(60));
        let admitted = Instant::now();
        let reply = local.run_until(buffer_touch(&controller)).await;
        assert_eq!(Instant::now(), admitted);
        tokio::time::advance(elapsed).await;
        assert_eq!(Instant::now().duration_since(admitted), elapsed);
        assert!(controller.status.borrow().idle_deadline.is_none());
        assert_eq!(controller.status.borrow().epoch, 0);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        if accepted {
            consume_done(reply);
        } else {
            consume_interrupted(reply);
        }
        local.run_until(controller.shutdown()).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn buffered_success_uses_current_explicitly_renewed_idle_deadline() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(10));
    local.run_until(controller.user_activity()).await.unwrap();
    let original_deadline = controller.status.borrow().idle_deadline.unwrap();
    let reply = local.run_until(buffer_touch(&controller)).await;
    tokio::time::advance(Duration::from_secs(9)).await;
    local.run_until(controller.user_activity()).await.unwrap();
    let renewed_deadline = controller.status.borrow().idle_deadline.unwrap();
    assert!(renewed_deadline > original_deadline);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(Instant::now() > original_deadline && Instant::now() < renewed_deadline);
    consume_done(reply);
    assert_eq!(
        controller.status.borrow().idle_deadline,
        Some(renewed_deadline)
    );
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropping_already_buffered_receiver_does_not_revoke_completed_owner() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(10));
    local.run_until(controller.user_activity()).await.unwrap();
    let deadline = controller.status.borrow().idle_deadline;
    let epoch = controller.status.borrow().epoch;
    let reply = local.run_until(buffer_touch(&controller)).await;
    drop(reply);
    local
        .run_until(async { tokio::task::yield_now().await })
        .await;
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
    assert_eq!(controller.status.borrow().epoch, epoch);
    assert_eq!(controller.status.borrow().idle_deadline, deadline);
    consume_done(local.run_until(buffer_touch(&controller)).await);
    local.run_until(controller.shutdown()).await;
}

#[tokio::test(flavor = "current_thread")]
async fn recovered_role_refuses_root_invite_before_storage_and_holds_no_state() {
    let mut session = Session::recovered();
    session.assert_cleared();
    let request = ContactInviteRequestV1::new(
        crate::ExpiryBucket::new(500).unwrap(),
        crate::ExpiryBucket::new(900).unwrap(),
        wobbegong_secure_identity::InviteDirectionV1::Offer,
    )
    .unwrap();
    assert!(matches!(
        session.execute(Command::IssueContactInvite(request)).await,
        Err(NativeLifecycleErrorV1::RoleDenied)
    ));
    assert!(matches!(session, Session::Recovered(_)));
    assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
    session.assert_cleared();
}

pub(super) mod catalogue_reads {
    use super::*;
    use crate::integration_evidence::{ClientConversationListRequestV1, ClientConversationListV1};

    mod delivery_receipts {
        include!("native_lifecycle_delivery_receipt_tests.rs");
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    mod invitation_files {
        include!("native_contact_invitation_file_tests.rs");
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    mod stored_send {
        include!("native_message_send_size_tests.rs");
    }

    mod draft_reads {
        include!("native_message_draft_read_tests.rs");
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    mod conversation_reads {
        include!("native_conversation_read_tests.rs");
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    mod fresh_invites {
        include!("native_contact_time_lifecycle_tests.rs");
    }

    mod contact_comparisons {
        use super::*;
        use crate::integration_evidence::{
            ClientContactCandidateV1, ClientContactComparisonV1, client_contact,
            encode_canonical_contact_invite_v1, initialize_first_device_v1,
            tests::{identity_fixture, repository, signing, storage_keys},
        };
        use ed25519_dalek::Signer;
        use wobbegong_secure_identity::{
            DeviceBoundManifestV1, ExpiringContactInviteV1, InviteDirectionV1,
            expiring_contact_invite_statement_v1,
        };
        use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

        type Read = Pin<
            Box<dyn Future<Output = Result<ClientContactComparisonV1, NativeLifecycleErrorV1>>>,
        >;

        fn candidate() -> ClientContactCandidateV1 {
            let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
            let root = peer.manifest.identity_root();
            let statement = expiring_contact_invite_statement_v1(
                root,
                [0x71; 32],
                900,
                InviteDirectionV1::Offer,
            )
            .unwrap();
            let invite = ExpiringContactInviteV1::from_signed_parts(
                root,
                [0x71; 32],
                900,
                InviteDirectionV1::Offer,
                signing(61).sign(&statement).to_bytes(),
            )
            .unwrap();
            let history = encode_identity_history_v2(
                &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
                &[],
            )
            .unwrap();
            ClientContactCandidateV1::from_canonical(
                encode_canonical_contact_invite_v1(&invite).as_bytes(),
                history.as_bytes(),
            )
            .unwrap()
        }

        fn begin(harness: &Manual) -> Read {
            Box::pin(harness.owner().prepare_client_contact_comparison_v1(
                candidate(),
                InviteDirectionV1::Offer,
                800,
            ))
        }

        fn pending(read: &mut Read) {
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }

        fn interrupted(read: &mut Read) {
            assert!(matches!(
                read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
        }

        fn respond(harness: &mut Manual, deadline: Instant) {
            let request = harness.receiver.try_recv().unwrap();
            let Command::InspectContact(query) = request.command else {
                panic!("wrong controlled request family");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert_eq!(request.deadline, deadline);
            assert_eq!(query.direction, InviteDirectionV1::Offer);
            assert_eq!(query.current_bucket, 800);
            let mut model = repository();
            let keys = storage_keys();
            let anchor = model.anchor();
            initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
            let current = client_contact::inspect(
                &model,
                model.anchor(),
                &query.candidate,
                query.direction,
                query.current_bucket,
                &keys,
            )
            .unwrap();
            let comparison = ClientContactComparisonV1::from_current(query.candidate, current);
            assert!(
                request
                    .reply
                    .send(Ok(Response::ContactComparison(Box::new(comparison))))
                    .is_ok()
            );
        }

        fn change(harness: &mut Manual, change: u8) {
            match change {
                0 => (),
                1 => drop(harness.owner.take()),
                2 => drop(harness.observer.take()),
                3 => drop(harness.status.take()),
                4 => {
                    let observer = harness.observer.as_ref().unwrap();
                    observer.observe(NativeLifecycleObservationV1::SessionLocked);
                    observer.observe(NativeLifecycleObservationV1::Active);
                }
                5 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|s| s.epoch += 1),
                6 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|s| s.revision += 1),
                7 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|s| s.idle_deadline = Some(Instant::now())),
                8 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
                _ => unreachable!(),
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn buffered_comparison_rechecks_owner_source_epoch_idle_and_unlocked_state() {
            for fault in 0..9 {
                let local = LocalSet::new();
                let mut harness = Manual::new(&local);
                let deadline = Instant::now() + OPERATION_TIMEOUT;
                let value = candidate();
                let expected_invite = value.invite_bytes().to_vec();
                let expected_history = value.history().as_bytes().to_vec();
                let mut read: Read =
                    Box::pin(harness.owner().prepare_client_contact_comparison_v1(
                        value,
                        InviteDirectionV1::Offer,
                        800,
                    ));
                pending(&mut read);
                respond(&mut harness, deadline);
                change(&mut harness, fault);
                if fault == 0 {
                    let result = read.await.unwrap();
                    assert_eq!(result.candidate().invite_bytes(), expected_invite);
                    assert_eq!(result.candidate().history().as_bytes(), expected_history);
                    assert!(result.previous_history().is_none());
                    assert_ne!(result.local_identity(), result.candidate().identity_root());
                } else {
                    interrupted(&mut read);
                    drop(read);
                }
                harness.finish(&local).await;
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn pending_or_unpolled_comparison_cannot_adopt_later_source_or_keep_owner_alive() {
            for queued in [false, true] {
                for fault in 1..8 {
                    let local = LocalSet::new();
                    let mut harness = Manual::new(&local);
                    let mut read = begin(&harness);
                    if queued {
                        pending(&mut read);
                    }
                    change(&mut harness, fault);
                    interrupted(&mut read);
                    if queued {
                        assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
                    } else {
                        assert!(harness.receiver.try_recv().is_err());
                    }
                    drop(read);
                    harness.finish(&local).await;
                }
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn comparison_original_deadline_survives_delayed_poll_and_idle_renewal() {
            for stage in 0..3 {
                let local = LocalSet::new();
                let mut harness = Manual::new(&local);
                let deadline = Instant::now() + OPERATION_TIMEOUT;
                let mut read = begin(&harness);
                tokio::time::advance(Duration::from_secs(10)).await;
                if stage > 0 {
                    pending(&mut read);
                    respond(&mut harness, deadline);
                }
                harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|s| s.idle_deadline = Some(deadline + OPERATION_TIMEOUT));
                tokio::time::advance(Duration::from_secs(if stage == 2 { 19 } else { 20 })).await;
                if stage == 2 {
                    assert!(read.await.is_ok());
                } else {
                    interrupted(&mut read);
                    drop(read);
                }
                assert!(harness.receiver.try_recv().is_err());
                harness.finish(&local).await;
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn both_controller_futures_allow_actual_shutdown_and_close_queued_reply() {
            for recovered in [false, true] {
                for queued in [false, true] {
                    let local = LocalSet::new();
                    let mut harness = Manual::new(&local);
                    let owner = harness.owner.take().unwrap();
                    let mut read: Read;
                    if recovered {
                        let owner = NativeRecoveredLifecycleControllerV1 { inner: owner };
                        read = Box::pin(owner.prepare_client_contact_comparison_v1(
                            candidate(),
                            InviteDirectionV1::Offer,
                            800,
                        ));
                        if queued {
                            pending(&mut read);
                        }
                        local.run_until(owner.shutdown()).await;
                    } else {
                        read = Box::pin(owner.prepare_client_contact_comparison_v1(
                            candidate(),
                            InviteDirectionV1::Offer,
                            800,
                        ));
                        if queued {
                            pending(&mut read);
                        }
                        local.run_until(owner.shutdown()).await;
                    }
                    assert!(harness.task.is_finished());
                    interrupted(&mut read);
                    if queued {
                        assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
                    }
                    drop(read);
                    harness.finish(&local).await;
                }
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn queue_exhaustion_drop_and_wrong_reply_never_replace_comparison() {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            drop(begin(&harness));
            assert_eq!(harness.owner().requests.capacity(), 1);
            let mut first = begin(&harness);
            pending(&mut first);
            assert!(matches!(
                begin(&harness).await,
                Err(NativeLifecycleErrorV1::Busy)
            ));
            let request = harness.receiver.try_recv().unwrap();
            assert!(!request.reply.is_closed());
            assert!(
                request
                    .reply
                    .send(Ok(Response::ClientConversations(Box::new(super::page()))))
                    .is_ok()
            );
            interrupted(&mut first);
            drop(first);
            let mut cancelled = begin(&harness);
            pending(&mut cancelled);
            drop(cancelled);
            assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
            harness.finish(&local).await;
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn comparison_requires_acknowledged_revision_and_preserves_native_refusal() {
            for native_error in [false, true] {
                let local = LocalSet::new();
                let mut harness = Manual::new(&local);
                let deadline = Instant::now() + OPERATION_TIMEOUT;
                let mut read = begin(&harness);
                pending(&mut read);
                if native_error {
                    let request = harness.receiver.try_recv().unwrap();
                    harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|s| s.epoch += 1);
                    assert!(
                        request
                            .reply
                            .send(Err(NativeLifecycleErrorV1::NotReady))
                            .is_ok()
                    );
                    assert!(matches!(read.await, Err(NativeLifecycleErrorV1::NotReady)));
                } else {
                    respond(&mut harness, deadline);
                    harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|s| s.revision -= 1);
                    interrupted(&mut read);
                    drop(read);
                }
                harness.finish(&local).await;
            }
        }
    }

    mod message_reads {
        use super::*;
        use crate::integration_evidence::MessagePageRequestV1;

        type Read = Pin<
            Box<
                dyn Future<
                    Output = Result<
                        crate::integration_evidence::MessagePageV1,
                        NativeLifecycleErrorV1,
                    >,
                >,
            >,
        >;

        fn query() -> MessagePageRequestV1 {
            MessagePageRequestV1::new(crate::ConversationId::from_bytes([0x35; 32]), 1, None)
                .unwrap()
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_before_first_poll_cannot_restart_deadline_or_adopt_new_source() {
            for expired in [false, true] {
                let local = LocalSet::new();
                let (controller, observer) = seeded(&local, Duration::from_secs(60));
                let mut read = Box::pin(controller.read_message_page_v1(query()));
                if expired {
                    tokio::time::advance(OPERATION_TIMEOUT).await;
                } else {
                    observer.observe(NativeLifecycleObservationV1::SessionLocked);
                    observer.observe(NativeLifecycleObservationV1::Active);
                }
                assert!(matches!(
                    read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                ));
                assert_eq!(controller.requests.capacity(), 1);
                drop(read);
                local.run_until(controller.shutdown()).await;
            }
        }

        fn page(query: &MessagePageRequestV1) -> crate::integration_evidence::MessagePageV1 {
            use crate::integration_evidence::tests::{repository, storage_keys};
            let mut model = repository();
            let anchor = model.anchor();
            let keys = storage_keys();
            crate::integration_evidence::initialize_first_device_v1(&mut model, anchor, &keys)
                .unwrap();
            let mut session = NativeFirstDeviceSessionV1::locked();
            session
                .roles
                .unlock(&model, model.anchor(), Some(&keys))
                .unwrap();
            crate::integration_evidence::message_page::read(
                &model,
                model.anchor(),
                session.roles.identity_history().unwrap(),
                session.roles.local_device().unwrap(),
                query,
                &keys,
            )
            .unwrap()
        }

        fn respond(harness: &mut Manual, deadline: Instant) {
            let request = harness.receiver.try_recv().unwrap();
            let Command::ReadMessagePage(query) = request.command else {
                panic!("wrong controlled request family");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert_eq!(request.deadline, deadline);
            assert!(
                request
                    .reply
                    .send(Ok(Response::MessagePage(Box::new(page(&query)))))
                    .is_ok()
            );
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_buffered_reply_rechecks_every_original_owner_and_clock() {
            for change in 0..10 {
                let local = LocalSet::new();
                let mut harness = Manual::new(&local);
                let deadline = Instant::now() + OPERATION_TIMEOUT;
                let mut read = Box::pin(harness.owner().read_message_page_v1(query()));
                assert!(
                    read.as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                respond(&mut harness, deadline);
                match change {
                    0 => (),
                    1 => drop(harness.owner.take()),
                    2 => drop(harness.observer.take()),
                    3 => drop(harness.status.take()),
                    4 => harness
                        .observer
                        .as_ref()
                        .unwrap()
                        .observe(NativeLifecycleObservationV1::SessionLocked),
                    5 => harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|s| s.epoch += 1),
                    6 => harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|s| s.revision += 1),
                    7 => harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|s| s.idle_deadline = Some(Instant::now())),
                    8 => harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
                    9 => {
                        harness
                            .status
                            .as_ref()
                            .unwrap()
                            .send_modify(|s| s.idle_deadline = None);
                        tokio::time::advance(OPERATION_TIMEOUT).await;
                    }
                    _ => unreachable!(),
                }
                let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                if change == 0 {
                    let Poll::Ready(Ok(page)) = result else {
                        panic!("valid message snapshot refused")
                    };
                    assert!(page.messages().is_empty());
                } else {
                    assert!(
                        matches!(
                            result,
                            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                        ),
                        "stale message case {change}"
                    );
                }
                drop(read);
                harness.finish(&local).await;
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_pending_read_observes_loss_without_worker_progress() {
            for queued in [false, true] {
                for source in [false, true] {
                    let local = LocalSet::new();
                    let mut harness = Manual::new(&local);
                    let mut read = Box::pin(harness.owner().read_message_page_v1(query()));
                    if queued {
                        assert!(
                            read.as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()))
                                .is_pending()
                        );
                    }
                    if source {
                        drop(harness.observer.take());
                    } else {
                        drop(harness.owner.take());
                    }
                    assert!(matches!(
                        read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                    ));
                    if queued {
                        assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
                    } else {
                        assert!(harness.receiver.try_recv().is_err());
                    }
                    drop(read);
                    harness.finish(&local).await;
                }
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_future_cannot_keep_first_or_recovered_controller_alive() {
            for recovered in [false, true] {
                for queued in [false, true] {
                    let local = LocalSet::new();
                    let mut harness = Manual::new(&local);
                    let owner = harness.owner.take().unwrap();
                    let mut read: Read;
                    if recovered {
                        let owner = NativeRecoveredLifecycleControllerV1 { inner: owner };
                        read = Box::pin(owner.read_message_page_v1(query()));
                        if queued {
                            assert!(
                                read.as_mut()
                                    .poll(&mut Context::from_waker(Waker::noop()))
                                    .is_pending()
                            );
                        }
                        local.run_until(owner.shutdown()).await;
                    } else {
                        read = Box::pin(owner.read_message_page_v1(query()));
                        if queued {
                            assert!(
                                read.as_mut()
                                    .poll(&mut Context::from_waker(Waker::noop()))
                                    .is_pending()
                            );
                        }
                        local.run_until(owner.shutdown()).await;
                    }
                    assert!(harness.task.is_finished());
                    assert!(matches!(
                        read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                    ));
                    drop(read);
                    harness.finish(&local).await;
                }
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_original_deadline_survives_delay_and_live_idle_refresh() {
            for expired in [false, true] {
                let local = LocalSet::new();
                let mut harness = Manual::new(&local);
                let deadline = Instant::now() + OPERATION_TIMEOUT;
                let mut read = Box::pin(harness.owner().read_message_page_v1(query()));
                tokio::time::advance(Duration::from_secs(10)).await;
                assert!(
                    read.as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                respond(&mut harness, deadline);
                harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|s| s.idle_deadline = Some(deadline + OPERATION_TIMEOUT));
                tokio::time::advance(Duration::from_secs(if expired { 20 } else { 11 })).await;
                let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                assert!(if expired {
                    matches!(
                        result,
                        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                    )
                } else {
                    matches!(result, Poll::Ready(Ok(_)))
                });
                drop(read);
                harness.finish(&local).await;
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_queue_refusal_drop_and_reply_family_do_not_replace_work() {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            drop(harness.owner().read_message_page_v1(query()));
            assert_eq!(harness.owner().requests.capacity(), 1);
            let mut first = Box::pin(harness.owner().read_message_page_v1(query()));
            assert!(
                first
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert!(matches!(
                harness.owner().read_message_page_v1(query()).await,
                Err(NativeLifecycleErrorV1::Busy)
            ));
            let request = harness.receiver.try_recv().unwrap();
            assert!(!request.reply.is_closed());
            assert!(
                request
                    .reply
                    .send(Ok(Response::ClientConversations(Box::new(super::page()))))
                    .is_ok()
            );
            assert!(matches!(
                first.await,
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            let mut cancelled = Box::pin(harness.owner().read_message_page_v1(query()));
            assert!(
                cancelled
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(cancelled);
            assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
            harness.finish(&local).await;
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn message_native_error_keeps_classification_after_error_epoch_advance() {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            let mut read = Box::pin(harness.owner().read_message_page_v1(query()));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            let request = harness.receiver.try_recv().unwrap();
            harness
                .status
                .as_ref()
                .unwrap()
                .send_modify(|s| s.epoch += 1);
            assert!(
                request
                    .reply
                    .send(Err(NativeLifecycleErrorV1::NotReady))
                    .is_ok()
            );
            assert!(matches!(read.await, Err(NativeLifecycleErrorV1::NotReady)));
            harness.finish(&local).await;
        }
    }

    fn query() -> ClientConversationListRequestV1 {
        ClientConversationListRequestV1::new(1, None).unwrap()
    }

    // A real portable empty catalogue supplies valid reply bytes/semantics.
    // The manual queue below is strictly test-only, not a native custody proof.
    fn page() -> ClientConversationListV1 {
        use crate::integration_evidence::tests::{repository, storage_keys};
        let mut model = repository();
        let anchor = model.anchor();
        let keys = storage_keys();
        crate::integration_evidence::initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
        let mut session = NativeFirstDeviceSessionV1::locked();
        session
            .roles
            .unlock(&model, model.anchor(), Some(&keys))
            .unwrap();
        crate::integration_evidence::client_conversation::list(
            &model,
            model.anchor(),
            session.roles.identity_history().unwrap(),
            session.roles.local_device().unwrap(),
            &query(),
            &keys,
        )
        .unwrap()
    }

    pub(in super::super) struct Manual {
        owner: Option<NativeLifecycleControllerV1>,
        receiver: mpsc::Receiver<Request>,
        observer: Option<NativeLifecycleObserverV1>,
        status: Option<watch::Sender<Status>>,
        task: tokio::task::AbortHandle,
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        populated: Option<wobbegong_secure_repository::RepositoryContractModel>,
        #[cfg(all(
            feature = "native-linux-contact-ceremony-prompt-evidence",
            feature = "native-linux-core-attempt-composition-tests",
            feature = "native-linux-authentication-host-tests"
        ))]
        snapshot_entries: mpsc::Sender<(std::rc::Rc<ConfirmedAbandonment>, oneshot::Sender<bool>)>,
    }

    impl Manual {
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn take_charged_draft(&mut self) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::PrepareChargedClientDraft(_)
            ));
            assert_eq!((request.revision, request.epoch), (3, 7));
            request
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn respond_swapped_draft_charges(&mut self, other: &mut Self) {
            let first = self.take_charged_draft();
            let second = other.take_charged_draft();
            let Command::PrepareChargedClientDraft(mut a) = first.command else {
                unreachable!()
            };
            let Command::PrepareChargedClientDraft(mut b) = second.command else {
                unreachable!()
            };
            std::mem::swap(&mut a.charge, &mut b.charge);
            for (query, reply, model) in [
                (a, first.reply, self.populated.as_ref().unwrap()),
                (b, second.reply, other.populated.as_ref().unwrap()),
            ] {
                let keys = crate::integration_evidence::tests::storage_keys();
                let mut session = NativeFirstDeviceSessionV1::locked();
                session
                    .roles
                    .unlock(model, model.anchor(), Some(&keys))
                    .unwrap();
                let draft = crate::integration_evidence::client_message_draft::prepare(
                    model,
                    model.anchor(),
                    session.roles.identity_history().unwrap(),
                    session.roles.local_device().unwrap(),
                    query.request,
                    &keys,
                )
                .unwrap();
                assert!(
                    reply
                        .send(Ok(Response::ChargedClientDraft(Box::new(
                            draft_queue::DraftResult {
                                draft,
                                charge: query.charge
                            }
                        ))))
                        .is_ok()
                );
            }
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn respond_charged_draft(&mut self, ceiling: Instant) -> Instant {
            let request = self.take_charged_draft();
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            let Command::PrepareChargedClientDraft(query) = request.command else {
                unreachable!()
            };
            let model = self
                .populated
                .as_ref()
                .expect("original catalogue snapshot");
            let keys = crate::integration_evidence::tests::storage_keys();
            let mut session = NativeFirstDeviceSessionV1::locked();
            session
                .roles
                .unlock(model, model.anchor(), Some(&keys))
                .unwrap();
            let draft = crate::integration_evidence::client_message_draft::prepare(
                model,
                model.anchor(),
                session.roles.identity_history().unwrap(),
                session.roles.local_device().unwrap(),
                query.request,
                &keys,
            )
            .unwrap();
            assert!(
                request
                    .reply
                    .send(Ok(Response::ChargedClientDraft(Box::new(
                        draft_queue::DraftResult {
                            draft,
                            charge: query.charge
                        }
                    ))))
                    .is_ok()
            );
            request.deadline
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn assert_draft_worker_bounds() {
            let model = Self::populated_model();
            let keys = crate::integration_evidence::tests::storage_keys();
            let mut session = NativeFirstDeviceSessionV1::locked();
            session
                .roles
                .unlock(&model, model.anchor(), Some(&keys))
                .unwrap();
            let page = crate::integration_evidence::client_conversation::list(
                &model,
                model.anchor(),
                session.roles.identity_history().unwrap(),
                session.roles.local_device().unwrap(),
                &query(),
                &keys,
            )
            .unwrap();
            let request = || {
                crate::integration_evidence::ClientMessageDraftRequestV1::new(
                    &page.conversations()[0],
                    "bounded compose",
                )
                .unwrap()
            };
            let first = session.prepare_client_message_draft_v1(request());
            let mut recovered =
                crate::integration_evidence::NativeRecoveredDeviceSessionV1::locked();
            let recovered = recovered.prepare_client_message_draft_v1(request());
            for size in [
                std::mem::size_of_val(&first),
                std::mem::size_of_val(&recovered),
            ] {
                assert!(
                    draft_queue::backing_bytes(size, 4096).unwrap() <= 32 * 1024,
                    "native draft worker exceeds existing core backing"
                );
            }
            assert!(draft_queue::backing_bytes(usize::MAX, 0).is_none());
            assert!(draft_queue::adapter_fits(2048, 2048, 32 * 1024));
            assert!(!draft_queue::adapter_fits(2049, 2048, 32 * 1024));
            assert!(!draft_queue::adapter_fits(usize::MAX, 1, 32 * 1024));
            assert!(!draft_queue::adapter_fits(0, 0, 0));
        }

        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_selected_messages(&mut self) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(request.command, Command::ReadMessagePage(_)));
            assert_eq!((request.revision, request.epoch), (3, 7));
            request
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_selected_conversation(&mut self) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::ResolveClientConversation(_)
            ));
            assert_eq!((request.revision, request.epoch), (3, 7));
            request
        }
        #[cfg(all(
            feature = "native-linux-contact-ceremony-prompt-evidence",
            feature = "native-linux-core-attempt-composition-tests",
            feature = "native-linux-authentication-host-tests"
        ))]
        pub(in super::super) fn confirmed_abandonment_queued(&self) -> bool {
            !self.receiver.is_empty()
        }
        #[cfg(all(
            feature = "native-linux-contact-ceremony-prompt-evidence",
            feature = "native-linux-core-attempt-composition-tests",
            feature = "native-linux-authentication-host-tests"
        ))]
        pub(in super::super) fn take_confirmed_abandonment_before(
            &mut self,
            ceiling: Instant,
        ) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::AbandonConfirmedContact(_)
            ));
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            request
        }
        // The actual original snapshot Owner stays in its actor. Only the exact
        // queued private command reaches it; no fabricated receipt or owner.
        #[cfg(all(
            feature = "native-linux-contact-ceremony-prompt-evidence",
            feature = "native-linux-core-attempt-composition-tests",
            feature = "native-linux-authentication-host-tests"
        ))]
        pub(in super::super) async fn enter_confirmed_snapshot(
            &self,
            confirmed: &std::rc::Rc<ConfirmedAbandonment>,
        ) -> bool {
            let (send, receive) = oneshot::channel();
            assert!(
                self.snapshot_entries
                    .try_send((std::rc::Rc::clone(confirmed), send))
                    .is_ok()
            );
            receive.await.unwrap()
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_abandonment_before(&mut self, ceiling: Instant) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::CheckContactAbandonment(_)
            ));
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            request
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_cancelled_abandonment(&mut self) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::CheckContactAbandonment(_)
            ));
            assert!(request.reply.is_closed());
            request
        }
        // Consume only the actual queued fixed request against the supplied
        // retained sealed model. This fixture supplies no native custody/auth.
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn respond_journal_model_before(
            &mut self,
            ceiling: Instant,
            model: &wobbegong_secure_repository::RepositoryContractModel,
        ) -> (Instant, bool) {
            let request = self.take_journal_before(ceiling);
            let deadline = request.deadline;
            let Command::ListContactJournal(job) = request.command else {
                unreachable!()
            };
            assert!(job.data.is_some());
            let page = crate::integration_evidence::contact_confirmation_intent::recovery::read(
                model,
                model.anchor(),
                &job.request,
                &crate::integration_evidence::tests::storage_keys(),
            );
            let accepted = page.is_ok();
            let response = page
                .map(|page| Response::ContactJournal(Box::new(job.finish(page))))
                .map_err(|_| NativeLifecycleErrorV1::Interrupted);
            assert!(request.reply.send(response).is_ok());
            (deadline, accepted)
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_journal_before(&mut self, ceiling: Instant) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(request.command, Command::ListContactJournal(_)));
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            request
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_cancelled_journal(&mut self) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(request.command, Command::ListContactJournal(_)));
            assert!(request.reply.is_closed());
            request
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn respond_journal_before(
            &mut self,
            ceiling: Instant,
            count: usize,
            uncharged: bool,
        ) {
            let request = self.take_journal_before(ceiling);
            let Command::ListContactJournal(mut job) = request.command else {
                unreachable!()
            };
            assert!(job.data.is_some());
            // Check the concrete native futures before allocation or polling.
            let mut first = NativeFirstDeviceSessionV1::locked();
            let first_operation = first.list_contact_confirmations_v1(&job.request);
            job.check_operation_backing(std::mem::size_of_val(&first_operation))
                .unwrap();
            drop(first_operation);
            let mut recovered =
                crate::integration_evidence::NativeRecoveredDeviceSessionV1::locked();
            let recovered_operation = recovered.list_contact_confirmations_v1(&job.request);
            job.check_operation_backing(std::mem::size_of_val(&recovered_operation))
                .unwrap();
            drop(recovered_operation);
            let model =
                crate::integration_evidence::contact_confirmation_intent::tests::journal_model(
                    count,
                );
            let page = crate::integration_evidence::contact_confirmation_intent::recovery::read(
                &model,
                model.anchor(),
                &job.request,
                &crate::integration_evidence::tests::storage_keys(),
            )
            .unwrap();
            if uncharged {
                job.data = None;
            }
            assert!(
                request
                    .reply
                    .send(Ok(Response::ContactJournal(Box::new(job.finish(page)))))
                    .is_ok()
            );
        }
        // Exact preinstalled model for long-history capacity cases; no native
        // custody, authentication or production authority is simulated by it.
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn respond_contact_model_before(
            &mut self,
            ceiling: Instant,
            model: &wobbegong_secure_repository::RepositoryContractModel,
        ) {
            use crate::integration_evidence::{
                ClientContactComparisonV1, client_contact, tests::storage_keys,
            };
            let request = self.receiver.try_recv().unwrap();
            let Command::InspectContact(query) = request.command else {
                panic!("wrong controlled contact request");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            let current = client_contact::inspect(
                model,
                model.anchor(),
                &query.candidate,
                query.direction,
                query.current_bucket,
                &storage_keys(),
            )
            .unwrap();
            let value = ClientContactComparisonV1::from_current(query.candidate, current);
            assert!(
                request
                    .reply
                    .send(Ok(Response::ContactComparison(Box::new(value))))
                    .is_ok()
            );
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn take_confirmed_contact(&mut self) -> Request {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(request.command, Command::ConfirmContact(_)));
            assert_eq!((request.revision, request.epoch), (3, 7));
            request
        }

        // Like the original controlled reply, but retain this exact portable
        // store for transaction checks. This is not a native custody fixture.
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        pub(in super::super) fn respond_contact_commit_before(
            &mut self,
            ceiling: Instant,
        ) -> wobbegong_secure_repository::RepositoryContractModel {
            use crate::integration_evidence::{
                ClientContactComparisonV1, client_contact, initialize_first_device_v1,
                tests::{repository, storage_keys},
            };
            let request = self.receiver.try_recv().unwrap();
            let Command::InspectContact(query) = request.command else {
                panic!("wrong controlled contact request");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            let mut model = repository();
            let keys = storage_keys();
            let anchor = model.anchor();
            initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
            let current = client_contact::inspect(
                &model,
                model.anchor(),
                &query.candidate,
                query.direction,
                query.current_bucket,
                &keys,
            )
            .unwrap();
            let value = ClientContactComparisonV1::from_current(query.candidate, current);
            assert!(
                request
                    .reply
                    .send(Ok(Response::ContactComparison(Box::new(value))))
                    .is_ok()
            );
            model
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn assert_contact_queue_drained(&mut self) {
            assert!(matches!(
                self.receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected)
            ));
        }

        // Fixed controlled comparison, not actual native custody/confirmation.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn respond_contact_before(&mut self, ceiling: Instant) -> Instant {
            use crate::integration_evidence::{
                ClientContactComparisonV1, client_contact, initialize_first_device_v1,
                tests::{repository, storage_keys},
            };
            let request = self.receiver.try_recv().unwrap();
            let Command::InspectContact(query) = request.command else {
                panic!("wrong controlled contact request");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            assert_eq!(
                query.direction,
                wobbegong_secure_identity::InviteDirectionV1::Offer
            );
            assert_eq!(query.current_bucket, 800);
            let mut model = repository();
            let keys = storage_keys();
            let anchor = model.anchor();
            initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
            let current = client_contact::inspect(
                &model,
                model.anchor(),
                &query.candidate,
                query.direction,
                query.current_bucket,
                &keys,
            )
            .unwrap();
            let value = ClientContactComparisonV1::from_current(query.candidate, current);
            assert!(
                request
                    .reply
                    .send(Ok(Response::ContactComparison(Box::new(value))))
                    .is_ok()
            );
            request.deadline
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn take_cancelled_contact(
            &mut self,
        ) -> crate::integration_evidence::ClientContactCandidateV1 {
            let request = self.receiver.try_recv().unwrap();
            let Command::InspectContact(query) = request.command else {
                panic!("wrong cancelled contact request");
            };
            assert!(request.reply.is_closed());
            query.candidate
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn seed_message_snapshot(&mut self) {
            use crate::integration_evidence::{
                dm_text_authorization_statement, encode_dm_text_event,
                retain_recovery_live_item_v2, seal_content_with_capability,
            };
            use ed25519_dalek::Signer;
            use wobbegong_secure_repository::{
                EncryptedContentRecord, OpaqueStateHandle, RepositoryMutation,
                RepositoryTransaction,
            };
            assert!(self.populated.is_none());
            let mut model = Self::populated_model();
            let keys = crate::integration_evidence::tests::storage_keys();
            let mut session = NativeFirstDeviceSessionV1::locked();
            session
                .roles
                .unlock(&model, model.anchor(), Some(&keys))
                .unwrap();
            let held = session.roles.unlocked.as_ref().unwrap();
            let manifest = held.history.current_manifest().manifest();
            let page = crate::integration_evidence::client_conversation::list(
                &model,
                model.anchor(),
                &held.history,
                held.roles.device,
                &crate::integration_evidence::ClientConversationListRequestV1::new(2, None)
                    .unwrap(),
                &keys,
            )
            .unwrap();
            for (index, conversation) in page.conversations().iter().enumerate() {
                for offset in 0..2 {
                    let id = u8::try_from(100 + index * 2 + offset).unwrap();
                    let event = crate::EventId::from_bytes([id; 32]);
                    let body = "controlled literal message";
                    let statement = dm_text_authorization_statement(
                        conversation.conversation_id(),
                        event,
                        manifest.identity_root(),
                        held.roles.device,
                        manifest.generation(),
                        body,
                    )
                    .unwrap();
                    let signed = crate::DmTextEventV1::from_signed_parts(
                        conversation.conversation_id(),
                        event,
                        manifest.identity_root(),
                        held.roles.device,
                        manifest.generation(),
                        body.to_owned(),
                        held.roles.authorization.sign(&statement).to_bytes(),
                    )
                    .unwrap();
                    let canonical = encode_dm_text_event(&signed);
                    let target = OpaqueStateHandle::from_opaque_bytes([id; 32]).unwrap();
                    let (content, wrapped, nonces) =
                        seal_content_with_capability(target, &canonical, &[0x81; 32], &keys)
                            .unwrap();
                    let transaction = RepositoryTransaction::new_canonical(
                        model.profile(),
                        model.anchor(),
                        vec![
                            RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
                            RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
                            RepositoryMutation::PutRecoverableEncryptedContent {
                                record: EncryptedContentRecord::new(target, content, wrapped),
                                wrapping_nonce: nonces[1],
                            },
                        ],
                    )
                    .unwrap();
                    model.transact(transaction).unwrap();
                    let anchor = model.anchor();
                    retain_recovery_live_item_v2(
                        &mut model, anchor, target, 400, &canonical, &keys,
                    )
                    .unwrap();
                }
            }
            self.populated = Some(model);
        }

        // Fixed controlled message response from the same authenticated portable
        // snapshot as the catalogue. This is not actual native custody evidence.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn respond_message_before(
            &mut self,
            ceiling: Instant,
            raw_binding: bool,
        ) -> Instant {
            let request = self.receiver.try_recv().unwrap();
            let Command::ReadMessagePage(query) = request.command else {
                panic!("wrong controlled message request");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            let model = self
                .populated
                .as_ref()
                .expect("original catalogue snapshot");
            let keys = crate::integration_evidence::tests::storage_keys();
            let mut session = NativeFirstDeviceSessionV1::locked();
            session
                .roles
                .unlock(model, model.anchor(), Some(&keys))
                .unwrap();
            let raw = crate::integration_evidence::MessagePageRequestV1::new(
                crate::ConversationId::from_bytes([0x35; 32]),
                1,
                None,
            )
            .unwrap();
            let page = crate::integration_evidence::message_page::read(
                model,
                model.anchor(),
                session.roles.identity_history().unwrap(),
                session.roles.local_device().unwrap(),
                if raw_binding { &raw } else { &query },
                &keys,
            )
            .unwrap();
            assert!(
                request
                    .reply
                    .send(Ok(Response::MessagePage(Box::new(page))))
                    .is_ok()
            );
            request.deadline
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn assert_cancelled_message(&mut self) {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(request.command, Command::ReadMessagePage(_)));
            assert!(request.reply.is_closed());
        }

        // Two authenticated portable pins, with the actual request's count and
        // cursor. This controlled reply is not native custody/authentication.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        fn populated_model() -> wobbegong_secure_repository::RepositoryContractModel {
            use crate::integration_evidence::{
                initialize_first_device_v1, retain_pinned_contact_history_v2,
                tests::{identity_fixture, repository, signing, storage_keys},
            };
            use ed25519_dalek::Signer;
            use wobbegong_secure_identity::{ContactInvite, DeviceBoundManifestV1, verify_contact};
            use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

            let mut model = repository();
            let anchor = model.anchor();
            let keys = storage_keys();
            initialize_first_device_v1(&mut model, anchor, &keys).unwrap();
            for seed in [21, 41] {
                let peer = identity_fixture(seed, seed + 1, seed + 2, seed + 10, [seed + 20; 32]);
                let root = peer.manifest.identity_root();
                let material = vec![0x71; 16];
                let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
                statement.extend_from_slice(&root.to_bytes());
                statement.extend_from_slice(&16_u16.to_be_bytes());
                statement.extend_from_slice(&material);
                let invite = ContactInvite::from_signed_parts(
                    root,
                    material,
                    signing(seed).sign(&statement).to_bytes(),
                )
                .unwrap();
                let verified = verify_contact(root, root.safety_code(), &invite).unwrap();
                let history = encode_identity_history_v2(
                    &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
                    &[],
                )
                .unwrap();
                let anchor = model.anchor();
                retain_pinned_contact_history_v2(
                    &mut model, anchor, verified, &history, None, &keys,
                )
                .unwrap();
            }
            model
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn respond_populated_before(&mut self, ceiling: Instant) -> Instant {
            let request = self.receiver.try_recv().unwrap();
            let Command::ListClientConversations(query) = request.command else {
                panic!("wrong controlled request");
            };
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            // A continuation must use the exact original snapshot. Recreating
            // first-device state here would test a fresh query, not pagination.
            let model = self.populated.get_or_insert_with(Self::populated_model);
            let keys = crate::integration_evidence::tests::storage_keys();
            let mut session = NativeFirstDeviceSessionV1::locked();
            session
                .roles
                .unlock(model, model.anchor(), Some(&keys))
                .unwrap();
            let page = crate::integration_evidence::client_conversation::list(
                model,
                model.anchor(),
                session.roles.identity_history().unwrap(),
                session.roles.local_device().unwrap(),
                &query,
                &keys,
            )
            .unwrap();
            assert!(
                request
                    .reply
                    .send(Ok(Response::ClientConversations(Box::new(page))))
                    .is_ok()
            );
            request.deadline
        }

        pub(in super::super) fn new(local: &LocalSet) -> Self {
            let (sender, observations) = watch::channel(Observation {
                revision: 3,
                value: NativeLifecycleObservationV1::Active,
            });
            let sender = Arc::new(sender);
            let (requests, receiver) = mpsc::channel(1);
            let (status_sender, status) = watch::channel(Status {
                revision: 3,
                epoch: 7,
                state: FirstDeviceUnlockStateV1::Unlocked,
                idle_deadline: Some(Instant::now() + Duration::from_secs(20)),
            });
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            let snapshot_owner = snapshot::Owner::new();
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            let snapshot = snapshot_owner.weak();
            #[cfg(all(
                feature = "native-linux-contact-ceremony-prompt-evidence",
                feature = "native-linux-core-attempt-composition-tests",
                feature = "native-linux-authentication-host-tests"
            ))]
            let (snapshot_entries, mut entries) =
                mpsc::channel::<(std::rc::Rc<ConfirmedAbandonment>, oneshot::Sender<bool>)>(1);
            let task = local.spawn_local(async move {
                #[cfg(all(
                    feature = "native-linux-contact-ceremony-prompt-evidence",
                    not(all(
                        feature = "native-linux-core-attempt-composition-tests",
                        feature = "native-linux-authentication-host-tests"
                    ))
                ))]
                let _snapshot = snapshot_owner;
                #[cfg(all(
                    feature = "native-linux-contact-ceremony-prompt-evidence",
                    feature = "native-linux-core-attempt-composition-tests",
                    feature = "native-linux-authentication-host-tests"
                ))]
                while let Some((confirmed, reply)) = entries.recv().await {
                    let _ = reply.send(confirmed.begin_snapshot(&snapshot_owner).is_ok());
                }
                std::future::pending::<()>().await;
            });
            let abort = task.abort_handle();
            let owner = NativeLifecycleControllerV1 {
                requests,
                reply_budget: reply_admission::Budget::default(),
                #[cfg(feature = "native-linux-supervised-carrier-evidence")]
                outbox_coordinator: std::rc::Rc::new(std::cell::Cell::new(false)),
                observations,
                lock_source: Arc::downgrade(&sender),
                status,
                task: Some(task),
                views: views::Subscriptions::new(),
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                snapshot,
                #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
                profile: None,
            };
            Self {
                owner: Some(owner),
                receiver,
                observer: Some(NativeLifecycleObserverV1 { sender }),
                status: Some(status_sender),
                task: abort,
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                populated: None,
                #[cfg(all(
                    feature = "native-linux-contact-ceremony-prompt-evidence",
                    feature = "native-linux-core-attempt-composition-tests",
                    feature = "native-linux-authentication-host-tests"
                ))]
                snapshot_entries,
            }
        }

        fn owner(&self) -> &NativeLifecycleControllerV1 {
            self.owner.as_ref().unwrap()
        }

        // Replace only test I/O, never the target's real selected-profile
        // binding. The displaced actual task remains owned here until finish.
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
        pub(in super::super) fn replace_io(&mut self, target: &mut NativeLifecycleControllerV1) {
            let original = self.owner.as_mut().unwrap();
            std::mem::swap(&mut original.requests, &mut target.requests);
            std::mem::swap(&mut original.observations, &mut target.observations);
            std::mem::swap(&mut original.lock_source, &mut target.lock_source);
            std::mem::swap(&mut original.status, &mut target.status);
            std::mem::swap(&mut original.task, &mut target.task);
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            std::mem::swap(&mut original.snapshot, &mut target.snapshot);
            self.task = original.task.as_ref().unwrap().abort_handle();
        }

        pub(in super::super) fn respond(&mut self) {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::ListClientConversations(_)
            ));
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert_eq!(request.deadline, Instant::now() + OPERATION_TIMEOUT);
            assert!(
                request
                    .reply
                    .send(Ok(Response::ClientConversations(Box::new(page()))))
                    .is_ok()
            );
        }

        // Request-bound catalogue tests retain the core's earlier deadline.
        // These manual replies exercise lifetimes, never native custody.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn respond_before(&mut self, ceiling: Instant) -> Instant {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::ListClientConversations(_)
            ));
            assert_eq!((request.revision, request.epoch), (3, 7));
            assert!(request.deadline <= ceiling && request.deadline > Instant::now());
            let deadline = request.deadline;
            assert!(
                request
                    .reply
                    .send(Ok(Response::ClientConversations(Box::new(page()))))
                    .is_ok()
            );
            deadline
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn assert_empty(&mut self) {
            assert!(matches!(
                self.receiver.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn assert_cancelled(&mut self) {
            let request = self.receiver.try_recv().unwrap();
            assert!(matches!(
                request.command,
                Command::ListClientConversations(_)
            ));
            assert!(request.reply.is_closed());
        }

        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super) fn advance_epoch(&mut self) {
            self.status
                .as_ref()
                .unwrap()
                .send_modify(|status| status.epoch += 1);
        }

        pub(in super::super) async fn finish(mut self, local: &LocalSet) {
            if let Some(owner) = self.owner.take() {
                local.run_until(owner.shutdown()).await;
            } else {
                local
                    .run_until(async {
                        for _ in 0..8 {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await;
            }
            assert!(self.task.is_finished());
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_before_first_poll_cannot_recapture_source_revision() {
        let local = LocalSet::new();
        let (controller, observer) = seeded(&local, Duration::from_secs(60));
        let mut read = Box::pin(controller.list_client_conversations_v1(query()));
        observer.observe(NativeLifecycleObservationV1::SessionLocked);
        observer.observe(NativeLifecycleObservationV1::Active);
        assert!(matches!(
            read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        assert_eq!(controller.requests.capacity(), 1);
        drop(read);
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_before_first_poll_cannot_restart_its_deadline() {
        let local = LocalSet::new();
        let (controller, _observer) = seeded(&local, Duration::from_secs(60));
        let mut read = Box::pin(controller.list_client_conversations_v1(query()));
        tokio::time::advance(OPERATION_TIMEOUT).await;
        assert!(matches!(
            read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        assert_eq!(controller.requests.capacity(), 1);
        drop(read);
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_invocation_cannot_adopt_a_later_active_source_or_epoch() {
        for inactive in [false, true] {
            let local = LocalSet::new();
            let harness = Manual::new(&local);
            if inactive {
                harness
                    .observer
                    .as_ref()
                    .unwrap()
                    .observe(NativeLifecycleObservationV1::SessionLocked);
            }
            let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
            if inactive {
                harness
                    .observer
                    .as_ref()
                    .unwrap()
                    .observe(NativeLifecycleObservationV1::Active);
            } else {
                harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.epoch += 1);
            }
            let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(matches!(
                (inactive, result),
                (true, Poll::Ready(Err(NativeLifecycleErrorV1::NotReady)))
                    | (false, Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted)))
            ));
            assert_eq!(harness.owner().requests.capacity(), 1);
            drop(read);
            harness.finish(&local).await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_buffered_reply_is_fenced_without_polling_its_owner() {
        // Zero is the positive control; every other case invalidates a different
        // captured fact only AFTER a valid catalogue has entered the reply queue.
        for change in 0..10 {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            harness.respond();
            match change {
                0 => (),
                1 => drop(harness.owner.take()),
                2 => drop(harness.observer.take()),
                3 => drop(harness.status.take()),
                4 => harness
                    .observer
                    .as_ref()
                    .unwrap()
                    .observe(NativeLifecycleObservationV1::SessionLocked),
                5 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.epoch += 1),
                6 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.revision += 1),
                7 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.idle_deadline = Some(Instant::now())),
                8 => harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.state = FirstDeviceUnlockStateV1::Locked),
                9 => {
                    harness
                        .status
                        .as_ref()
                        .unwrap()
                        .send_modify(|status| status.idle_deadline = None);
                    tokio::time::advance(OPERATION_TIMEOUT).await;
                }
                _ => unreachable!(),
            }
            let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            if change == 0 {
                let Poll::Ready(Ok(mut page)) = result else {
                    panic!("valid catalogue refused");
                };
                assert!(page.conversations().is_empty());
                assert!(page.take_next_cursor().is_none());
            } else {
                assert!(
                    matches!(
                        result,
                        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                    ),
                    "stale catalogue case {change}"
                );
            }
            drop(read);
            harness.finish(&local).await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_pending_read_sees_owner_and_source_loss_without_progress() {
        for queued in [false, true] {
            for source in [false, true] {
                let local = LocalSet::new();
                let mut harness = Manual::new(&local);
                let queue = harness.owner().requests.downgrade();
                let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
                if queued {
                    assert!(
                        read.as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                    assert_eq!(harness.owner().requests.capacity(), 0);
                }
                if source {
                    drop(harness.observer.take());
                } else {
                    drop(harness.owner.take());
                    assert!(queue.upgrade().is_none());
                }
                assert!(matches!(
                    read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
                ));
                drop(read);
                if queued {
                    assert!(harness.receiver.try_recv().unwrap().reply.is_closed());
                }
                harness.finish(&local).await;
            }
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_retained_read_does_not_prevent_actual_shutdown() {
        for queued in [false, true] {
            let local = LocalSet::new();
            let (controller, _observer) = seeded(&local, Duration::from_secs(60));
            let stopped = controller.task.as_ref().unwrap().abort_handle();
            let queue = controller.requests.downgrade();
            let mut read = Box::pin(controller.list_client_conversations_v1(query()));
            if queued {
                assert!(
                    read.as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            local.run_until(controller.shutdown()).await;
            assert!(stopped.is_finished() && queue.upgrade().is_none());
            assert!(matches!(
                read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_queue_limit_does_not_replace_or_cancel_an_admitted_read() {
        let local = LocalSet::new();
        let mut harness = Manual::new(&local);
        let mut first = Box::pin(harness.owner().list_client_conversations_v1(query()));
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let mut second = Box::pin(harness.owner().list_client_conversations_v1(query()));
        assert!(matches!(
            second
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Busy))
        ));
        drop(second);
        assert_eq!(harness.owner().requests.capacity(), 0);
        harness.respond();
        assert!(matches!(
            first.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(_))
        ));
        drop(first);
        harness.finish(&local).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_drop_neither_enqueues_unpolled_work_nor_keeps_a_receiver_open() {
        let local = LocalSet::new();
        let mut harness = Manual::new(&local);
        let deadline = harness.owner().status.borrow().idle_deadline;
        drop(harness.owner().list_client_conversations_v1(query()));
        assert!(matches!(
            harness.receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let request = harness.receiver.try_recv().unwrap();
        assert!(!request.reply.is_closed());
        drop(read);
        assert!(request.reply.is_closed());
        assert_eq!(harness.owner().status.borrow().idle_deadline, deadline);
        assert_eq!(harness.owner().status.borrow().epoch, 7);
        harness.finish(&local).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_completion_requires_exact_acknowledgement_and_reply_family() {
        for wrong_family in [false, true] {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            harness
                .status
                .as_ref()
                .unwrap()
                .send_modify(|status| status.revision = 2);
            let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            if wrong_family {
                harness
                    .status
                    .as_ref()
                    .unwrap()
                    .send_modify(|status| status.revision = 3);
                assert!(
                    harness
                        .receiver
                        .try_recv()
                        .unwrap()
                        .reply
                        .send(Ok(Response::Done))
                        .is_ok()
                );
            } else {
                harness.respond();
            }
            assert!(matches!(
                read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            drop(read);
            harness.finish(&local).await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_preserves_native_refusal_after_owners_error_epoch_advance() {
        use crate::integration_evidence::{
            FirstDeviceError, NativeFirstDeviceError, NativeRecoveredDeviceError,
            RecoveredDeviceError,
        };
        for recovered in [false, true] {
            let local = LocalSet::new();
            let mut harness = Manual::new(&local);
            let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            // The real owner publishes a new epoch before sending any operation
            // error. That refusal carries no page or authorization to preserve.
            harness.status.as_ref().unwrap().send_modify(|status| {
                status.epoch += 1;
                status.state = FirstDeviceUnlockStateV1::Locked;
                status.idle_deadline = None;
            });
            let refusal = if recovered {
                NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Unavailable,
                ))
            } else {
                NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(
                    FirstDeviceError::Unavailable,
                ))
            };
            assert!(
                harness
                    .receiver
                    .try_recv()
                    .unwrap()
                    .reply
                    .send(Err(refusal))
                    .is_ok()
            );
            let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(matches!(
                (recovered, result),
                (
                    false,
                    Poll::Ready(Err(NativeLifecycleErrorV1::Session(
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable)
                    )))
                ) | (
                    true,
                    Poll::Ready(Err(NativeLifecycleErrorV1::RecoveredSession(
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable)
                    )))
                )
            ));
            drop(read);
            harness.finish(&local).await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn catalogue_uses_live_idle_limit_without_renewing_original_operation_time() {
        let local = LocalSet::new();
        let mut harness = Manual::new(&local);
        let mut read = Box::pin(harness.owner().list_client_conversations_v1(query()));
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        harness.respond();
        tokio::time::advance(Duration::from_secs(19)).await;
        let renewed = Instant::now() + Duration::from_secs(20);
        harness
            .status
            .as_ref()
            .unwrap()
            .send_modify(|status| status.idle_deadline = Some(renewed));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(
            read.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(_))
        ));
        assert_eq!(harness.owner().status.borrow().idle_deadline, Some(renewed));
        drop(read);
        harness.finish(&local).await;
    }
}
