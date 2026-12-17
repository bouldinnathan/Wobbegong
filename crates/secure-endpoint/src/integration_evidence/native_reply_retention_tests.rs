//! Completed replies must remain inside the controller's admission bound.
use super::*;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_queued_request_retains_slot_until_owner_discards_it() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(10));
    local.run_until(controller.user_activity()).await.unwrap();
    let touched = Arc::new(AtomicUsize::new(0));
    let mut request = Box::pin(controller.request(Command::Touch(Arc::clone(&touched))));
    assert!(
        request
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(request);
    assert_eq!(controller.requests.capacity(), 0);
    let remaining = controller.reply_budget.channel::<()>().unwrap();
    assert!(controller.reply_budget.channel::<()>().is_err());
    drop(remaining);
    local
        .run_until(async { tokio::task::yield_now().await })
        .await;
    assert_eq!(controller.requests.capacity(), 1);
    assert_eq!(touched.load(Ordering::SeqCst), 0);
    let first = controller.reply_budget.channel::<()>().unwrap();
    let second = controller.reply_budget.channel::<()>().unwrap();
    assert!(controller.reply_budget.channel::<()>().is_err());
    drop((first, second));
    local.run_until(controller.shutdown()).await;
}

#[test]
fn closed_queue_preserves_stopped_precedence_when_reply_budget_is_full() {
    let budget = reply_admission::Budget::default();
    let _first = budget.channel::<()>().unwrap();
    let _second = budget.channel::<()>().unwrap();
    let (queue, receiver) = mpsc::channel::<Request>(1);
    drop(receiver);
    assert!(matches!(
        reply_channel(&queue, &budget),
        Err(NativeLifecycleErrorV1::Stopped)
    ));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn completed_replies_retain_active_and_queued_admission_until_consumed() {
    let local = LocalSet::new();
    let (controller, _observer) = seeded(&local, Duration::from_secs(10));
    local.run_until(controller.user_activity()).await.unwrap();
    let deadline = controller.status.borrow().idle_deadline;
    let first = local.run_until(buffer_touch(&controller)).await;
    let second = local.run_until(buffer_touch(&controller)).await;
    assert_eq!(controller.requests.capacity(), 1);
    let touched = Arc::new(AtomicUsize::new(0));
    let mut third = Box::pin(controller.request(Command::Touch(Arc::clone(&touched))));
    assert!(matches!(
        third.as_mut().poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(NativeLifecycleErrorV1::Busy))
    ));
    assert_eq!(touched.load(Ordering::SeqCst), 0);
    drop(third);
    consume_done(first);
    consume_done(local.run_until(buffer_touch(&controller)).await);
    consume_done(second);
    assert_eq!(controller.status.borrow().idle_deadline, deadline);
    local.run_until(controller.shutdown()).await;
}
