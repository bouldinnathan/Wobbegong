//! Concrete task destruction; controlled thread work is never debit evidence.
use super::*;

#[test]
fn authentication_task_fixed_bound_includes_rejected_data_lane_and_original_request() {
    assert!(DebitTask::backing_bound() > 65_536 + 32 * 1024);
    assert!(DebitTask::backing_bound() <= 192 * 1024);
    assert!(
        std::mem::size_of::<AttemptOwner>() + std::mem::size_of::<Request>() + 4096 <= 16 * 1024
    );
}

#[test]
fn authentication_task_refusal_destroys_its_actual_request_and_cancel_owner() {
    let request = request();
    let weak = Arc::downgrade(&request);
    let cancelled = Arc::new(AtomicBool::new(false));
    let weak_cancelled = Arc::downgrade(&cancelled);
    let task = DebitTask {
        service: None,
        request,
        cancelled,
        _lease: None,
    };
    assert!(thread::spawn(move || task.run()).join().unwrap().is_err());
    assert!(weak.upgrade().is_none());
    assert!(weak_cancelled.upgrade().is_none());
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
impl AttemptOwner {
    pub(in super::super::super) fn fixture_ready_without_debit(&mut self) {
        // A private fault-injection state, used only to prove stale refusal.
        // It cannot construct a service or authentication receipt.
        self.request = Some(request());
        self.phase = Phase::Ready;
    }

    // Test-only waiting task for original native accounting/cleanup fixtures.
    // No service, receipt, prompt or success is created, even when it finishes.
    pub(in super::super::super) fn fixture_pending_charged_worker(
        &mut self,
        panic: bool,
    ) -> (std::sync::mpsc::SyncSender<()>, Arc<AtomicBool>) {
        self.check_backing().unwrap();
        let task = DebitTask {
            service: None,
            request: request(),
            cancelled: self.cancelled.clone(),
            _lease: Some(self.backing.as_mut().unwrap().take_worker_lease().unwrap()),
        };
        self.request = Some(task.request.clone());
        self.phase = Phase::Running;
        let (send, receive) = std::sync::mpsc::sync_channel(0);
        let done = Arc::new(AtomicBool::new(false));
        let finished = done.clone();
        self.worker = Some(thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let task = task;
                receive.recv().unwrap();
                assert!(!panic, "controlled charged debit task unwind");
                task.run()
            }));
            // All task data and its last lease are gone before this observation.
            finished.store(true, Ordering::Release);
            match result {
                Ok(result) => result,
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }));
        (send, done)
    }
}
