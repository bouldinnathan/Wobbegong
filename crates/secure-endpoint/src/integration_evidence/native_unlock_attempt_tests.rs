//! Private lifetime faults only. Real debit/native admission uses separate fixtures.
#[path = "native_unlock_attempt_charged_tests.rs"]
mod charged_tests;
use super::*;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn request() -> Arc<Request> {
    Arc::new(Request {
        context: Zeroizing::new([7; 32]),
        uid: 1000,
        deadline: Deadline::new(deadline()).unwrap(),
    })
}
fn joined(owner: &mut AttemptOwner) {
    let end = deadline();
    while !owner.poll_cleanup() {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(1));
    }
    assert!(!owner.is_pending());
}
#[test]
fn no_service_or_result_can_be_substituted_for_a_debit() {
    let mut owner = AttemptOwner::default();
    assert!(owner.consume(&[7; 32], 1000).is_err());
    assert!(owner.advance(&[7; 32], 1000, deadline()).is_err());
    assert!(owner.failed());
    assert!(!owner.is_pending());
    assert!(owner.poll_cleanup());
}
#[test]
fn request_checks_original_boot_clock_uid_and_scope_without_normalization() {
    let scope = request();
    assert!(scope.matches(&[7; 32], 1000));
    assert!(!scope.matches(&[8; 32], 1000));
    assert!(!scope.matches(&[7; 32], 1001));
    assert!(scope.check(&AtomicBool::new(true)).is_err());
    assert!(scope.check(&AtomicBool::new(false)).is_ok());
    let mut expired = Request {
        context: Zeroizing::new([7; 32]),
        uid: 1000,
        deadline: Deadline::new(deadline()).unwrap(),
    };
    expired.deadline.end = expired.deadline.start;
    assert!(expired.check(&AtomicBool::new(false)).is_err());
}
#[test]
fn actual_pending_worker_is_retained_through_repeated_cleanup_and_joined() {
    let mut owner = AttemptOwner::default();
    let cancelled = owner.cancelled.clone();
    owner.worker = Some(thread::spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            thread::park_timeout(Duration::from_millis(1));
        }
        Err(LOST)
    }));
    assert!(owner.is_pending());
    assert!(!owner.poll_cleanup());
    owner.begin_cleanup();
    let first = owner.stopped_at;
    owner.begin_cleanup();
    assert_eq!(owner.stopped_at, first);
    joined(&mut owner);
    assert!(!owner.failed());
}
#[test]
fn worker_panic_is_sticky_even_after_all_handles_are_joined() {
    let mut owner = AttemptOwner::default();
    owner.worker = Some(thread::spawn(|| panic!("owned test worker panic")));
    owner.begin_cleanup();
    joined(&mut owner);
    assert!(owner.failed());
    owner.begin_cleanup();
    assert!(owner.poll_cleanup());
    assert!(owner.failed());
}
#[test]
fn late_retirement_does_not_become_timely_on_a_second_wait() {
    let mut owner = AttemptOwner::default();
    let cancelled = owner.cancelled.clone();
    owner.worker = Some(thread::spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            thread::park_timeout(Duration::from_millis(1));
        }
        Err(LOST)
    }));
    owner.begin_cleanup();
    owner.stopped_at = Instant::now().checked_sub(Duration::from_secs(3));
    joined(&mut owner);
    assert!(owner.late());
    owner.begin_cleanup();
    assert!(owner.poll_cleanup() && owner.late());
}
#[test]
fn cancellation_discards_late_success_and_cannot_start_a_second_job() {
    // A synthetic thread result tests retirement only; it cannot enter the
    // real service/native/prompt composition or construct a runtime receipt.
    let mut owner = AttemptOwner::default();
    owner.request = Some(request());
    owner.phase = Phase::Running;
    let cancelled = owner.cancelled.clone();
    owner.worker = Some(thread::spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            thread::park_timeout(Duration::from_millis(1));
        }
        Ok(())
    }));
    owner.begin_cleanup();
    joined(&mut owner);
    assert!(owner.consume(&[7; 32], 1000).is_err());
    assert!(owner.advance(&[7; 32], 1000, deadline()).is_err());
    assert!(owner.phase != Phase::Ready && !owner.is_pending());
}
#[test]
fn mismatched_request_fences_and_retains_the_original_worker_for_cleanup() {
    for (context, uid) in [([8; 32], 1000), ([7; 32], 1001)] {
        let mut owner = AttemptOwner::default();
        owner.request = Some(request());
        owner.phase = Phase::Running;
        let cancelled = owner.cancelled.clone();
        owner.worker = Some(thread::spawn(move || {
            while !cancelled.load(Ordering::Acquire) {
                thread::park_timeout(Duration::from_millis(1));
            }
            Err(LOST)
        }));
        assert!(owner.advance(&context, uid, deadline()).is_err());
        assert!(owner.failed() && owner.is_pending());
        joined(&mut owner);
        assert!(owner.failed());
    }
}

#[test]
fn completed_slot_is_single_use_scoped_and_cannot_renew_its_deadline() {
    // Private state-machine fault injection only, not a service/native fixture.
    for case in ["good", "context", "uid", "expired"] {
        let mut owner = AttemptOwner::default();
        let mut value = request();
        if case == "expired" {
            let deadline = &mut Arc::get_mut(&mut value).unwrap().deadline;
            deadline.end = deadline.start;
        }
        owner.request = Some(value);
        owner.phase = Phase::Ready;
        let context = if case == "context" { [8; 32] } else { [7; 32] };
        let uid = if case == "uid" { 1001 } else { 1000 };
        assert_eq!(owner.consume(&context, uid).is_ok(), case == "good");
        assert!(owner.phase == Phase::Spent);
        assert!(owner.consume(&[7; 32], 1000).is_err());
        assert!(owner.advance(&[7; 32], 1000, deadline()).is_err());
        assert!(!owner.is_pending());
    }
}

#[test]
fn cancellation_retires_the_worker_owned_request_bytes_after_join() {
    let mut owner = AttemptOwner::default();
    let request = request();
    let weak = Arc::downgrade(&request);
    owner.request = Some(request.clone());
    owner.phase = Phase::Running;
    let cancelled = owner.cancelled.clone();
    owner.worker = Some(thread::spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            thread::park_timeout(Duration::from_millis(1));
        }
        drop(request);
        Err(LOST)
    }));
    assert!(weak.upgrade().is_some());
    owner.begin_cleanup();
    joined(&mut owner);
    assert!(weak.upgrade().is_none());
    assert!(!owner.failed());
}
