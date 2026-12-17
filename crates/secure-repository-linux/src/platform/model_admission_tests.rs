//! Reservation and ordinary-constructor refusal evidence, not native acceptance.
use super::*;
use crate::platform::tests::{consistent_root, profile};
use crate::platform::{Backend, empty_contract_model};
use crate::{NativeRepositoryConfig, SecretStoreHandle};
use std::{
    cell::Cell,
    future::Future,
    sync::Barrier,
    task::{Context, Poll, Waker},
};
use wobbegong_secure_repository::{
    EncryptedContentRecord, MAX_SEALED_STATE_BYTES, OpaqueStateHandle, RepositoryMutation,
    RepositoryTransaction, SealedState,
};

fn assert_refusal<T>(result: Result<T, LinuxStorageError>, kind: ErrorKind, stage: ErrorStage) {
    let value = match result {
        Err(value) => value,
        Ok(value) => {
            drop(value);
            panic!("expected refusal")
        }
    };
    assert_eq!(value.code(), kind.code());
    assert_eq!(value.stage(), stage);
    // The existing fence diagnostic permits retry only after external change;
    // neither exhausted capacity nor this poisoned pool permits local retry.
    assert_eq!(value.retryable(), kind == ErrorKind::RepositoryFenced);
    assert!(std::error::Error::source(&value).is_none());
}

fn empty() -> HistoryMode {
    HistoryMode::Empty(empty_contract_model(profile(), consistent_root().anchor).unwrap())
}

#[test]
fn exact_capacity_zero_overflow_and_release_are_atomic() {
    let budget = Budget::new(usize::MAX);
    assert_refusal(
        budget.reserve(0, ErrorStage::Read),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Read,
    );
    let one = budget.reserve(1, ErrorStage::Read).unwrap();
    assert_refusal(
        budget.reserve(usize::MAX, ErrorStage::Read),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Read,
    );
    assert_eq!(budget.used.load(Ordering::Acquire), 1);
    drop(one);
    let all = budget.reserve(usize::MAX, ErrorStage::Read).unwrap();
    assert_refusal(
        budget.reserve(1, ErrorStage::Read),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Read,
    );
    drop(all);
    assert_eq!(budget.used.load(Ordering::Acquire), 0);
}

#[test]
fn failed_opening_releases_work_but_not_another_handles_retention() {
    let retained = Budget::new(RETAINED_BYTES);
    let working = Budget::new(WORKING_BYTES);
    let existing = retained.reserve(RETAINED_BYTES, ErrorStage::Read).unwrap();
    assert_refusal(
        opening_on(&retained, &working, ErrorStage::DatabaseOpen),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::DatabaseOpen,
    );
    assert_eq!(retained.used.load(Ordering::Acquire), RETAINED_BYTES);
    assert_eq!(working.used.load(Ordering::Acquire), 0);
    drop(existing);
    drop(opening_on(&retained, &working, ErrorStage::DatabaseOpen).unwrap());
    assert_eq!(retained.used.load(Ordering::Acquire), 0);
    assert_eq!(working.used.load(Ordering::Acquire), 0);
}

#[test]
fn four_retained_models_share_one_working_reservation_without_release_on_move() {
    let retained = Budget::new(RETAINED_SLOTS * RETAINED_BYTES);
    let working = Budget::new(WORKING_BYTES);
    let mut models = Vec::new();
    for _ in 0..RETAINED_SLOTS {
        let opening = opening_on(&retained, &working, ErrorStage::DatabaseOpen).unwrap();
        let history = RetainedHistory::new(opening.retained, empty()).unwrap();
        assert_eq!(working.used.load(Ordering::Acquire), WORKING_BYTES);
        assert_refusal(
            working.reserve(WORKING_BYTES, ErrorStage::Commit),
            ErrorKind::StorageCapacityExceeded,
            ErrorStage::Commit,
        );
        models.push(history);
    }
    assert_eq!(working.used.load(Ordering::Acquire), 0);
    assert_eq!(
        retained.used.load(Ordering::Acquire),
        RETAINED_SLOTS * RETAINED_BYTES
    );
    let moved = models.pop().unwrap();
    moved.check(ErrorStage::Read).unwrap();
    assert_refusal(
        opening_on(&retained, &working, ErrorStage::DatabaseOpen),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::DatabaseOpen,
    );
    drop(moved);
    {
        let replacement = opening_on(&retained, &working, ErrorStage::DatabaseOpen).unwrap();
        models.push(RetainedHistory::new(replacement.retained, empty()).unwrap());
        drop(models);
        assert_eq!(retained.used.load(Ordering::Acquire), 0);
        assert_eq!(working.used.load(Ordering::Acquire), WORKING_BYTES);
    }
    assert_eq!(working.used.load(Ordering::Acquire), 0);
}

#[test]
fn concurrent_reservations_cannot_oversubscribe_retained_capacity() {
    let budget = Budget::new(RETAINED_SLOTS * RETAINED_BYTES);
    let start = Barrier::new(17);
    let ready = Barrier::new(17);
    let release = Barrier::new(17);
    let admitted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                start.wait();
                let lease = budget.reserve(RETAINED_BYTES, ErrorStage::Read).ok();
                if lease.is_some() {
                    admitted.fetch_add(1, Ordering::AcqRel);
                }
                ready.wait();
                release.wait();
                drop(lease);
            });
        }
        start.wait();
        ready.wait();
        let observed = (
            admitted.load(Ordering::Acquire),
            budget.used.load(Ordering::Acquire),
        );
        release.wait();
        assert_eq!(observed, (RETAINED_SLOTS, RETAINED_SLOTS * RETAINED_BYTES));
    });
    assert_eq!(budget.used.load(Ordering::Acquire), 0);
}

struct DropProbe<'a> {
    retained: &'a Budget,
    working: &'a Budget,
    observed: &'a Cell<bool>,
}
impl Drop for DropProbe<'_> {
    fn drop(&mut self) {
        self.observed.set(
            self.retained.used.load(Ordering::Acquire) == RETAINED_BYTES
                && self.working.used.load(Ordering::Acquire) == WORKING_BYTES,
        );
    }
}

#[test]
fn cancelling_pending_work_retires_owned_data_before_reservations() {
    let retained = Budget::new(RETAINED_BYTES);
    let working = Budget::new(WORKING_BYTES);
    let observed = Cell::new(false);
    let mut future = Box::pin(async {
        let opening = opening_on(&retained, &working, ErrorStage::DatabaseOpen).unwrap();
        let history = RetainedHistory::new(opening.retained, empty()).unwrap();
        let probe = DropProbe {
            retained: &retained,
            working: &working,
            observed: &observed,
        };
        std::future::pending::<()>().await;
        drop(probe);
        drop(history);
    });
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(future.as_mut().poll(&mut context), Poll::Pending));
    assert_refusal(
        working.reserve(WORKING_BYTES, ErrorStage::Commit),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Commit,
    );
    drop(future);
    assert!(observed.get());
    assert_eq!(retained.used.load(Ordering::Acquire), 0);
    assert_eq!(working.used.load(Ordering::Acquire), 0);
}

#[test]
fn worker_keeps_charge_after_its_observer_is_dropped() {
    let working = Budget::new(WORKING_BYTES);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        {
            let worker_budget = &working;
            let _observer = scope.spawn(move || {
                let work = worker_budget
                    .reserve(WORKING_BYTES, ErrorStage::Commit)
                    .unwrap();
                ready_tx.send(()).unwrap();
                stop_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .unwrap();
                drop(work);
            });
            ready_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
        }
        assert_refusal(
            working.reserve(WORKING_BYTES, ErrorStage::Commit),
            ErrorKind::StorageCapacityExceeded,
            ErrorStage::Commit,
        );
        stop_tx.send(()).unwrap();
    });
    assert_eq!(working.used.load(Ordering::Acquire), 0);
}

#[test]
fn process_change_and_accounting_underflow_stay_fenced() {
    let budget = Budget::new(1);
    let lease = budget.reserve(1, ErrorStage::Read).unwrap();
    budget
        .process
        .store(std::process::id().wrapping_add(1), Ordering::Release);
    assert_refusal(
        budget.reserve(1, ErrorStage::Read),
        ErrorKind::RepositoryFenced,
        ErrorStage::Read,
    );
    drop(lease);
    assert_eq!(budget.used.load(Ordering::Acquire), 1);
    budget.process.store(std::process::id(), Ordering::Release);
    assert_refusal(
        budget.reserve(1, ErrorStage::Read),
        ErrorKind::RepositoryFenced,
        ErrorStage::Read,
    );
    let budget = Budget::new(1);
    let lease = budget.reserve(1, ErrorStage::Read).unwrap();
    budget.used.store(0, Ordering::Release);
    drop(lease);
    assert_eq!(budget.used.load(Ordering::Acquire), 0);
    assert_refusal(
        budget.reserve(1, ErrorStage::Read),
        ErrorKind::RepositoryFenced,
        ErrorStage::Read,
    );
}

#[test]
fn rejected_model_cannot_keep_or_expand_the_retained_reservation() {
    let retained = Budget::new(RETAINED_BYTES);
    let wrong = retained.reserve(1, ErrorStage::Read).unwrap();
    assert_refusal(
        RetainedHistory::new(wrong, empty()),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::DatabaseValidate,
    );
    assert_eq!(retained.used.load(Ordering::Acquire), 0);
    let root = consistent_root();
    let mut model = empty_contract_model(profile(), root.anchor).unwrap();
    let sealed = SealedState::from_sealed_bytes(&vec![43; MAX_SEALED_STATE_BYTES]).unwrap();
    for number in 1..=33_u8 {
        let transaction = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::PutEncryptedContent(
                EncryptedContentRecord::new(
                    OpaqueStateHandle::from_opaque_bytes([number; 32]).unwrap(),
                    sealed.clone(),
                    sealed.clone(),
                ),
            )],
        )
        .unwrap();
        model.transact(transaction).unwrap();
    }
    assert!(model.clone_backing_bound_v1().unwrap() > RETAINED_BYTES);
    let lease = retained.reserve(RETAINED_BYTES, ErrorStage::Read).unwrap();
    assert_refusal(
        RetainedHistory::new(lease, HistoryMode::Structured(model)),
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::DatabaseValidate,
    );
    assert_eq!(retained.used.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_constructors_refuse_busy_work_before_native_io() {
    let work = working(ErrorStage::Commit).unwrap();
    let config = NativeRepositoryConfig::new(
        "/dev/null/closed",
        SecretStoreHandle::from_opaque_bytes([91; 32]).unwrap(),
        profile(),
    )
    .unwrap();
    assert_refusal(
        Backend::create(config.clone()).await,
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Configure,
    );
    assert_refusal(
        Backend::create_custodied(config.clone()).await,
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Configure,
    );
    assert_refusal(
        Backend::resume_creation(config.clone()).await,
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::Configure,
    );
    assert_refusal(
        Backend::open(config).await,
        ErrorKind::StorageCapacityExceeded,
        ErrorStage::DatabaseOpen,
    );
    assert_eq!(RETAINED.used.load(Ordering::Acquire), 0);
    drop(work);
}
