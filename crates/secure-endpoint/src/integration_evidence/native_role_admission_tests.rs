use super::*;
use std::sync::{Arc, Barrier};

#[test]
fn borrowed_restoration_refuses_foreign_work_and_wrong_reservation_kind() {
    let foreign = Budget::new(WORKING_BYTES);
    let same_size = foreign.reserve(WORKING_BYTES).unwrap();
    assert!(same_size.check_working().is_ok());
    assert!(retained_under_work(&same_size).is_err());
    assert_eq!(foreign.used.load(Ordering::Acquire), WORKING_BYTES);
    drop(same_size);
    let wrong_kind = foreign.reserve(RETAINED_BYTES).unwrap();
    assert!(retained_under_work(&wrong_kind).is_err());
    drop(wrong_kind);
    assert_eq!(foreign.used.load(Ordering::Acquire), 0);
}

#[test]
fn exact_zero_overflow_and_release() {
    let budget = Budget::new(17);
    assert!(budget.reserve(0).is_err());
    assert!(budget.reserve(18).is_err());
    let held = budget.reserve(17).unwrap();
    assert!(budget.reserve(1).is_err());
    assert!(budget.reserve(usize::MAX).is_err());
    assert_eq!(budget.used.load(Ordering::Acquire), 17);
    drop(held);
    assert_eq!(budget.used.load(Ordering::Acquire), 0);
    assert!(budget.reserve(17).is_ok());
}

#[test]
fn failed_second_acquisition_retires_only_its_work() {
    let retained = Budget::new(RETAINED_BYTES);
    let working = Budget::new(WORKING_BYTES);
    let old = retained.reserve(RETAINED_BYTES).unwrap();
    assert!(opening_on(&retained, &working).is_err());
    assert_eq!(working.used.load(Ordering::Acquire), 0);
    assert_eq!(retained.used.load(Ordering::Acquire), RETAINED_BYTES);
    drop(old);
    let first = opening_on(&retained, &working).unwrap();
    assert!(opening_on(&retained, &working).is_err());
    drop(first);
    assert!(opening_on(&retained, &working).is_ok());
}

#[test]
fn eight_retained_histories_and_one_restore_are_independent() {
    let retained = Budget::new(RETAINED_SLOTS * RETAINED_BYTES);
    let working = Budget::new(WORKING_BYTES);
    let mut live = Vec::new();
    for _ in 0..RETAINED_SLOTS {
        let opening = opening_on(&retained, &working).unwrap();
        live.push(opening.retained);
    }
    assert!(opening_on(&retained, &working).is_err());
    assert_eq!(working.used.load(Ordering::Acquire), 0);
    assert_eq!(
        retained.used.load(Ordering::Acquire),
        RETAINED_SLOTS * RETAINED_BYTES
    );
    drop(live.pop());
    let next = opening_on(&retained, &working).unwrap();
    drop(live);
    assert_eq!(retained.used.load(Ordering::Acquire), RETAINED_BYTES);
    drop(next);
    assert_eq!(retained.used.load(Ordering::Acquire), 0);
}

#[test]
fn concurrent_work_contenders_cannot_overbook() {
    let budget = Arc::new(Budget::new(WORKING_BYTES));
    let entered = Arc::new(Barrier::new(17));
    let release = Arc::new(Barrier::new(17));
    let mut workers = Vec::new();
    for _ in 0..16 {
        let (budget, entered, release) = (budget.clone(), entered.clone(), release.clone());
        workers.push(std::thread::spawn(move || {
            let held = budget.reserve(WORKING_BYTES);
            entered.wait();
            release.wait();
            held.is_ok()
        }));
    }
    entered.wait();
    assert_eq!(budget.used.load(Ordering::Acquire), WORKING_BYTES);
    release.wait();
    let accepted = workers
        .into_iter()
        .map(|w| usize::from(w.join().unwrap()))
        .sum::<usize>();
    assert_eq!(accepted, 1);
    assert_eq!(budget.used.load(Ordering::Acquire), 0);
}

#[test]
fn accounting_loss_and_process_change_stay_fenced() {
    let budget = Budget::new(17);
    let held = budget.reserve(17).unwrap();
    budget.used.store(0, Ordering::Release);
    drop(held);
    assert!(budget.poisoned.load(Ordering::Acquire));
    assert!(budget.reserve(1).is_err());
    let other = Budget::new(17);
    let held = other.reserve(17).unwrap();
    other
        .process
        .store(std::process::id().wrapping_add(1), Ordering::Release);
    assert!(other.reserve(1).is_err());
    drop(held);
    assert_eq!(other.used.load(Ordering::Acquire), 17);
    assert!(other.poisoned.load(Ordering::Acquire));
}

#[test]
fn history_move_and_public_copy_cannot_duplicate_or_release_lease() {
    use crate::integration_evidence::device_bound_history::open_identity_history_record_v2;
    use crate::integration_evidence::tests::{repository, storage_keys};
    use crate::integration_evidence::{
        initialize_first_device_v1, restored_roles::RestoredHistory,
    };
    let budget: &'static Budget = Box::leak(Box::new(Budget::new(2 * RETAINED_BYTES)));
    let mut model = repository();
    let expected = model.anchor();
    initialize_first_device_v1(&mut model, expected, &storage_keys()).unwrap();
    let mut history =
        RestoredHistory::new(open_identity_history_record_v2(&model, &storage_keys()).unwrap());
    history
        .retain(budget.reserve(RETAINED_BYTES).unwrap())
        .unwrap();
    assert!(
        history
            .retain(budget.reserve(RETAINED_BYTES).unwrap())
            .is_err()
    );
    let copied = history.clone();
    let moved = history;
    assert_eq!(budget.used.load(Ordering::Acquire), RETAINED_BYTES);
    assert_eq!(copied.as_bytes(), moved.as_bytes());
    drop(moved);
    assert_eq!(budget.used.load(Ordering::Acquire), 0);
    assert_eq!(copied.current_manifest().manifest().generation(), 1);
}
