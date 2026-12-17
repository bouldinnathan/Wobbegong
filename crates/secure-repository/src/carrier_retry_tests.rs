//! Automatic scheduling metadata only; no native custody or dispatch grant.
use super::*;

fn reserve(model: &mut RepositoryContractModel, count: u32, revision: u64, now: u64) {
    let request = CarrierRetryReservationV1::new(operation(1), 1, count, revision, now).unwrap();
    let tx = transaction(
        model,
        vec![RepositoryMutation::ReserveCarrierRetryV1(request)],
    );
    let bytes = encode_transaction_v1(model.profile(), &tx).unwrap();
    let decoded = decode_transaction_v1(bytes.as_bytes(), model.profile()).unwrap();
    model.transact(decoded).unwrap();
}

#[test]
fn retry_reservation_survives_restart_without_creating_a_carrier_claim() {
    let mut model = ready(AttemptState::IntentPersisted);
    let sealed = model.exact_attempt(operation(1), 1).unwrap().clone();
    reserve(&mut model, 0, 0, 100);
    let mut restored = restart(&model);
    let r = restored.carrier_retry_v1(operation(1), 1).unwrap();
    assert_eq!(r.reservations(), 1);
    assert_eq!(r.next_due_ms(), 1100);
    assert!(restored.carrier_call(operation(1), 1).is_none());
    assert_eq!(
        restored.attempt_state(operation(1), 1),
        Some(AttemptState::IntentPersisted)
    );
    for (count, now) in [(0, 1100), (1, 99), (1, 1099)] {
        let request = CarrierRetryReservationV1::new(operation(1), 1, count, 0, now).unwrap();
        refuse(
            &mut restored,
            RepositoryMutation::ReserveCarrierRetryV1(request),
        );
    }
    reserve(&mut restored, 1, 0, 1100);
    assert_eq!(
        restored
            .carrier_retry_v1(operation(1), 1)
            .unwrap()
            .next_due_ms(),
        3100
    );
    assert_eq!(restored.exact_attempt(operation(1), 1), Some(&sealed));
    assert_eq!(restored.verified_device_ack_count(operation(1)), 0);
}

#[test]
fn retry_budget_is_finite_across_restarts_but_does_not_block_manual_reconciliation() {
    let mut model = ready(AttemptState::Ambiguous);
    let mut now = 100;
    for count in 0..MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1 {
        reserve(&mut model, count, 0, now);
        model = restart(&model);
        let record = model.carrier_retry_v1(operation(1), 1).unwrap();
        let delay = record.next_due_ms() - now;
        assert_eq!(delay, (1000_u64 << count.min(6)).min(60_000));
        now = record.next_due_ms();
    }
    assert!(CarrierRetryReservationV1::new(operation(1), 1, 32, 0, now).is_err());
    let claim = begin(&mut model, CarrierCallKind::Reconcile);
    complete(
        &mut model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    model = restart(&model);
    assert_eq!(
        model
            .carrier_retry_v1(operation(1), 1)
            .unwrap()
            .reservations(),
        32
    );
    assert_eq!(
        model.attempt_state(operation(1), 1),
        Some(AttemptState::Rejected)
    );
}

#[test]
fn retry_refuses_inflight_terminal_expired_stale_and_overflow_without_mutation() {
    let mut model = ready(AttemptState::IntentPersisted);
    for (revision, now) in [(2, 100), (0, 10_000), (0, u64::MAX)] {
        let request = CarrierRetryReservationV1::new(operation(1), 1, 0, revision, now).unwrap();
        refuse(
            &mut model,
            RepositoryMutation::ReserveCarrierRetryV1(request),
        );
    }
    let claim = begin(&mut model, CarrierCallKind::Submit);
    let request = CarrierRetryReservationV1::new(operation(1), 1, 0, 0, 100).unwrap();
    refuse(
        &mut model,
        RepositoryMutation::ReserveCarrierRetryV1(request),
    );
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
    let request = CarrierRetryReservationV1::new(operation(1), 1, 0, 2, 100).unwrap();
    assert_eq!(
        model.check_carrier_retry_v1(request).unwrap(),
        CarrierCallKind::Reconcile
    );
    reserve(&mut model, 0, 2, 100);
    let claim = begin(&mut model, CarrierCallKind::Reconcile);
    complete(
        &mut model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Expired),
    );
    let request = CarrierRetryReservationV1::new(operation(1), 1, 1, 4, 1100).unwrap();
    refuse(
        &mut model,
        RepositoryMutation::ReserveCarrierRetryV1(request),
    );
}

#[test]
fn retry_codec_rejects_truncation_duplicates_and_corrupt_timing() {
    let mut model = ready(AttemptState::IntentPersisted);
    reserve(&mut model, 0, 0, 100);
    let mut legacy = model.clone();
    legacy.carrier_retries.clear();
    let old = snapshot(&legacy);
    let bytes = snapshot(&model);
    assert_eq!(&bytes[..old.len()], old.as_slice());
    assert_eq!(bytes[old.len()], 14);
    for end in old.len() + 1..bytes.len() {
        assert!(decode_snapshot_v1(&bytes[..end], model.profile()).is_err());
    }
    let duplicate = [bytes.as_slice(), &bytes[old.len()..]].concat();
    assert!(decode_snapshot_v1(&duplicate, model.profile()).is_err());
    let mut changed = bytes.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(decode_snapshot_v1(&changed, model.profile()).is_err());
    model
        .carrier_retries
        .get_mut(&(operation(1), 1))
        .unwrap()
        .reservations = 0;
    assert!(encode_snapshot_v1(&model).is_err());
}

#[test]
fn retry_is_singleton_and_its_retained_tree_is_included_in_backing() {
    let mut model = ready(AttemptState::IntentPersisted);
    let request = CarrierRetryReservationV1::new(operation(1), 1, 0, 0, 100).unwrap();
    let mutation = RepositoryMutation::ReserveCarrierRetryV1(request);
    let tx = transaction(
        &model,
        vec![
            mutation.clone(),
            begin_mutation(1, 0, CarrierCallKind::Submit),
        ],
    );
    let before = snapshot(&model);
    let anchor = model.anchor();
    assert_eq!(
        model.transact(tx),
        Err(RepositoryError::InvalidCarrierJournal)
    );
    unchanged(&model, &before, anchor);
    let backing = model.clone_backing_bound_v1().unwrap();
    reserve(&mut model, 0, 0, 100);
    // Empty roots already charge a full node. Isolate this tree across its
    // first accounting boundary; synthetic copies here grant no model validity.
    assert_eq!(model.clone_backing_bound_v1().unwrap(), backing);
    let mut expanded = model.clone();
    let record = *model.carrier_retry_v1(operation(1), 1).unwrap();
    for byte in 2..=5 {
        expanded
            .carrier_retries
            .insert((operation(byte), 1), record);
    }
    let tree = crate::model_clone_backing::tree::<(DurableOperationId, u32), CarrierRetryRecordV1>;
    assert_eq!(
        expanded.clone_backing_bound_v1().unwrap() - backing,
        tree(5).unwrap() - tree(1).unwrap()
    );
    let due = model
        .carrier_retry_v1(operation(1), 1)
        .unwrap()
        .next_due_ms();
    let next = CarrierRetryReservationV1::new(operation(1), 1, 1, 0, due).unwrap();
    let tx = transaction(
        &model,
        vec![RepositoryMutation::ReserveCarrierRetryV1(next)],
    );
    assert_eq!(
        model
            .stage_transaction_with_clone_limit(tx, backing - 1)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        model
            .carrier_retry_v1(operation(1), 1)
            .unwrap()
            .reservations(),
        1
    );
}
