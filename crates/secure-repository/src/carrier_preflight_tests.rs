//! Read-only checks compared with real staging; synthetic state is no native permit.
use super::*;

fn check(
    model: &RepositoryContractModel,
    tx: &RepositoryTransaction,
    expected: Result<(), RepositoryError>,
) {
    let before = snapshot(model);
    let anchor = model.anchor();
    assert_eq!(model.check_carrier_transaction_v1(tx), expected);
    unchanged(model, &before, anchor);
    assert_eq!(model.stage_transaction(tx.clone()).map(|_| ()), expected);
    unchanged(model, &before, anchor);
}

fn completion_tx(
    model: &RepositoryContractModel,
    claim: CarrierCallClaim,
    outcome: CarrierCallOutcome,
) -> RepositoryTransaction {
    transaction(
        model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, outcome).unwrap(),
        )],
    )
}

#[test]
fn begin_state_matrix_preserves_admissibility_without_installing_a_claim() {
    for (state, allowed) in [
        (AttemptState::IntentPersisted, [true, true, true]),
        (AttemptState::Ambiguous, [false, false, true]),
        (
            AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
            [false, true, false],
        ),
        (
            AttemptState::CarrierStored(receipt(1, CarrierEvidence::Stored)),
            [false, true, false],
        ),
        (AttemptState::Cancelled, [false; 3]),
        (AttemptState::Rejected, [false; 3]),
        (AttemptState::Expired, [false; 3]),
    ] {
        let model = ready(state);
        for (kind, admitted) in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ]
        .into_iter()
        .zip(allowed)
        {
            check(
                &model,
                &transaction(&model, vec![begin_mutation(1, 0, kind)]),
                if admitted {
                    Ok(())
                } else {
                    Err(RepositoryError::InvalidCarrierJournal)
                },
            );
            assert!(model.carrier_call(operation(1), 1).is_none());
            assert_eq!(model.attempt_state(operation(1), 1), Some(state));
        }
    }
}

#[test]
fn validation_cannot_complete_or_reuse_an_original_claim() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    for outcome in [
        CarrierCallOutcome::Ambiguous,
        CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt(
            1,
            CarrierEvidence::Accepted,
        ))),
        CarrierCallOutcome::Definitive(Reconciliation::Stored(receipt(1, CarrierEvidence::Stored))),
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
        CarrierCallOutcome::Definitive(Reconciliation::Expired),
    ] {
        check(&model, &completion_tx(&model, claim, outcome), Ok(()));
        assert_eq!(
            model.carrier_call(operation(1), 1).unwrap().claim(),
            Some(claim)
        );
        assert_eq!(
            model.attempt_state(operation(1), 1),
            Some(AttemptState::Ambiguous)
        );
        assert_eq!(model.verified_device_ack_count(operation(1)), 0);
    }
    let old = completion_tx(&model, claim, CarrierCallOutcome::Ambiguous);
    model.transact(old.clone()).unwrap();
    check(&model, &old, Err(RepositoryError::StaleGeneration));
    check(
        &model,
        &completion_tx(&model, claim, CarrierCallOutcome::Ambiguous),
        Err(RepositoryError::InvalidCarrierJournal),
    );
}

#[test]
fn stale_anchor_priority_coupling_and_generation_overflow_match_staging() {
    let mut model = ready(AttemptState::IntentPersisted);
    let mut tx = transaction(&model, vec![begin_mutation(1, 0, CarrierCallKind::Submit)]);
    tx.expected_writer_epoch = WriterEpoch::from_opaque_bytes([8; 16]).unwrap();
    tx.expected_generation = StoreGeneration::new(99).unwrap();
    tx.expected_store_tip = AuthenticatedStoreTip::from_opaque_bytes([8; 32]).unwrap();
    check(&model, &tx, Err(RepositoryError::StaleWriterEpoch));
    tx.expected_writer_epoch = model.writer_epoch;
    check(&model, &tx, Err(RepositoryError::StaleGeneration));
    tx.expected_generation = model.generation;
    check(&model, &tx, Err(RepositoryError::ForkOrRollback));
    tx.expected_store_tip = model.store_tip;
    check(&model, &tx, Ok(()));
    model.generation = StoreGeneration::new(u64::MAX).unwrap();
    tx.expected_generation = model.generation;
    check(&model, &tx, Err(RepositoryError::GenerationExhausted));
    tx.mutations
        .push(begin_mutation(1, 0, CarrierCallKind::Submit));
    check(&model, &tx, Err(RepositoryError::InvalidCarrierJournal));
}

#[test]
fn only_single_carrier_effects_are_accepted_and_mixed_effects_remain_atomic() {
    let model = ready(AttemptState::IntentPersisted);
    let mutation = begin_mutation(1, 0, CarrierCallKind::Submit);
    for mutations in [
        vec![mutation.clone(), mutation.clone()],
        vec![
            mutation,
            RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 1,
                state: AttemptState::Ambiguous,
            },
        ],
    ] {
        check(
            &model,
            &transaction(&model, mutations),
            Err(RepositoryError::InvalidCarrierJournal),
        );
    }
    let mut unrelated = transaction(
        &model,
        vec![RepositoryMutation::SetAttemptState {
            operation_id: operation(1),
            sequence: 1,
            state: AttemptState::Ambiguous,
        }],
    );
    let before = snapshot(&model);
    assert_eq!(
        model.check_carrier_transaction_v1(&unrelated),
        Err(RepositoryError::InvalidCarrierJournal)
    );
    assert!(model.stage_transaction(unrelated.clone()).is_ok());
    unrelated.mutations.clear();
    assert_eq!(
        model.check_carrier_transaction_v1(&unrelated),
        Err(RepositoryError::InvalidCarrierJournal)
    );
    unchanged(&model, &before, model.anchor());
}

#[test]
fn cancellation_uncertainty_receipt_and_foreign_claim_fences_match_staging() {
    let mut model = ready(AttemptState::CarrierAccepted(receipt(
        1,
        CarrierEvidence::Accepted,
    )));
    let claim = begin(&mut model, CarrierCallKind::Cancel);
    for (result, admitted) in [
        (Reconciliation::Cancelled, true),
        (Reconciliation::CancellationTooLate, true),
        (
            Reconciliation::Irreversible(receipt(1, CarrierEvidence::Irreversible)),
            true,
        ),
        (
            Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted)),
            false,
        ),
        (Reconciliation::Rejected, false),
    ] {
        check(
            &model,
            &completion_tx(&model, claim, CarrierCallOutcome::Definitive(result)),
            if admitted {
                Ok(())
            } else {
                Err(RepositoryError::InvalidCarrierJournal)
            },
        );
    }
    let valid = completion_tx(&model, claim, CarrierCallOutcome::Ambiguous);
    for result in [
        Reconciliation::Unknown,
        Reconciliation::Pending,
        Reconciliation::Accepted(receipt(2, CarrierEvidence::Accepted)),
        Reconciliation::Stored(receipt(1, CarrierEvidence::Accepted)),
    ] {
        // Bypass the constructor privately to ensure application revalidates.
        let mut malformed = valid.clone();
        malformed.mutations = vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion {
                claim,
                outcome: CarrierCallOutcome::Definitive(result),
            },
        )];
        check(
            &model,
            &malformed,
            Err(RepositoryError::InvalidCarrierJournal),
        );
    }
    let mut fork = ready(AttemptState::IntentPersisted);
    fork.store_tip = AuthenticatedStoreTip::from_opaque_bytes([9; 32]).unwrap();
    let foreign = begin(&mut fork, CarrierCallKind::Cancel);
    check(
        &model,
        &completion_tx(&model, foreign, CarrierCallOutcome::Ambiguous),
        Err(RepositoryError::InvalidCarrierJournal),
    );
    model.transact(valid).unwrap();
    for kind in [CarrierCallKind::Submit, CarrierCallKind::Cancel] {
        check(
            &model,
            &transaction(&model, vec![begin_mutation(1, 2, kind)]),
            Err(RepositoryError::InvalidCarrierJournal),
        );
    }
    check(
        &model,
        &transaction(
            &model,
            vec![begin_mutation(1, 2, CarrierCallKind::Reconcile)],
        ),
        Ok(()),
    );
    assert_eq!(
        model.carrier_call(operation(1), 1).unwrap().phase(),
        CarrierCallPhase::Uncertain {
            cancellation_pending: true
        }
    );
}

#[test]
fn in_flight_other_sequence_and_revision_exhaustion_cannot_be_bypassed() {
    let mut model = ready(AttemptState::IntentPersisted);
    apply(
        &mut model,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
    );
    let claim = begin(&mut model, CarrierCallKind::Submit);
    for sequence in [1, 2] {
        for kind in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            check(
                &model,
                &transaction(&model, vec![begin_mutation(sequence, 0, kind)]),
                Err(RepositoryError::InvalidCarrierJournal),
            );
        }
    }
    let mut tx = completion_tx(&model, claim, CarrierCallOutcome::Ambiguous);
    let mut exhausted = claim;
    exhausted.revision = u64::MAX;
    tx.mutations = vec![RepositoryMutation::CompleteCarrierCall(
        CarrierCallCompletion {
            claim: exhausted,
            outcome: CarrierCallOutcome::Ambiguous,
        },
    )];
    check(&model, &tx, Err(RepositoryError::InvalidCarrierJournal));
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
    tx = transaction(
        &model,
        vec![begin_mutation(1, 2, CarrierCallKind::Reconcile)],
    );
    tx.mutations = vec![RepositoryMutation::BeginCarrierCall(CarrierCallBegin {
        operation_id: operation(1),
        sequence: 1,
        expected_revision: u64::MAX - 1,
        kind: CarrierCallKind::Reconcile,
    })];
    check(&model, &tx, Err(RepositoryError::InvalidCarrierJournal));
}

#[test]
fn ambiguous_completion_preserves_original_no_attempt_lookup_semantics() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    // Deliberately corrupt private synthetic state; never a native input path.
    model.attempts.remove(&(operation(1), 1));
    let tx = completion_tx(&model, claim, CarrierCallOutcome::Ambiguous);
    assert_eq!(model.check_carrier_transaction_v1(&tx), Ok(()));
    let (candidate, _) = model.stage_transaction(tx).unwrap();
    assert_eq!(
        candidate.carrier_call(operation(1), 1).unwrap().phase(),
        CarrierCallPhase::Uncertain {
            cancellation_pending: false
        }
    );
    let tx = completion_tx(
        &model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    assert_eq!(
        model.check_carrier_transaction_v1(&tx),
        Err(RepositoryError::InvalidCarrierJournal)
    );
    assert_eq!(
        model.stage_transaction(tx).err(),
        Some(RepositoryError::InvalidCarrierJournal)
    );
}

#[test]
fn full_journal_rejects_new_record_but_allows_existing_claim_completion() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    let record = *model.carrier_call(operation(1), 1).unwrap();
    model.carrier_calls.clear();
    // Private capacity fixture isolates the guard without inventing native authority.
    for index in 0..MAX_CARRIER_CALL_RECORDS {
        let mut bytes = [19; 32];
        bytes[..8].copy_from_slice(&u64::try_from(index).unwrap().to_le_bytes());
        let op = DurableOperationId::from_opaque_bytes(bytes).unwrap();
        model.carrier_calls.insert(
            (op, 1),
            CarrierCallRecord {
                operation_id: op,
                phase: CarrierCallPhase::Resolved,
                ..record
            },
        );
    }
    model.attempts.get_mut(&(operation(1), 1)).unwrap().state = AttemptState::IntentPersisted;
    let tx = transaction(&model, vec![begin_mutation(1, 0, CarrierCallKind::Submit)]);
    assert_eq!(
        model.check_carrier_transaction_v1(&tx),
        Err(RepositoryError::InvalidCarrierJournal)
    );
    assert_eq!(
        model.stage_transaction(tx).err(),
        Some(RepositoryError::InvalidCarrierJournal)
    );
    model.carrier_calls.pop_first();
    model.carrier_calls.insert((operation(1), 1), record);
    let tx = completion_tx(&model, claim, CarrierCallOutcome::Ambiguous);
    assert_eq!(model.check_carrier_transaction_v1(&tx), Ok(()));
    let (candidate, _) = model.stage_transaction(tx).unwrap();
    assert_eq!(candidate.carrier_calls.len(), MAX_CARRIER_CALL_RECORDS);
    assert_eq!(
        model.carrier_call(operation(1), 1).unwrap().claim(),
        Some(claim)
    );
    reconcile_existing_at_capacity(candidate, &model);
}

fn reconcile_existing_at_capacity(
    mut model: RepositoryContractModel,
    before: &RepositoryContractModel,
) {
    let sealed = model.exact_attempt(operation(1), 1).unwrap().clone();
    let revision = model.carrier_call(operation(1), 1).unwrap().revision();
    for kind in [CarrierCallKind::Submit, CarrierCallKind::Cancel] {
        let tx = transaction(&model, vec![begin_mutation(1, revision, kind)]);
        assert_eq!(
            model.check_carrier_transaction_v1(&tx),
            Err(RepositoryError::InvalidCarrierJournal)
        );
        assert_eq!(
            model.stage_transaction(tx).err(),
            Some(RepositoryError::InvalidCarrierJournal)
        );
    }
    let tx = transaction(
        &model,
        vec![begin_mutation(1, revision, CarrierCallKind::Reconcile)],
    );
    assert_eq!(model.check_carrier_transaction_v1(&tx), Ok(()));
    model.transact(tx).unwrap();
    assert_eq!(model.carrier_calls.len(), MAX_CARRIER_CALL_RECORDS);
    let claim = model
        .carrier_call(operation(1), 1)
        .unwrap()
        .claim()
        .unwrap();
    let accepted = receipt(1, CarrierEvidence::Accepted);
    let tx = completion_tx(
        &model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Accepted(accepted)),
    );
    assert_eq!(model.check_carrier_transaction_v1(&tx), Ok(()));
    model.transact(tx).unwrap();
    assert_eq!(model.carrier_calls.len(), MAX_CARRIER_CALL_RECORDS);
    assert_eq!(model.exact_attempt(operation(1), 1), Some(&sealed));
    assert_eq!(
        model.attempt_state(operation(1), 1),
        Some(AttemptState::CarrierAccepted(accepted))
    );
    assert_eq!(
        model.carrier_call(operation(1), 1).unwrap().phase(),
        CarrierCallPhase::Resolved
    );
    assert_eq!(model.verified_device_ack_count(operation(1)), 0);
    for (key, record) in &before.carrier_calls {
        if *key != (operation(1), 1) {
            assert_eq!(model.carrier_calls.get(key), Some(record));
        }
    }
}

#[test]
fn repositories_larger_than_endpoint_workspace_still_pass_preflight() {
    let mut model = ready(AttemptState::IntentPersisted);
    for byte in 1..=33 {
        model.reassembly.insert(
            OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap(),
            SealedState::from_sealed_bytes(&vec![17; MAX_SEALED_STATE_BYTES]).unwrap(),
        );
    }
    let backing = model.clone_backing_bound_v1().unwrap();
    assert!(backing > 32 * 1024 * 1024 && backing < 64 * 1024 * 1024);
    let tx = transaction(&model, vec![begin_mutation(1, 0, CarrierCallKind::Submit)]);
    assert_eq!(model.check_carrier_transaction_v1(&tx), Ok(()));
    let (candidate, _) = model
        .stage_transaction_with_clone_limit(tx, 64 * 1024 * 1024)
        .unwrap();
    assert!(model.carrier_call(operation(1), 1).is_none());
    assert!(
        candidate
            .carrier_call(operation(1), 1)
            .unwrap()
            .claim()
            .is_some()
    );
    assert_eq!(model.reassembly, candidate.reassembly);
}
