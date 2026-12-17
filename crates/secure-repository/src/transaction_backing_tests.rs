use super::*;
use crate::{
    CarrierCallBegin, CarrierCallClaim, CarrierCallCompletion, CarrierCallKind, CarrierCallOutcome,
    ContactConfirmationApplyV1, ContactConfirmationBindingV1, ContactConfirmationClaimV1,
    ContactConfirmationIntentV1, ContractCommit, FileExportIntentV1, FileExportSourceV1,
    ReceivedDeviceAckBatch, RepositoryContractModel, SentEventAckContext, StoredRouteRecordV1,
};
use std::mem::size_of;

const INPUT_LIMIT: usize = 16 * 1024 * 1024;

fn transaction(mutations: Vec<RepositoryMutation>) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(profile(), anchor(), mutations).unwrap()
}

fn reserved_sealed(value: &SealedState, capacity: usize) -> SealedState {
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(value.as_bytes());
    SealedState::from_owned_sealed_bytes(bytes).unwrap()
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the supplemental codec variants in one fixture."
)]
pub(super) fn all_input_mutations() -> Vec<RepositoryMutation> {
    let nonce = |byte| StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap();
    let ratchet =
        || RatchetAdvance::new_coupled(handle(151), 1, 2, sealed(152), nonce(153), None).unwrap();
    let send = submission(154, 155);
    let call = CarrierCallClaim {
        operation_id: operation(154),
        sequence: 1,
        revision: 1,
        anchor: anchor(),
    };
    let contact = ContactConfirmationClaimV1 {
        operation: handle(156),
        begin: ContractCommit {
            generation: anchor().generation(),
            anchor: anchor(),
        },
    };
    let route = StoredRouteRecordV1::new(
        handle(157),
        handle(158),
        handle(159),
        handle(160),
        1,
        handle(161),
        SealedState::from_sealed_bytes(&[162; 32]).unwrap(),
        nonce(163),
    )
    .unwrap();
    let mut mutations = all_mutations();
    mutations.extend([
        RepositoryMutation::CommitIncomingAckQueue(Box::new(
            IncomingAckQueueBatch::new(
                handle(164),
                nonce(165),
                ratchet(),
                OutboxIntent::new(send.clone(), 0),
                DeliveryAttempt::new(
                    operation(154),
                    1,
                    AttemptNonce::from_opaque_bytes([166; 12]).unwrap(),
                    send,
                )
                .unwrap(),
                sealed(167),
                nonce(168),
            )
            .unwrap(),
        )),
        RepositoryMutation::RecordSentEventAckContext(
            SentEventAckContext::new(handle(169), nonce(170), sealed(171)).unwrap(),
        ),
        RepositoryMutation::CommitReceivedDeviceAck(Box::new(
            ReceivedDeviceAckBatch::new(
                handle(172),
                [173; 32],
                handle(174),
                operation(154),
                OpaqueAckClaim::from_opaque_bytes([175; 32]).unwrap(),
                ratchet(),
                sealed(176),
                nonce(177),
            )
            .unwrap(),
        )),
        RepositoryMutation::BeginCarrierCall(CarrierCallBegin {
            operation_id: operation(154),
            sequence: 1,
            expected_revision: 0,
            kind: CarrierCallKind::Submit,
        }),
        RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(call, CarrierCallOutcome::Ambiguous).unwrap(),
        ),
        RepositoryMutation::RecordFileExportIntent(Box::new(
            FileExportIntentV1::new(
                operation(154),
                FileExportSourceV1::Dm(handle(178)),
                handle(179),
                sealed(180),
                [181; 64],
            )
            .unwrap(),
        )),
        RepositoryMutation::BeginContactConfirmation(Box::new(
            ContactConfirmationIntentV1::new(
                handle(156),
                ContactConfirmationBindingV1::new(
                    handle(182),
                    handle(183),
                    handle(184),
                    handle(185),
                    None,
                    handle(186),
                )
                .unwrap(),
                sealed(187),
                nonce(188),
            )
            .unwrap(),
        )),
        RepositoryMutation::ApplyContactConfirmation(Box::new(ContactConfirmationApplyV1 {
            claim: contact,
            history: None,
        })),
        RepositoryMutation::AbandonContactConfirmation(contact),
        RepositoryMutation::AdvanceStoredRouteV1 {
            expected_epoch: 0,
            record: Box::new(route.clone()),
        },
        RepositoryMutation::PublishStoredRouteV1 {
            expected_epoch: 0,
            record: Box::new(route),
            prekey_claim: Some(handle(189)),
        },
    ]);
    mutations
}

#[test]
fn all_current_mutation_families_fit_and_keep_their_exact_encoding() {
    let mutations = all_input_mutations();
    let tags = mutations
        .iter()
        .map(|mutation| encode_mutation(mutation).unwrap().0)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(tags, (0..=41).collect());
    for mutation in mutations {
        let tx = transaction(vec![mutation]);
        let before = encode_transaction_v1(profile(), &tx).unwrap();
        let bound = tx.backing_bound_v1().unwrap();
        assert!(bound >= size_of::<RepositoryTransaction>() + size_of::<RepositoryMutation>());
        assert!(bound < INPUT_LIMIT);
        tx.check_backing_limit_v1(bound).unwrap();
        assert_eq!(
            tx.check_backing_limit_v1(bound - 1),
            Err(RepositoryError::CapacityExceeded)
        );
        assert_eq!(encode_transaction_v1(profile(), &tx).unwrap(), before);
    }
}

#[test]
fn mutation_vector_capacity_cannot_hide_behind_one_small_mutation() {
    let mut mutations = Vec::with_capacity(INPUT_LIMIT / size_of::<RepositoryMutation>() + 1);
    mutations.push(RepositoryMutation::ConsumePrekey(handle(11)));
    let tx = transaction(mutations);
    let before = encode_transaction_v1(profile(), &tx).unwrap();
    assert!(before.len() < 1024);
    assert!(tx.backing_bound_v1().unwrap() > INPUT_LIMIT);
    assert_eq!(
        tx.check_backing_limit_v1(INPUT_LIMIT),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(encode_transaction_v1(profile(), &tx).unwrap(), before);
    // Cloning compacts this vector; the original input still owns its capacity.
    tx.clone().check_backing_limit_v1(INPUT_LIMIT).unwrap();
    assert_eq!(
        tx.check_backing_limit_v1(INPUT_LIMIT),
        Err(RepositoryError::CapacityExceeded)
    );
}

#[test]
fn separate_small_payloads_refuse_combined_retained_input_capacity() {
    let tx = transaction(
        (1..=17)
            .map(|index| RepositoryMutation::PutReassembly {
                handle: handle(index),
                sealed_state: reserved_sealed(&sealed(23), MAX_SEALED_STATE_BYTES),
            })
            .collect(),
    );
    let before = encode_transaction_v1(profile(), &tx).unwrap();
    assert!(before.len() < 4096);
    assert!(tx.backing_bound_v1().unwrap() >= 17 * MAX_SEALED_STATE_BYTES);
    assert_eq!(
        tx.check_backing_limit_v1(INPUT_LIMIT),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(encode_transaction_v1(profile(), &tx).unwrap(), before);
}

#[test]
fn compact_maximum_encoded_transaction_remains_within_input_ceiling() {
    let last =
        MAX_ENCODED_TRANSACTION_BYTES - HEADER_BYTES - 4 - 8 * 41 - 7 * MAX_SEALED_STATE_BYTES;
    let tx = transaction(
        (0..8)
            .map(|index| RepositoryMutation::PutReassembly {
                handle: handle(index + 1),
                sealed_state: SealedState::from_owned_sealed_bytes(vec![
                    37;
                    if index < 7 {
                        MAX_SEALED_STATE_BYTES
                    } else {
                        last
                    }
                ])
                .unwrap(),
            })
            .collect(),
    );
    assert_eq!(
        validate_transaction_v1(profile(), &tx).unwrap(),
        MAX_ENCODED_TRANSACTION_BYTES
    );
    assert!(tx.backing_bound_v1().unwrap() > MAX_ENCODED_TRANSACTION_BYTES);
    tx.check_backing_limit_v1(INPUT_LIMIT).unwrap();
}

#[test]
fn recovery_vectors_include_empty_spare_capacity_and_nested_payloads() {
    let mutation = all_mutations()
        .into_iter()
        .find(|value| matches!(value, RepositoryMutation::CommitRecoveryImportHistory(_)))
        .unwrap();
    let tx = transaction(vec![mutation]);
    let before = encode_transaction_v1(profile(), &tx).unwrap();
    let small = tx.backing_bound_v1().unwrap();
    let mut large = tx.clone();
    let RepositoryMutation::CommitRecoveryImportHistory(install) = &mut large.mutations[0] else {
        panic!()
    };
    assert_eq!(install.batch.tombstones.len(), 0);
    install.batch.tombstones = Vec::with_capacity(4096);
    install.batch.live_content[0].sealed_content = reserved_sealed(
        &install.batch.live_content[0].sealed_content,
        MAX_SEALED_STATE_BYTES,
    );
    assert!(large.backing_bound_v1().unwrap() - small >= MAX_SEALED_STATE_BYTES);
    assert_eq!(encode_transaction_v1(profile(), &large).unwrap(), before);
    assert_eq!(
        large.check_backing_limit_v1(small),
        Err(RepositoryError::CapacityExceeded)
    );
}

#[test]
fn recovery_cached_encoded_length_never_supplies_backing_authority() {
    let mutation = all_mutations()
        .into_iter()
        .find(|value| matches!(value, RepositoryMutation::CommitRecoveryImportHistory(_)))
        .unwrap();
    let mut tx = transaction(vec![mutation]);
    let before = tx.backing_bound_v1().unwrap();
    let RepositoryMutation::CommitRecoveryImportHistory(install) = &mut tx.mutations[0] else {
        panic!()
    };
    install.batch.encoded_len = 0;
    assert_eq!(tx.backing_bound_v1().unwrap(), before);
    let RepositoryMutation::CommitRecoveryImportHistory(install) = &mut tx.mutations[0] else {
        panic!()
    };
    install.batch.encoded_len = usize::MAX;
    assert_eq!(tx.backing_bound_v1().unwrap(), before);
}

#[test]
fn incoming_optional_account_and_box_backing_are_included() {
    let tx = transaction(vec![RepositoryMutation::CommitIncoming(Box::new(
        incoming_batch(false),
    ))]);
    let small = tx.backing_bound_v1().unwrap();
    let mut first = incoming_batch(true);
    let record = &mut first.account.as_mut().unwrap().record;
    record.sealed_state = reserved_sealed(&record.sealed_state, MAX_LOCAL_OLM_ACCOUNT_BYTES);
    let larger = transaction(vec![RepositoryMutation::CommitIncoming(Box::new(first))]);
    assert!(larger.backing_bound_v1().unwrap() - small >= MAX_LOCAL_OLM_ACCOUNT_BYTES);
    assert_eq!(
        larger.check_backing_limit_v1(small),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(tx.backing_bound_v1().unwrap(), small);
}

#[test]
fn input_budget_does_not_replace_canonical_or_live_anchor_validation() {
    let mut tx = transaction(vec![RepositoryMutation::ConsumePrekey(handle(12))]);
    tx.new_store_tip = AuthenticatedStoreTip::from_opaque_bytes([77; 32]).unwrap();
    tx.check_backing_limit_v1(INPUT_LIMIT).unwrap();
    assert_eq!(
        validate_transaction_v1(profile(), &tx),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    let valid = transaction(vec![RepositoryMutation::ConsumePrekey(handle(13))]);
    valid.check_backing_limit_v1(INPUT_LIMIT).unwrap();
    let model = RepositoryContractModel::new(
        profile(),
        StoreGeneration::new(999).unwrap(),
        anchor().writer_epoch(),
        anchor().tip(),
    );
    assert_eq!(
        model.stage_transaction(valid).err(),
        Some(RepositoryError::StaleGeneration)
    );
}
