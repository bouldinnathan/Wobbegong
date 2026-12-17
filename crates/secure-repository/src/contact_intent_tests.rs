//! Synthetic sealed model/codec evidence. No human approval or native authority.
use super::transaction_codec::{Decoder, Encoder};
use super::*;

fn handle(value: u32) -> OpaqueStateHandle {
    let mut bytes = [71; 32];
    bytes[..4].copy_from_slice(&value.to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}
fn nonce(value: u32) -> StateAeadNonce {
    let mut bytes = [72; 12];
    bytes[..4].copy_from_slice(&value.to_be_bytes());
    StateAeadNonce::from_opaque_bytes(bytes).unwrap()
}
fn sealed() -> SealedState {
    SealedState::from_sealed_bytes(&[73; 64]).unwrap()
}
fn empty() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([74; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([75; 32]).unwrap(),
    )
}
fn tx(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap()
}
fn apply(model: &mut RepositoryContractModel, mutation: RepositoryMutation) -> ContractCommit {
    model.transact(tx(model, vec![mutation])).unwrap()
}
fn snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(model).unwrap().as_bytes().to_vec()
}
fn reopen(model: &RepositoryContractModel) -> RepositoryContractModel {
    decode_snapshot_v1(&snapshot(model), model.profile()).unwrap()
}
fn installed() -> RepositoryContractModel {
    let mut model = empty();
    let identity = IdentityStateRecord::new(
        handle(1),
        handle(2),
        1,
        handle(3),
        None,
        sealed(),
        sealed(),
        nonce(1),
        nonce(2),
    )
    .unwrap();
    let history =
        IdentityHistoryStateRecord::new(handle(1), 1, handle(3), handle(4), sealed(), nonce(3))
            .unwrap();
    let mutations = vec![
        RepositoryMutation::ClaimStateAeadNonce(nonce(1)),
        RepositoryMutation::ClaimStateAeadNonce(nonce(2)),
        RepositoryMutation::ClaimStateAeadNonce(nonce(3)),
        RepositoryMutation::InitializeIdentityWithHistory { identity, history },
    ];
    model.transact(tx(&model, mutations)).unwrap();
    model
}
fn intent(
    operation: u32,
    peer: u32,
    expected: Option<OpaqueStateHandle>,
    candidate: u32,
) -> ContactConfirmationIntentV1 {
    ContactConfirmationIntentV1::new(
        handle(operation),
        ContactConfirmationBindingV1::new(
            handle(1),
            handle(4),
            handle(peer),
            handle(candidate),
            expected,
            handle(operation + 10000),
        )
        .unwrap(),
        sealed(),
        nonce(operation),
    )
    .unwrap()
}
fn begin(
    model: &mut RepositoryContractModel,
    intent: ContactConfirmationIntentV1,
) -> ContactConfirmationClaimV1 {
    let operation = intent.operation();
    let begin = apply(
        model,
        RepositoryMutation::BeginContactConfirmation(Box::new(intent)),
    );
    ContactConfirmationClaimV1::new(operation, begin)
}
fn begin_with_invite(
    model: &mut RepositoryContractModel,
    intent: ContactConfirmationIntentV1,
    invite_commitment: OpaqueStateHandle,
) -> ContactConfirmationClaimV1 {
    let operation = intent.operation();
    let begin = apply(
        model,
        RepositoryMutation::BeginContactConfirmationWithInvite {
            intent: Box::new(intent),
            invite_commitment,
        },
    );
    ContactConfirmationClaimV1::new(operation, begin)
}
fn pin(peer: u32, generation: u64, candidate: u32, state_nonce: u32) -> PinnedContactHistoryRecord {
    PinnedContactHistoryRecord::new(
        handle(peer),
        generation,
        handle(candidate + 100),
        handle(candidate),
        sealed(),
        nonce(state_nonce),
    )
    .unwrap()
}
fn pin_mutation(
    claim: ContactConfirmationClaimV1,
    history: Option<PinnedContactHistoryRecord>,
) -> RepositoryMutation {
    RepositoryMutation::ApplyContactConfirmation(Box::new(ContactConfirmationApplyV1::new(
        claim, history,
    )))
}
fn refused(model: &mut RepositoryContractModel, mutations: Vec<RepositoryMutation>) {
    let before = snapshot(model);
    assert!(model.transact(tx(model, mutations)).is_err());
    assert_eq!(snapshot(model), before);
}

#[test]
fn contact_intent_survives_reopen_and_applies_pin_and_result_atomically_once() {
    let mut model = installed();
    let exact = intent(10, 20, None, 30);
    let claim = begin(&mut model, exact.clone());
    assert!(model.pinned_contact_history(handle(20)).is_none());
    model = reopen(&model);
    let record = model.contact_confirmation(handle(10)).unwrap();
    assert_eq!(record.intent(), &exact);
    assert_eq!(record.claim(), claim);
    assert_eq!(record.phase(), ContactConfirmationPhaseV1::Prepared);
    assert_eq!(record.result_commit(), None);
    let history = pin(20, 1, 30, 40);
    let commit = apply(&mut model, pin_mutation(claim, Some(history.clone())));
    model = reopen(&model);
    assert_eq!(model.pinned_contact_history(handle(20)), Some(&history));
    assert!(model.has_state_aead_nonce(nonce(40)));
    let record = model.contact_confirmation(handle(10)).unwrap();
    assert_eq!(record.phase(), ContactConfirmationPhaseV1::Applied);
    assert_eq!(record.result_commit(), Some(commit));
    assert_eq!(record.claim(), claim);
    for mutation in [
        pin_mutation(claim, Some(history)),
        pin_mutation(claim, None),
        RepositoryMutation::AbandonContactConfirmation(claim),
        RepositoryMutation::BeginContactConfirmation(Box::new(exact)),
    ] {
        refused(&mut model, vec![mutation]);
    }
}

#[test]
fn exact_existing_pin_gets_a_new_reconciliation_record_not_a_historical_pin_commit() {
    let mut model = installed();
    let first = begin(&mut model, intent(10, 20, None, 30));
    let installed = apply(&mut model, pin_mutation(first, Some(pin(20, 1, 30, 40))));
    let original = model.pinned_contact_history(handle(20)).unwrap().clone();
    let second = begin(&mut model, intent(11, 20, Some(handle(30)), 30));
    refused(
        &mut model,
        vec![pin_mutation(second, Some(pin(20, 2, 30, 41)))],
    );
    let checked = apply(&mut model, pin_mutation(second, None));
    assert_ne!(installed, checked);
    assert_eq!(model.pinned_contact_history(handle(20)), Some(&original));
    assert_eq!(
        model.contact_confirmation(handle(11)).unwrap().phase(),
        ContactConfirmationPhaseV1::AlreadyApplied
    );
    assert_eq!(
        model
            .contact_confirmation(handle(11))
            .unwrap()
            .result_commit(),
        Some(checked)
    );
    assert_eq!(snapshot(&reopen(&model)), snapshot(&model));
}

#[test]
fn prepared_intent_blocks_legacy_overwrite_and_other_intent_for_that_peer_only() {
    let mut model = installed();
    let first = begin(&mut model, intent(10, 20, None, 30));
    refused(
        &mut model,
        vec![RepositoryMutation::BeginContactConfirmation(Box::new(
            intent(11, 20, None, 31),
        ))],
    );
    refused(
        &mut model,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(40)),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest: None,
                record: pin(20, 1, 31, 40),
            },
        ],
    );
    assert!(!model.has_state_aead_nonce(nonce(40)));
    let other = begin(&mut model, intent(12, 21, None, 31));
    apply(&mut model, pin_mutation(other, Some(pin(21, 1, 31, 41))));
    apply(&mut model, pin_mutation(first, Some(pin(20, 1, 30, 40))));
    let update = begin(&mut model, intent(13, 20, Some(handle(30)), 32));
    let updated = pin(20, 2, 32, 42);
    apply(&mut model, pin_mutation(update, Some(updated.clone())));
    assert_eq!(model.pinned_contact_history(handle(20)), Some(&updated));
    assert_eq!(model.contact_confirmations().count(), 3);
    assert_eq!(snapshot(&reopen(&model)), snapshot(&model));
}

#[test]
fn abandonment_never_releases_old_operation_or_context_for_replay() {
    let mut model = installed();
    let exact = intent(10, 20, None, 30);
    let claim = begin(&mut model, exact.clone());
    let commit = apply(
        &mut model,
        RepositoryMutation::AbandonContactConfirmation(claim),
    );
    model = reopen(&model);
    let record = model.contact_confirmation(handle(10)).unwrap();
    assert_eq!(record.phase(), ContactConfirmationPhaseV1::Abandoned);
    assert_eq!(record.result_commit(), Some(commit));
    assert!(model.pinned_contact_history(handle(20)).is_none());
    let mut replay = intent(11, 20, None, 30);
    replay.binding.context = exact.binding.context;
    for mutation in [
        pin_mutation(claim, Some(pin(20, 1, 30, 40))),
        RepositoryMutation::AbandonContactConfirmation(claim),
        RepositoryMutation::BeginContactConfirmation(Box::new(exact)),
        RepositoryMutation::BeginContactConfirmation(Box::new(replay)),
    ] {
        refused(&mut model, vec![mutation]);
    }
    let fresh = begin(&mut model, intent(12, 20, None, 30));
    apply(&mut model, pin_mutation(fresh, Some(pin(20, 1, 30, 40))));
}

#[test]
fn wrong_claim_target_digest_generation_nonce_and_stale_store_refuse_atomically() {
    let mut model = installed();
    let claim = begin(&mut model, intent(10, 20, None, 30));
    let stale = tx(&model, vec![pin_mutation(claim, Some(pin(20, 1, 30, 40)))]);
    let other = begin(&mut model, intent(11, 21, None, 31));
    assert!(model.transact(stale).is_err());
    for mutation in [
        pin_mutation(
            ContactConfirmationClaimV1::new(handle(10), other.begin_commit()),
            Some(pin(20, 1, 30, 40)),
        ),
        pin_mutation(
            ContactConfirmationClaimV1::new(handle(99), claim.begin_commit()),
            Some(pin(20, 1, 30, 40)),
        ),
        pin_mutation(claim, None),
        pin_mutation(claim, Some(pin(21, 1, 30, 40))),
        pin_mutation(claim, Some(pin(20, 1, 31, 40))),
        pin_mutation(claim, Some(pin(20, 1, 30, 10))),
        pin_mutation(claim, Some(pin(20, 1, 30, 1))),
    ] {
        refused(&mut model, vec![mutation]);
    }
    assert!(!model.has_state_aead_nonce(nonce(40)));
    apply(&mut model, pin_mutation(claim, Some(pin(20, 1, 30, 40))));
    let update = begin(&mut model, intent(12, 20, Some(handle(30)), 32));
    refused(
        &mut model,
        vec![pin_mutation(update, Some(pin(20, 1, 32, 42)))],
    );
    assert!(!model.has_state_aead_nonce(nonce(42)));
}

#[test]
fn local_owner_and_history_are_checked_at_begin_and_apply_without_blocking_abandonment() {
    let mut blank = empty();
    refused(
        &mut blank,
        vec![RepositoryMutation::BeginContactConfirmation(Box::new(
            intent(10, 20, None, 30),
        ))],
    );
    let mut model = installed();
    for field in 0..3 {
        let mut value = intent(10, 20, None, 30);
        match field {
            0 => value.binding.local = handle(99),
            1 => value.binding.local_history = handle(99),
            _ => value.binding.expected = Some(handle(99)),
        }
        refused(
            &mut model,
            vec![RepositoryMutation::BeginContactConfirmation(Box::new(
                value,
            ))],
        );
    }
    let claim = begin(&mut model, intent(10, 20, None, 30));
    // Simulate a later authenticated local-history transition in the structural
    // model. It may remain readable but cannot apply the old local-history intent.
    model
        .identity_history_state
        .as_mut()
        .unwrap()
        .history_digest = handle(99);
    refused(
        &mut model,
        vec![pin_mutation(claim, Some(pin(20, 1, 30, 40)))],
    );
    apply(
        &mut model,
        RepositoryMutation::AbandonContactConfirmation(claim),
    );
    assert_eq!(snapshot(&reopen(&model)), snapshot(&model));
}

#[test]
fn every_journal_mutation_is_singleton_and_cannot_smuggle_a_nonce_or_other_effect() {
    let mut model = installed();
    let value = intent(10, 20, None, 30);
    refused(
        &mut model,
        vec![
            RepositoryMutation::BeginContactConfirmation(Box::new(value.clone())),
            RepositoryMutation::ClaimStateAeadNonce(nonce(88)),
        ],
    );
    let claim = begin(&mut model, value);
    for mutation in [
        pin_mutation(claim, Some(pin(20, 1, 30, 40))),
        RepositoryMutation::AbandonContactConfirmation(claim),
    ] {
        refused(
            &mut model,
            vec![mutation, RepositoryMutation::ClaimReplay(handle(98))],
        );
    }
    assert!(!model.has_state_aead_nonce(nonce(88)));
    assert_eq!(
        model.contact_confirmation(handle(10)).unwrap().phase(),
        ContactConfirmationPhaseV1::Prepared
    );
}

#[test]
fn journal_codecs_roundtrip_all_phases_and_legacy_bytes_stay_unchanged() {
    let baseline = installed();
    let original = snapshot(&baseline);
    assert_eq!(snapshot(&reopen(&baseline)), original);
    // Empty journal emits no tail; exact legacy transaction compatibility is
    // independently pinned by transaction_stream_tests' pre-change fingerprint.
    for final_phase in 0..3 {
        let mut model = reopen(&baseline);
        let value = intent(10, 20, None, 30);
        let begin_tx = tx(
            &model,
            vec![RepositoryMutation::BeginContactConfirmation(Box::new(
                value.clone(),
            ))],
        );
        let bytes = encode_transaction_v1(model.profile(), &begin_tx).unwrap();
        assert_eq!(bytes.as_bytes()[104], 37);
        assert_eq!(
            decode_transaction_v1(bytes.as_bytes(), model.profile()).unwrap(),
            begin_tx
        );
        let claim = begin(&mut model, value);
        let mutation = if final_phase == 0 {
            RepositoryMutation::AbandonContactConfirmation(claim)
        } else {
            pin_mutation(claim, Some(pin(20, 1, 30, 40)))
        };
        let transaction = tx(&model, vec![mutation]);
        let bytes = encode_transaction_v1(model.profile(), &transaction).unwrap();
        assert_eq!(
            bytes.as_bytes()[104],
            if final_phase == 0 { 39 } else { 38 }
        );
        assert_eq!(
            decode_transaction_v1(bytes.as_bytes(), model.profile()).unwrap(),
            transaction
        );
        model.transact(transaction).unwrap();
        if final_phase == 2 {
            let next = begin(&mut model, intent(11, 20, Some(handle(30)), 30));
            let transaction = tx(&model, vec![pin_mutation(next, None)]);
            let bytes = encode_transaction_v1(model.profile(), &transaction).unwrap();
            assert_eq!(
                decode_transaction_v1(bytes.as_bytes(), model.profile()).unwrap(),
                transaction
            );
            model.transact(transaction).unwrap();
        }
        let bytes = snapshot(&model);
        assert_eq!(snapshot(&reopen(&model)), bytes);
        assert!(decode_snapshot_v1(&bytes[..bytes.len() - 1], model.profile()).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_snapshot_v1(&trailing, model.profile()).is_err());
    }
}

#[test]
fn invite_commitment_is_snapshot_persistent_and_consumed_only_on_apply() {
    let invite = handle(700);
    let mut model = installed();
    let claim = begin_with_invite(&mut model, intent(10, 20, None, 30), invite);

    let begin_transaction = tx(
        &model,
        vec![RepositoryMutation::BeginContactConfirmationWithInvite {
            intent: Box::new(intent(11, 21, None, 31)),
            invite_commitment: handle(701),
        }],
    );
    let encoded = encode_transaction_v1(model.profile(), &begin_transaction).unwrap();
    assert_eq!(encoded.as_bytes()[104], 42);
    assert_eq!(
        decode_transaction_v1(encoded.as_bytes(), model.profile()).unwrap(),
        begin_transaction
    );

    model = reopen(&model);
    assert_eq!(
        model.contact_invite_commitment(claim.operation()),
        Some(invite)
    );
    apply(&mut model, pin_mutation(claim, Some(pin(20, 1, 30, 40))));
    let reopened = reopen(&model);
    assert_eq!(snapshot(&reopened), snapshot(&model));
    assert_eq!(reopened.contact_invite_commitment(handle(10)), Some(invite));

    let mut replay = reopened;
    refused(
        &mut replay,
        vec![RepositoryMutation::BeginContactConfirmationWithInvite {
            intent: Box::new(intent(11, 21, None, 31)),
            invite_commitment: invite,
        }],
    );

    let mut abandoned = installed();
    let abandoned_claim = begin_with_invite(&mut abandoned, intent(20, 30, None, 40), invite);
    apply(
        &mut abandoned,
        RepositoryMutation::AbandonContactConfirmation(abandoned_claim),
    );
    let replacement = begin_with_invite(&mut abandoned, intent(21, 31, None, 41), invite);
    assert_eq!(
        abandoned
            .contact_confirmation(replacement.operation())
            .unwrap()
            .phase(),
        ContactConfirmationPhaseV1::Prepared
    );
}

#[test]
fn corrupt_journal_claim_phase_context_nonce_and_anchor_snapshots_are_rejected() {
    let mut model = installed();
    begin(&mut model, intent(10, 20, None, 30));
    begin(&mut model, intent(11, 21, None, 31));
    for alteration in 0..11 {
        let mut corrupt = model.clone();
        let other = corrupt.contact_confirmation(handle(11)).unwrap().clone();
        let record = corrupt.contact_confirmations.get_mut(&handle(10)).unwrap();
        match alteration {
            0 => record.intent.operation = handle(99),
            1 => record.intent.binding.local = handle(99),
            2 => record.intent.binding.context = other.intent.binding.context,
            3 => record.intent.binding.peer = other.intent.binding.peer,
            4 => record.intent.nonce = nonce(99),
            5 => record.intent.nonce = nonce(1),
            6 => record.begin = other.begin,
            7 => record.terminal = Some(record.begin),
            8 => record.phase = ContactConfirmationPhaseV1::Applied,
            9 => record.intent.binding.expected = Some(handle(99)),
            _ => {
                record.begin.anchor.writer_epoch =
                    WriterEpoch::from_opaque_bytes([99; 16]).unwrap();
            }
        }
        assert!(
            encode_snapshot_v1(&corrupt).is_err(),
            "alteration {alteration}"
        );
    }
    for trailer in [vec![9, 0, 0, 0, 0], vec![9, 0, 0, 4, 1], vec![10]] {
        let mut bytes = snapshot(&installed());
        bytes.extend(trailer);
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
}

#[test]
fn bounded_intent_storage_and_operation_capacity_refuse_without_eviction() {
    let binding = intent(10, 20, None, 30).binding();
    for size in [
        MAX_CONTACT_CONFIRMATION_INTENT_BYTES,
        MAX_CONTACT_CONFIRMATION_INTENT_BYTES + 1,
    ] {
        let value = ContactConfirmationIntentV1::new(
            handle(10),
            binding,
            SealedState::from_sealed_bytes(&vec![1; size]).unwrap(),
            nonce(10),
        );
        assert_eq!(value.is_ok(), size == MAX_CONTACT_CONFIRMATION_INTENT_BYTES);
    }
    let mut spare = Vec::with_capacity(MAX_CONTACT_CONFIRMATION_INTENT_BYTES + 1);
    spare.push(1);
    assert!(
        ContactConfirmationIntentV1::new(
            handle(10),
            binding,
            SealedState::from_owned_sealed_bytes(spare).unwrap(),
            nonce(10)
        )
        .is_err()
    );
    assert!(
        ContactConfirmationBindingV1::new(
            handle(1),
            handle(4),
            handle(1),
            handle(30),
            None,
            handle(80)
        )
        .is_err()
    );
    let mut model = installed();
    for index in 0..MAX_CONTACT_CONFIRMATION_INTENTS {
        let n = u32::try_from(index).unwrap() + 100;
        begin(&mut model, intent(n, n + 2000, None, 30));
    }
    let before = snapshot(&model);
    refused(
        &mut model,
        vec![RepositoryMutation::BeginContactConfirmation(Box::new(
            intent(9999, 9998, None, 30),
        ))],
    );
    assert_eq!(snapshot(&reopen(&model)), before);
    assert_eq!(
        model.contact_confirmations().count(),
        MAX_CONTACT_CONFIRMATION_INTENTS
    );
}

#[test]
fn intent_decoder_rejects_invalid_tags_handles_truncation_and_excess_lengths() {
    let value = intent(10, 20, None, 30);
    let mut encoder = Encoder::new();
    contact_intent_codec::encode_intent(&mut encoder, &value).unwrap();
    let bytes = encoder.finish();
    for length in 0..bytes.len() {
        assert!(contact_intent_codec::decode_intent(&mut Decoder::new(&bytes[..length])).is_err());
    }
    // Five handles, absence tag, context, nonce, then bounded ciphertext length.
    let length_offset = 5 * 32 + 1 + 32 + 12;
    for length in [0, 1025, u32::MAX] {
        let mut corrupt = bytes.clone();
        corrupt[length_offset..length_offset + 4].copy_from_slice(&length.to_be_bytes());
        assert!(contact_intent_codec::decode_intent(&mut Decoder::new(&corrupt)).is_err());
    }
    for alteration in 0..4 {
        let mut corrupt = bytes.clone();
        match alteration {
            0 => corrupt[5 * 32] = 2,
            1 => corrupt[..32].fill(0),
            2 => corrupt[5 * 32 + 1..5 * 32 + 1 + 32].fill(0),
            _ => corrupt[3 * 32..4 * 32]
                .copy_from_slice(&value.binding().local_identity().as_bytes()),
        }
        assert!(contact_intent_codec::decode_intent(&mut Decoder::new(&corrupt)).is_err());
    }
    let mut model = installed();
    let claim = begin(&mut model, value);
    let mut encoder = Encoder::new();
    contact_intent_codec::encode_apply(&mut encoder, &ContactConfirmationApplyV1::new(claim, None))
        .unwrap();
    let mut bytes = encoder.finish();
    *bytes.last_mut().unwrap() = 2;
    assert!(contact_intent_codec::decode_apply(&mut Decoder::new(&bytes)).is_err());
}

#[test]
fn snapshot_extension_rejects_duplicate_unordered_records_and_invalid_phases() {
    let mut model = installed();
    begin(&mut model, intent(10, 20, None, 30));
    let mut encoder = Encoder::new();
    contact_intent_codec::encode_extension(&mut encoder, &model).unwrap();
    let first = encoder.finish();
    for phase in [1, 2, 3, 4, 255] {
        let mut corrupt = first.clone();
        // Prepared has no terminal anchor; a terminal phase cannot omit it.
        *corrupt.last_mut().unwrap() = phase;
        assert!(contact_intent_codec::decode_extension(&mut Decoder::new(&corrupt)).is_err());
    }
    let mut duplicate = 2_u32.to_be_bytes().to_vec();
    duplicate.extend_from_slice(&first[4..]);
    duplicate.extend_from_slice(&first[4..]);
    assert!(contact_intent_codec::decode_extension(&mut Decoder::new(&duplicate)).is_err());
    begin(&mut model, intent(11, 21, None, 31));
    let mut encoder = Encoder::new();
    contact_intent_codec::encode_extension(&mut encoder, &model).unwrap();
    let ordered = encoder.finish();
    let mut reversed = 2_u32.to_be_bytes().to_vec();
    reversed.extend_from_slice(&ordered[first.len()..]);
    reversed.extend_from_slice(&first[4..]);
    assert!(contact_intent_codec::decode_extension(&mut Decoder::new(&reversed)).is_err());
    let mut repeated_tail = snapshot(&model);
    repeated_tail.push(9);
    repeated_tail.extend_from_slice(&ordered);
    assert!(decode_snapshot_v1(&repeated_tail, model.profile()).is_err());
}

#[test]
fn exhausted_nonce_budget_and_wrong_writer_or_tip_leave_preparation_unchanged() {
    let mut model = installed();
    let mut reused = intent(10, 20, None, 30);
    reused.nonce = nonce(1);
    refused(
        &mut model,
        vec![RepositoryMutation::BeginContactConfirmation(Box::new(
            reused,
        ))],
    );
    let claim = begin(&mut model, intent(10, 20, None, 30));
    for wrong_epoch in [false, true] {
        let mut anchor = claim.begin_commit().anchor();
        if wrong_epoch {
            anchor.writer_epoch = WriterEpoch::from_opaque_bytes([99; 16]).unwrap();
        } else {
            anchor.tip = AuthenticatedStoreTip::from_opaque_bytes([99; 32]).unwrap();
        }
        let wrong = ContactConfirmationClaimV1::new(
            claim.operation(),
            ContractCommit {
                generation: anchor.generation(),
                anchor,
            },
        );
        refused(
            &mut model,
            vec![pin_mutation(wrong, Some(pin(20, 1, 30, 40)))],
        );
    }
    // Test-only filling of otherwise inert claimed nonces reaches the actual
    // global bound without unrelated transactions or changes to runtime limits.
    let missing = MAX_STATE_AEAD_NONCES - model.state_aead_nonces.len();
    for n in 0..u32::try_from(missing).unwrap() {
        model.state_aead_nonces.insert(nonce(n + 100_000));
    }
    refused(
        &mut model,
        vec![pin_mutation(claim, Some(pin(20, 1, 30, 40)))],
    );
    refused(
        &mut model,
        vec![RepositoryMutation::BeginContactConfirmation(Box::new(
            intent(11, 21, None, 31),
        ))],
    );
    assert!(!model.has_state_aead_nonce(nonce(40)));
    assert_eq!(
        model
            .contact_confirmation(claim.operation())
            .unwrap()
            .phase(),
        ContactConfirmationPhaseV1::Prepared
    );
    // Retirement has no new encryption nonce and remains possible at the bound.
    apply(
        &mut model,
        RepositoryMutation::AbandonContactConfirmation(claim),
    );
    assert_eq!(snapshot(&reopen(&model)), snapshot(&model));
}
