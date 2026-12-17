//! Synthetic sealed-account contract fixtures; no endpoint or cryptographic proof.

use super::*;

fn handle(byte: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn nonce(byte: u8) -> StateAeadNonce {
    StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap()
}

fn sealed(byte: u8) -> SealedState {
    SealedState::from_sealed_bytes(&[byte; 32]).unwrap()
}

fn empty() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
    )
}

fn transaction(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    // Synthetic next-tip fixture, deliberately not a canonical/cryptographic tip.
    let mut next_tip = [0x4c; 32];
    next_tip[..8].copy_from_slice(
        &model
            .generation()
            .get()
            .checked_add(1)
            .unwrap()
            .to_be_bytes(),
    );
    RepositoryTransaction::new(
        model.generation,
        model.writer_epoch,
        model.store_tip,
        AuthenticatedStoreTip::from_opaque_bytes(next_tip).unwrap(),
        mutations,
    )
    .unwrap()
}

fn owner_records() -> (IdentityStateRecord, IdentityHistoryStateRecord) {
    let identity = IdentityStateRecord::new(
        handle(200),
        handle(201),
        1,
        handle(202),
        None,
        sealed(203),
        sealed(204),
        nonce(10),
        nonce(11),
    )
    .unwrap();
    let history = IdentityHistoryStateRecord::new(
        identity.identity_commitment(),
        identity.manifest_generation(),
        identity.manifest_digest(),
        handle(205),
        sealed(206),
        nonce(12),
    )
    .unwrap();
    (identity, history)
}

fn initialization() -> Vec<RepositoryMutation> {
    let (identity, history) = owner_records();
    vec![
        RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
        RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
        RepositoryMutation::ClaimStateAeadNonce(history.history_nonce()),
        RepositoryMutation::InitializeIdentityWithHistory { identity, history },
    ]
}

fn installed() -> RepositoryContractModel {
    let mut model = empty();
    model
        .transact(transaction(&model, initialization()))
        .unwrap();
    assert!(model.identity_state().is_some());
    assert!(model.identity_history_state().is_some());
    assert!(model.local_olm_account().is_none());
    model
}

fn record(revision: u64, nonce_byte: u8) -> LocalOlmAccountRecord {
    LocalOlmAccountRecord::new(
        handle(200),
        handle(201),
        revision,
        sealed(nonce_byte),
        nonce(nonce_byte),
    )
    .unwrap()
}

fn advance(expected_revision: u64, record: LocalOlmAccountRecord) -> Vec<RepositoryMutation> {
    vec![
        RepositoryMutation::ClaimStateAeadNonce(record.nonce()),
        RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision,
            record,
        },
    ]
}

fn unchanged(before: &RepositoryContractModel, after: &RepositoryContractModel) {
    // Compare every current model field directly. Deliberately malformed
    // identity/history fixtures cannot be represented by a valid snapshot.
    // This also does not rely on a codec remembering to serialize the new slot.
    let same = before.profile == after.profile
        && before.generation == after.generation
        && before.writer_epoch == after.writer_epoch
        && before.store_tip == after.store_tip
        && before.content == after.content
        && before.ratchets == after.ratchets
        && before.replay_claims == after.replay_claims
        && before.event_commits == after.event_commits
        && before.event_content_claims == after.event_content_claims
        && before.event_operation_claims == after.event_operation_claims
        && before.prekey_claims == after.prekey_claims
        && before.state_aead_nonces == after.state_aead_nonces
        && before.outbox == after.outbox
        && before.attempts == after.attempts
        && before.used_nonces == after.used_nonces
        && before.ack_claims == after.ack_claims
        && before.reassembly == after.reassembly
        && before.recovery_imports == after.recovery_imports
        && before.recovery_import_digests == after.recovery_import_digests
        && before.recovery_exports == after.recovery_exports
        && before.tombstones == after.tombstones
        && before.identity_state == after.identity_state
        && before.identity_history_state == after.identity_history_state
        && before.pending_recovery_offer == after.pending_recovery_offer
        && before.retired_recovery_offers == after.retired_recovery_offers
        && before.recovery_catalog == after.recovery_catalog
        && before.recovery_export_history == after.recovery_export_history
        && before.recovery_import_history == after.recovery_import_history
        && before.pinned_contact_histories == after.pinned_contact_histories
        && before.recovery_object_nonces == after.recovery_object_nonces
        && before.local_olm_account == after.local_olm_account;
    assert!(same, "synthetic model changed after refused account update");
}

fn refused(
    model: &mut RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
    expected: RepositoryError,
) {
    let before = model.clone();
    assert_eq!(model.transact(transaction(model, mutations)), Err(expected));
    unchanged(&before, model);
}

#[test]
fn local_olm_record_constructor_bounds_getters_and_diagnostics_are_exact() {
    assert_eq!(MAX_LOCAL_OLM_ACCOUNT_BYTES, 65_536);
    assert_eq!(
        LocalOlmAccountRecord::new(handle(1), handle(2), 0, sealed(3), nonce(4)),
        Err(RepositoryError::InvalidStateAdvance),
    );
    for size in [1, MAX_LOCAL_OLM_ACCOUNT_BYTES] {
        let bytes = vec![0x6b; size];
        let value = LocalOlmAccountRecord::new(
            handle(1),
            handle(2),
            u64::MAX,
            SealedState::from_sealed_bytes(&bytes).unwrap(),
            nonce(4),
        )
        .unwrap();
        assert_eq!(value.identity_commitment(), handle(1));
        assert_eq!(value.local_device_commitment(), handle(2));
        assert_eq!(value.revision(), u64::MAX);
        assert_eq!(value.nonce(), nonce(4));
        assert!(value.sealed_state().as_bytes().eq(&bytes));
        assert_eq!(format!("{value:?}"), "LocalOlmAccountRecord([REDACTED])");
        assert_eq!(value.clone(), value);
    }
    let oversized =
        SealedState::from_sealed_bytes(&vec![0x6b; MAX_LOCAL_OLM_ACCOUNT_BYTES + 1]).unwrap();
    assert_eq!(
        LocalOlmAccountRecord::new(handle(1), handle(2), 1, oversized, nonce(4)),
        Err(RepositoryError::InvalidStateAdvance),
    );
    assert_eq!(
        SealedState::from_sealed_bytes(&[]),
        Err(RepositoryError::InvalidSealedStateSize)
    );
    assert_eq!(
        OpaqueStateHandle::from_opaque_bytes([0; 32]),
        Err(RepositoryError::InvalidStateHandle)
    );
    assert_eq!(
        StateAeadNonce::from_opaque_bytes([0; 12]),
        Err(RepositoryError::InvalidStateAeadNonce)
    );
}

#[test]
fn local_olm_requires_an_already_installed_identity_and_history() {
    let mut missing_both = empty();
    refused(
        &mut missing_both,
        advance(0, record(1, 30)),
        RepositoryError::InvalidStateAdvance,
    );

    let mut missing_history = empty();
    let (identity, _) = owner_records();
    missing_history
        .transact(transaction(
            &missing_history,
            vec![
                RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
                RepositoryMutation::InitializeIdentityState(identity),
            ],
        ))
        .unwrap();
    refused(
        &mut missing_history,
        advance(0, record(1, 30)),
        RepositoryError::InvalidStateAdvance,
    );

    // Deliberate private-field corruption: a history by itself is not an owner.
    let mut missing_identity = installed();
    missing_identity.identity_state = None;
    refused(
        &mut missing_identity,
        advance(0, record(1, 30)),
        RepositoryError::InvalidStateAdvance,
    );

    let mut same_transaction = empty();
    let mut mutations = initialization();
    mutations.extend(advance(0, record(1, 30)));
    refused(
        &mut same_transaction,
        mutations,
        RepositoryError::InvalidStateAdvance,
    );

    let mut valid = installed();
    valid
        .transact(transaction(&valid, advance(0, record(1, 30))))
        .unwrap();
    assert_eq!(valid.local_olm_account(), Some(&record(1, 30)));
}

#[test]
fn local_olm_initial_and_sequential_updates_preserve_identity_and_history() {
    let mut model = installed();
    let identity = model.identity_state().unwrap().clone();
    let history = model.identity_history_state().unwrap().clone();
    for (expected_revision, revision, nonce_byte) in [(0, 1, 30), (1, 2, 31), (2, 3, 32)] {
        let before = model.anchor();
        let value = record(revision, nonce_byte);
        let commit = model
            .transact(transaction(
                &model,
                advance(expected_revision, value.clone()),
            ))
            .unwrap();
        assert_eq!(model.local_olm_account(), Some(&value));
        assert_eq!(model.anchor(), commit.anchor());
        assert_eq!(model.generation().get(), before.generation().get() + 1);
        assert!(model.has_state_aead_nonce(value.nonce()));
        assert_eq!(model.identity_state(), Some(&identity));
        assert_eq!(model.identity_history_state(), Some(&history));
    }
    for nonce_byte in [10, 11, 12, 30, 31, 32] {
        assert!(model.has_state_aead_nonce(nonce(nonce_byte)));
    }
    let account = model.local_olm_account().unwrap().clone();
    model
        .transact(transaction(
            &model,
            vec![RepositoryMutation::PutReassembly {
                handle: handle(40),
                sealed_state: sealed(41),
            }],
        ))
        .unwrap();
    assert_eq!(model.local_olm_account(), Some(&account));
}

#[test]
fn local_olm_revisions_cannot_skip_repeat_or_replace_a_stale_revision() {
    let mut initial = installed();
    for (expected, revision) in [(0, 2), (1, 2), (u64::MAX, 1)] {
        refused(
            &mut initial,
            advance(expected, record(revision, 30)),
            RepositoryError::InvalidStateAdvance,
        );
    }
    initial
        .transact(transaction(&initial, advance(0, record(1, 30))))
        .unwrap();
    for (expected, revision) in [(0, 1), (0, 2), (1, 1), (1, 3), (2, 3)] {
        refused(
            &mut initial,
            advance(expected, record(revision, 31)),
            RepositoryError::InvalidStateAdvance,
        );
    }
    initial
        .transact(transaction(&initial, advance(1, record(2, 31))))
        .unwrap();
    assert_eq!(initial.local_olm_account().unwrap().revision(), 2);
}

#[test]
fn local_olm_revision_overflow_refuses_without_restarting_the_counter() {
    let mut model = installed();
    model.local_olm_account = Some(Box::new(record(u64::MAX, 30)));
    model.state_aead_nonces.insert(nonce(30));
    for next in [1, u64::MAX] {
        refused(
            &mut model,
            advance(u64::MAX, record(next, 31)),
            RepositoryError::InvalidStateAdvance,
        );
    }
    assert_eq!(model.local_olm_account().unwrap().revision(), u64::MAX);
    assert!(!model.has_state_aead_nonce(nonce(31)));
}

#[test]
fn local_olm_commitments_must_match_the_local_owner() {
    for updating in [false, true] {
        let mut model = installed();
        if updating {
            model
                .transact(transaction(&model, advance(0, record(1, 30))))
                .unwrap();
        }
        let expected = u64::from(updating);
        for (identity, device) in [(handle(199), handle(201)), (handle(200), handle(199))] {
            let wrong =
                LocalOlmAccountRecord::new(identity, device, expected + 1, sealed(31), nonce(31))
                    .unwrap();
            refused(
                &mut model,
                advance(expected, wrong),
                RepositoryError::InvalidStateAdvance,
            );
        }
        model
            .transact(transaction(
                &model,
                advance(expected, record(expected + 1, 31)),
            ))
            .unwrap();
    }
}

#[test]
fn local_olm_requires_the_same_identity_commitment_in_retained_history() {
    let mut model = installed();
    // This malformed model is only reachable through the private test seam.
    model
        .identity_history_state
        .as_mut()
        .unwrap()
        .identity_commitment = handle(199);
    refused(
        &mut model,
        advance(0, record(1, 30)),
        RepositoryError::InvalidStateAdvance,
    );
    model
        .identity_history_state
        .as_mut()
        .unwrap()
        .identity_commitment = handle(200);
    model
        .transact(transaction(&model, advance(0, record(1, 30))))
        .unwrap();
}

#[test]
fn local_olm_requires_a_fresh_nonce_claim_in_the_same_transaction() {
    let mut model = installed();
    let mutation = RepositoryMutation::AdvanceLocalOlmAccount {
        expected_revision: 0,
        record: record(1, 30),
    };
    refused(
        &mut model,
        vec![mutation.clone()],
        RepositoryError::InvalidStateAdvance,
    );
    refused(
        &mut model,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(31)),
            mutation.clone(),
        ],
        RepositoryError::InvalidStateAdvance,
    );
    refused(
        &mut model,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(30)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(30)),
            mutation,
        ],
        RepositoryError::StateAeadNonceReuse,
    );
    // An old identity nonce is not reusable for a new account ciphertext.
    refused(
        &mut model,
        vec![RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: 0,
            record: record(1, 10),
        }],
        RepositoryError::InvalidStateAdvance,
    );
    refused(
        &mut model,
        advance(0, record(1, 10)),
        RepositoryError::StateAeadNonceReuse,
    );
    model
        .transact(transaction(&model, advance(0, record(1, 30))))
        .unwrap();
    refused(
        &mut model,
        advance(1, record(2, 30)),
        RepositoryError::StateAeadNonceReuse,
    );
    model
        .transact(transaction(&model, advance(1, record(2, 31))))
        .unwrap();
}

#[test]
fn local_olm_two_advances_in_one_transaction_are_not_a_revision_chain() {
    for second in [record(1, 31), record(2, 31)] {
        let mut model = installed();
        let mut mutations = advance(0, record(1, 30));
        mutations.extend(advance(second.revision() - 1, second));
        refused(&mut model, mutations, RepositoryError::InvalidStateAdvance);
    }
}

fn ratchet(nonce_byte: u8) -> RepositoryMutation {
    RepositoryMutation::AdvanceRatchet(
        RatchetAdvance::new_coupled(
            handle(50),
            0,
            1,
            sealed(51),
            nonce(nonce_byte),
            Some(handle(52)),
        )
        .unwrap(),
    )
}

#[test]
fn local_olm_and_ratchet_cannot_consume_the_same_nonce_in_either_order() {
    for account_first in [false, true] {
        let mut model = installed();
        let account = RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: 0,
            record: record(1, 30),
        };
        let ordered = if account_first {
            vec![account, ratchet(30)]
        } else {
            vec![ratchet(30), account]
        };
        let mut mutations = vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(30)),
            RepositoryMutation::ConsumePrekey(handle(52)),
        ];
        mutations.extend(ordered);
        refused(&mut model, mutations, RepositoryError::InvalidStateAdvance);
    }
    let mut model = installed();
    let mut mutations = advance(0, record(1, 30));
    mutations.extend([
        RepositoryMutation::ClaimStateAeadNonce(nonce(31)),
        RepositoryMutation::ConsumePrekey(handle(52)),
        ratchet(31),
    ]);
    model.transact(transaction(&model, mutations)).unwrap();
    assert_eq!(model.local_olm_account(), Some(&record(1, 30)));
    assert_eq!(model.ratchet_version(handle(50)), Some(1));
    assert!(model.ratchet_claims_coupled(handle(50), handle(52), nonce(31)));
}

#[test]
fn local_olm_and_content_wrapping_cannot_alias_one_nonce() {
    for account_first in [false, true] {
        let mut model = installed();
        let account = RepositoryMutation::AdvanceLocalOlmAccount {
            expected_revision: 0,
            record: record(1, 30),
        };
        let content = RepositoryMutation::PutRecoverableEncryptedContent {
            record: EncryptedContentRecord::new(handle(60), sealed(61), sealed(62)),
            wrapping_nonce: nonce(30),
        };
        let (ordered, expected) = if account_first {
            (
                vec![account, content],
                RepositoryError::InvalidRecoveryCatalog,
            )
        } else {
            (vec![content, account], RepositoryError::InvalidStateAdvance)
        };
        let mut mutations = vec![RepositoryMutation::ClaimStateAeadNonce(nonce(30))];
        mutations.extend(ordered);
        refused(&mut model, mutations, expected);
    }
    let mut model = installed();
    let content = EncryptedContentRecord::new(handle(60), sealed(61), sealed(62));
    let mut mutations = advance(0, record(1, 30));
    mutations.extend([
        RepositoryMutation::ClaimStateAeadNonce(nonce(31)),
        RepositoryMutation::PutRecoverableEncryptedContent {
            record: content.clone(),
            wrapping_nonce: nonce(31),
        },
    ]);
    model.transact(transaction(&model, mutations)).unwrap();
    assert_eq!(model.local_olm_account(), Some(&record(1, 30)));
    assert_eq!(model.encrypted_content(handle(60)), Some(&content));
}

#[test]
fn local_olm_obeys_the_global_store_cas_after_unrelated_commits() {
    let mut model = installed();
    let stale = transaction(&model, advance(0, record(1, 30)));
    model
        .transact(transaction(
            &model,
            vec![RepositoryMutation::ClaimReplay(handle(70))],
        ))
        .unwrap();
    let before = model.clone();
    assert_eq!(model.transact(stale), Err(RepositoryError::StaleGeneration));
    unchanged(&before, &model);
    assert!(model.local_olm_account().is_none());
    assert!(!model.has_state_aead_nonce(nonce(30)));
    model
        .transact(transaction(&model, advance(0, record(1, 30))))
        .unwrap();
    for error in [
        RepositoryError::StaleWriterEpoch,
        RepositoryError::ForkOrRollback,
    ] {
        let mut wrong = transaction(&model, advance(1, record(2, 31)));
        match error {
            RepositoryError::StaleWriterEpoch => {
                wrong.expected_writer_epoch = WriterEpoch::from_opaque_bytes([9; 16]).unwrap();
            }
            RepositoryError::ForkOrRollback => {
                wrong.expected_store_tip =
                    AuthenticatedStoreTip::from_opaque_bytes([9; 32]).unwrap();
            }
            _ => unreachable!(),
        }
        let before = model.clone();
        assert_eq!(model.transact(wrong), Err(error));
        unchanged(&before, &model);
    }
    model
        .transact(transaction(&model, advance(1, record(2, 31))))
        .unwrap();
}

#[test]
fn local_olm_failure_rolls_back_earlier_unrelated_mutations() {
    let mut model = installed();
    let mut mutations = vec![
        RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
            handle(60),
            sealed(61),
            sealed(62),
        )),
        RepositoryMutation::ClaimReplay(handle(63)),
        RepositoryMutation::ConsumePrekey(handle(64)),
    ];
    mutations.extend(advance(1, record(2, 30)));
    refused(&mut model, mutations, RepositoryError::InvalidStateAdvance);
    assert!(model.encrypted_content(handle(60)).is_none());
    assert!(!model.has_prekey_claim(handle(64)));
    assert!(!model.has_state_aead_nonce(nonce(30)));
    assert!(model.local_olm_account().is_none());
}

#[test]
fn local_olm_success_is_rolled_back_when_a_later_mutation_fails() {
    let mut model = installed();
    model
        .transact(transaction(
            &model,
            vec![RepositoryMutation::ClaimReplay(handle(70))],
        ))
        .unwrap();
    let mut mutations = advance(0, record(1, 30));
    mutations.push(RepositoryMutation::ClaimReplay(handle(70)));
    refused(&mut model, mutations, RepositoryError::ReplayDetected);
    assert!(!model.has_state_aead_nonce(nonce(30)));
    assert!(model.local_olm_account().is_none());
    model
        .transact(transaction(&model, advance(0, record(1, 30))))
        .unwrap();
    assert_eq!(model.local_olm_account(), Some(&record(1, 30)));
}

#[test]
fn local_olm_record_alone_prevents_a_pristine_recovery_target() {
    let mut model = empty();
    assert!(model.target_state_is_empty_except_offer_and_nonces());
    model.local_olm_account = Some(Box::new(record(1, 30)));
    assert!(!model.target_state_is_empty_except_offer_and_nonces());
    assert!(model.identity_state().is_none());
    assert!(model.identity_history_state().is_none());
}
