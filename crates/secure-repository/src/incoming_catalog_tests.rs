//! Synthetic opaque incoming/catalogue transactions, not endpoint authentication.

use super::*;
use sha2::{Digest, Sha256};

fn catalog(batch: &IncomingCommitBatch, nonce_byte: u8) -> RecoveryCatalogRecord {
    RecoveryCatalogRecord::new(batch.content.handle(), sealed(210), nonce(nonce_byte))
}

fn coupled(batch: &IncomingCommitBatch, nonce_byte: u8) -> Vec<RepositoryMutation> {
    let mut changes = mutations(batch);
    changes.insert(
        changes.len() - 1,
        RepositoryMutation::ClaimStateAeadNonce(nonce(nonce_byte)),
    );
    changes.push(RepositoryMutation::PutRecoveryCatalogRecord(catalog(
        batch, nonce_byte,
    )));
    changes
}

fn source(initial: bool) -> (RepositoryContractModel, IncomingCommitBatch) {
    let mut model = installed(true);
    if initial {
        (model, first())
    } else {
        commit(&mut model, &first());
        (model, subsequent())
    }
}

fn apply_canonical(
    model: &mut RepositoryContractModel,
    changes: Vec<RepositoryMutation>,
) -> ContractCommit {
    let transaction = canonical(model, changes);
    let bytes = encode_transaction_v1(model.profile(), &transaction).unwrap();
    let decoded = decode_transaction_v1(bytes.as_bytes(), model.profile()).unwrap();
    let exact = encode_transaction_v1(model.profile(), &decoded)
        .unwrap()
        .as_bytes()
        == bytes.as_bytes();
    assert!(
        exact,
        "incoming/catalogue transaction bytes changed on decoding"
    );
    model.transact(decoded).unwrap()
}

fn length_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    output.extend_from_slice(bytes);
}

// Independent fixed public synthetic tag-30 projection. Neither the mutation
// encoder nor IncomingCommitBatch::nonces supplies these bytes or cardinalities.
fn legacy_payload(initial: bool) -> Vec<u8> {
    let (claim, digest, content, body, key, wrapper, state, ratchet_nonce, ack_nonce, ack) =
        if initial {
            (100, 104, 101, 105, 106, 30, 107, 31, 32, 108)
        } else {
            (90, 114, 111, 115, 116, 40, 117, 41, 42, 118)
        };
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[claim; 32]);
    bytes.extend_from_slice(&[digest; 32]);
    bytes.extend_from_slice(&[content; 32]);
    length_bytes(&mut bytes, &[body; 32]);
    length_bytes(&mut bytes, &[key; 32]);
    bytes.extend_from_slice(&[wrapper; 12]);
    bytes.extend_from_slice(&[102; 32]);
    bytes.extend_from_slice(&u64::from(!initial).to_be_bytes());
    bytes.extend_from_slice(&(1 + u64::from(!initial)).to_be_bytes());
    length_bytes(&mut bytes, &[state; 32]);
    bytes.push(1);
    bytes.extend_from_slice(&[ratchet_nonce; 12]);
    bytes.push(u8::from(initial));
    if initial {
        bytes.extend_from_slice(&[103; 32]);
    }
    bytes.extend_from_slice(&[ack_nonce; 12]);
    length_bytes(&mut bytes, &[ack; 32]);
    bytes.push(u8::from(initial));
    if initial {
        bytes.extend_from_slice(&1_u64.to_be_bytes());
        bytes.extend_from_slice(&[200; 32]);
        bytes.extend_from_slice(&[201; 32]);
        bytes.extend_from_slice(&2_u64.to_be_bytes());
        length_bytes(&mut bytes, &[33; 32]);
        bytes.extend_from_slice(&[33; 12]);
    }
    bytes
}

fn fixed_transaction(
    model: &RepositoryContractModel,
    initial: bool,
    with_catalog: bool,
) -> Vec<u8> {
    let mut nonces = if initial {
        vec![30, 31, 32, 33]
    } else {
        vec![40, 41, 42]
    };
    if with_catalog {
        nonces.push(70);
    }
    let count = nonces.len() + 1 + usize::from(with_catalog);
    let mut body = u32::try_from(count).unwrap().to_be_bytes().to_vec();
    for value in nonces {
        body.push(5);
        length_bytes(&mut body, &[value; 12]);
    }
    body.push(30);
    length_bytes(&mut body, &legacy_payload(initial));
    if with_catalog {
        let mut metadata = vec![if initial { 101 } else { 111 }; 32];
        length_bytes(&mut metadata, &[210; 32]);
        metadata.extend_from_slice(&[70; 12]);
        body.push(25);
        length_bytes(&mut body, &metadata);
    }
    let profile = model.profile();
    let anchor = model.anchor();
    let mut context = Vec::new();
    context.extend_from_slice(&profile.schema_version().to_be_bytes());
    context.extend_from_slice(&profile.wire_profile().to_be_bytes());
    context.extend_from_slice(&anchor.generation().get().to_be_bytes());
    context.extend_from_slice(&anchor.writer_epoch().as_bytes());
    context.extend_from_slice(&anchor.tip().as_bytes());
    let mut hash = Sha256::new();
    hash.update(b"wobbegong/repository-transaction-tip/v1\0");
    hash.update(&context);
    hash.update(u64::try_from(body.len()).unwrap().to_be_bytes());
    hash.update(&body);
    let mut bytes = b"WBGRTX01".to_vec();
    bytes.extend_from_slice(&context);
    bytes.extend_from_slice(&hash.finalize());
    bytes.extend_from_slice(&body);
    bytes
}

#[test]
fn incoming_catalog_preserves_exact_legacy_tags_and_adds_existing_tag25_only() {
    for initial in [true, false] {
        for with_catalog in [false, true] {
            let (mut model, batch) = source(initial);
            let changes = if with_catalog {
                coupled(&batch, 70)
            } else {
                mutations(&batch)
            };
            let count = if initial { 5 } else { 4 } + 2 * usize::from(with_catalog);
            assert_eq!(changes.len(), count);
            let encoded =
                encode_transaction_v1(model.profile(), &canonical(&model, changes)).unwrap();
            let expected = fixed_transaction(&model, initial, with_catalog);
            let same = encoded.as_bytes() == expected;
            assert!(same, "existing tag-30/tag-25 byte projection changed");
            let decoded = decode_transaction_v1(&expected, model.profile()).unwrap();
            let exact = encode_transaction_v1(model.profile(), &decoded)
                .unwrap()
                .as_bytes()
                == expected;
            assert!(
                exact,
                "fixed incoming transaction did not round-trip exactly"
            );
            let original = model.transact(decoded).unwrap();
            assert_eq!(
                model
                    .incoming_commit(batch.replay_claim)
                    .unwrap()
                    .contract_commit(),
                original
            );
            assert_eq!(
                model.recovery_catalog_records().count(),
                usize::from(with_catalog)
            );
            let restored = reopened(&model);
            assert_eq!(
                restored
                    .incoming_commit(batch.replay_claim)
                    .unwrap()
                    .contract_commit(),
                original
            );
            assert_no_delivery(&restored);
        }
    }
}

#[test]
fn incoming_catalog_first_then_subsequent_are_complete_and_retain_original_receipt() {
    let mut model = installed(true);
    let first_batch = first();
    let first_commit = apply_canonical(&mut model, coupled(&first_batch, 70));
    let receipt = model
        .incoming_commit(first_batch.replay_claim)
        .unwrap()
        .clone();
    assert_eq!(
        model.recovery_catalog_record(handle(101)),
        Some(&catalog(&first_batch, 70))
    );
    assert!(model.recovery_catalog_is_complete());
    assert_eq!(model.state_aead_nonces.len(), 9);
    assert_eq!(model.local_olm_account().unwrap().revision(), 2);
    assert!(model.has_prekey_claim(handle(103)));
    assert_eq!(model.ratchet_version(handle(102)), Some(1));
    assert_eq!(
        model.recovered_object_state_nonce(handle(101)),
        Some(nonce(30))
    );
    model = reopened(&model);
    let account = model.local_olm_account().unwrap().clone();
    let second = subsequent();
    let second_commit = apply_canonical(&mut model, coupled(&second, 71));
    assert_eq!(
        model.recovery_catalog_record(handle(111)),
        Some(&catalog(&second, 71))
    );
    assert!(model.recovery_catalog_is_complete());
    assert_eq!(model.state_aead_nonces.len(), 13);
    assert_eq!(model.local_olm_account(), Some(&account));
    assert_eq!(model.prekey_claims.len(), 1);
    assert_eq!(model.ratchet_version(handle(102)), Some(2));
    assert_eq!(
        model.incoming_commit(first_batch.replay_claim),
        Some(&receipt)
    );
    assert_eq!(receipt.contract_commit(), first_commit);
    assert_eq!(
        model
            .incoming_commit(second.replay_claim)
            .unwrap()
            .contract_commit(),
        second_commit
    );
    let restored = reopened(&model);
    assert!(restored.recovery_catalog_is_complete());
    assert_eq!(
        restored.incoming_commit(first_batch.replay_claim),
        Some(&receipt)
    );
    assert_no_delivery(&restored);
}

#[test]
fn incoming_catalog_cannot_cover_another_live_tombstoned_or_unknown_handle() {
    for tombstoned in [false, true] {
        let (mut model, batch) = source(false);
        if tombstoned {
            let erase = vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce(60)),
                RepositoryMutation::CryptoEraseRecoveredOwned {
                    target: handle(101),
                    expected_wrapping_nonce: nonce(30),
                    tombstone: TombstoneRecord::new(handle(101), sealed(160)),
                    tombstone_nonce: nonce(60),
                },
            ];
            model.transact(canonical(&model, erase)).unwrap();
        }
        for target in [handle(101), handle(199)] {
            let mut changes = coupled(&batch, 70);
            *changes.last_mut().unwrap() = RepositoryMutation::PutRecoveryCatalogRecord(
                RecoveryCatalogRecord::new(target, sealed(210), nonce(70)),
            );
            refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
        }
        apply_canonical(&mut model, coupled(&batch, 70));
        assert_eq!(
            model.recovery_catalog_record(handle(111)),
            Some(&catalog(&batch, 70))
        );
    }
}

#[test]
fn incoming_catalog_requires_one_record_and_exactly_the_claimed_nonce_set() {
    for initial in [true, false] {
        let (mut model, batch) = source(initial);
        let ordinary = coupled(&batch, 70);
        let claims = if initial { 5 } else { 4 };
        for omitted in 0..claims {
            let mut changes = ordinary.clone();
            changes.remove(omitted);
            refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
        }
        let mut without_catalog = ordinary.clone();
        without_catalog.pop();
        refused(
            &mut model,
            without_catalog,
            RepositoryError::InvalidIncomingCommit,
        );
        let mut repeated_record = ordinary.clone();
        repeated_record.push(RepositoryMutation::PutRecoveryCatalogRecord(catalog(
            &batch, 70,
        )));
        refused(
            &mut model,
            repeated_record,
            RepositoryError::InvalidIncomingCommit,
        );
        let mut extra_record = ordinary.clone();
        extra_record.extend([
            RepositoryMutation::ClaimStateAeadNonce(nonce(71)),
            RepositoryMutation::PutRecoveryCatalogRecord(catalog(&batch, 71)),
        ]);
        refused(
            &mut model,
            extra_record,
            RepositoryError::InvalidIncomingCommit,
        );
        for repeated in [false, true] {
            let mut changes = ordinary.clone();
            changes.insert(
                0,
                RepositoryMutation::ClaimStateAeadNonce(nonce(if repeated { 70 } else { 99 })),
            );
            refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
        }
        let mut replaced_claim = ordinary.clone();
        replaced_claim[claims - 1] = RepositoryMutation::ClaimStateAeadNonce(nonce(99));
        refused(
            &mut model,
            replaced_claim,
            RepositoryError::InvalidIncomingCommit,
        );
        let mut duplicate_claim = ordinary;
        duplicate_claim[1] = duplicate_claim[0].clone();
        refused(
            &mut model,
            duplicate_claim,
            RepositoryError::InvalidIncomingCommit,
        );
        apply_canonical(&mut model, coupled(&batch, 70));
    }
}

#[test]
fn incoming_catalog_metadata_nonce_must_be_disjoint_from_every_incoming_role() {
    for initial in [true, false] {
        let (mut model, batch) = source(initial);
        let aliases = if initial {
            vec![30, 31, 32, 33]
        } else {
            vec![40, 41, 42]
        };
        for byte in aliases {
            for duplicate_claim in [false, true] {
                let mut changes = mutations(&batch);
                if duplicate_claim {
                    changes.insert(0, RepositoryMutation::ClaimStateAeadNonce(nonce(byte)));
                }
                changes.push(RepositoryMutation::PutRecoveryCatalogRecord(catalog(
                    &batch, byte,
                )));
                refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
            }
        }
        apply_canonical(&mut model, coupled(&batch, 70));
    }
}

#[test]
fn incoming_catalog_cannot_reuse_nonce_from_an_earlier_transaction() {
    let (mut model, batch) = source(true);
    model
        .transact(canonical(
            &model,
            vec![RepositoryMutation::ClaimStateAeadNonce(nonce(70))],
        ))
        .unwrap();
    refused(
        &mut model,
        coupled(&batch, 70),
        RepositoryError::StateAeadNonceReuse,
    );
    apply_canonical(&mut model, coupled(&batch, 71));
}

#[test]
fn incoming_catalog_does_not_allow_unrelated_mutations_or_duplicate_batches() {
    let (mut model, batch) = source(true);
    for unrelated in [
        RepositoryMutation::CommitIncoming(Box::new(batch.clone())),
        RepositoryMutation::PutOutboxIntent(outgoing()),
        RepositoryMutation::RecordLegacyRecoveryImport(handle(180)),
        RepositoryMutation::ClaimReplay(handle(181)),
        RepositoryMutation::ConsumePrekey(handle(182)),
        RepositoryMutation::PutReassembly {
            handle: handle(183),
            sealed_state: sealed(184),
        },
        RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
            handle(185),
            sealed(186),
            sealed(187),
        )),
    ] {
        let mut changes = coupled(&batch, 70);
        changes.push(unrelated);
        refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
    }
    apply_canonical(&mut model, coupled(&batch, 70));
    assert_no_delivery(&model);
}

#[test]
fn incoming_catalog_batch_claims_must_precede_incoming_and_catalogue_must_follow_it() {
    for initial in [true, false] {
        let (mut model, batch) = source(initial);
        for delayed in batch.nonces() {
            let mut changes: Vec<_> = batch
                .nonces()
                .into_iter()
                .filter(|value| *value != delayed)
                .map(RepositoryMutation::ClaimStateAeadNonce)
                .collect();
            changes.extend([
                RepositoryMutation::ClaimStateAeadNonce(nonce(70)),
                RepositoryMutation::CommitIncoming(Box::new(batch.clone())),
                RepositoryMutation::ClaimStateAeadNonce(delayed),
                RepositoryMutation::PutRecoveryCatalogRecord(catalog(&batch, 70)),
            ]);
            refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
        }
        let mut before_content = coupled(&batch, 70);
        let count = before_content.len();
        before_content.swap(count - 2, count - 1);
        refused(
            &mut model,
            before_content,
            RepositoryError::InvalidRecoveryCatalog,
        );
        apply_canonical(&mut model, coupled(&batch, 70));
    }
}

#[test]
fn incoming_catalog_late_unclaimed_metadata_refuses_and_rolls_back_complete_snapshot() {
    for initial in [true, false] {
        let (mut model, batch) = source(initial);
        let mut changes = mutations(&batch);
        changes.extend([
            RepositoryMutation::PutRecoveryCatalogRecord(catalog(&batch, 70)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(70)),
        ]);
        // The incoming batch has already applied on the staged clone when the
        // catalogue discovers its unclaimed nonce. The entire effect must vanish.
        refused(&mut model, changes, RepositoryError::InvalidRecoveryCatalog);
        assert!(model.incoming_commit(batch.replay_claim).is_none());
        assert!(model.encrypted_content(batch.content.handle()).is_none());
        assert!(
            model
                .recovery_catalog_record(batch.content.handle())
                .is_none()
        );
        apply_canonical(&mut model, coupled(&batch, 70));
    }
}

#[test]
fn incoming_catalog_late_claim_reuse_rolls_back_incoming_effects() {
    let (mut model, batch) = source(true);
    model
        .transact(canonical(
            &model,
            vec![RepositoryMutation::ClaimStateAeadNonce(nonce(70))],
        ))
        .unwrap();
    let mut changes = mutations(&batch);
    changes.extend([
        RepositoryMutation::ClaimStateAeadNonce(nonce(70)),
        RepositoryMutation::PutRecoveryCatalogRecord(catalog(&batch, 70)),
    ]);
    refused(&mut model, changes, RepositoryError::StateAeadNonceReuse);
    assert_eq!(model.local_olm_account().unwrap().revision(), 1);
    assert!(!model.has_prekey_claim(handle(103)));
    apply_canonical(&mut model, coupled(&batch, 71));
}

#[test]
fn incoming_catalog_metadata_claim_between_batch_and_catalogue_is_valid() {
    for initial in [true, false] {
        let (mut model, batch) = source(initial);
        let mut changes = mutations(&batch);
        changes.extend([
            RepositoryMutation::ClaimStateAeadNonce(nonce(70)),
            RepositoryMutation::PutRecoveryCatalogRecord(catalog(&batch, 70)),
        ]);
        let original = apply_canonical(&mut model, changes);
        let restored = reopened(&model);
        assert_eq!(
            restored
                .incoming_commit(batch.replay_claim)
                .unwrap()
                .contract_commit(),
            original
        );
        assert_eq!(
            restored.recovery_catalog_record(batch.content.handle()),
            Some(&catalog(&batch, 70))
        );
        assert_no_delivery(&restored);
    }
}

#[test]
fn incoming_catalog_stale_cas_and_exact_reapplication_preserve_existing_state() {
    let (mut model, batch) = source(true);
    let prepared = canonical(&model, coupled(&batch, 70));
    model
        .transact(canonical(
            &model,
            vec![RepositoryMutation::ClaimReplay(handle(190))],
        ))
        .unwrap();
    let before = snapshot(&model);
    assert_eq!(
        model.transact(prepared),
        Err(RepositoryError::StaleGeneration)
    );
    unchanged(&model, &before);
    let original = apply_canonical(&mut model, coupled(&batch, 70));
    let receipt = model.incoming_commit(batch.replay_claim).unwrap().clone();
    model = reopened(&model);
    refused(
        &mut model,
        coupled(&batch, 70),
        RepositoryError::StateAeadNonceReuse,
    );
    assert_eq!(model.incoming_commit(batch.replay_claim), Some(&receipt));
    assert_eq!(receipt.contract_commit(), original);
    assert_eq!(
        model.recovery_catalog_record(batch.content.handle()),
        Some(&catalog(&batch, 70))
    );
}
