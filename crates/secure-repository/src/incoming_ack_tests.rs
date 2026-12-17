//! Synthetic sealed ACK queue contracts; no sending or cryptographic evidence.

use super::*;
use sha2::{Digest, Sha256};

fn received() -> RepositoryContractModel {
    let mut model = installed(true);
    commit(&mut model, &first());
    model
}

fn ack_outbox(operation: u8) -> OutboxIntent {
    let original = outgoing();
    let source = original.submission();
    OutboxIntent::new(
        SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([operation; 32]).unwrap(),
            source.opaque_route_handle(),
            source.lane(),
            source.expiry(),
            source.ciphertext().clone(),
        )
        .unwrap(),
        0,
    )
}

fn queue() -> IncomingAckQueueBatch {
    let outbox = ack_outbox(180);
    let attempt = DeliveryAttempt::new(
        outbox.submission().durable_operation_id(),
        1,
        AttemptNonce::from_opaque_bytes([70; 12]).unwrap(),
        outbox.submission().clone(),
    )
    .unwrap();
    IncomingAckQueueBatch::new(
        handle(100),
        nonce(32),
        RatchetAdvance::new_coupled(handle(102), 1, 2, sealed(170), nonce(60), None).unwrap(),
        outbox,
        attempt,
        sealed(171),
        nonce(61),
    )
    .unwrap()
}

fn queue_changes(batch: &IncomingAckQueueBatch) -> Vec<RepositoryMutation> {
    vec![
        RepositoryMutation::ClaimStateAeadNonce(batch.ratchet.state_aead_nonce.unwrap()),
        RepositoryMutation::ClaimStateAeadNonce(batch.result_nonce),
        RepositoryMutation::CommitIncomingAckQueue(Box::new(batch.clone())),
    ]
}

fn apply_queue(
    model: &mut RepositoryContractModel,
    batch: &IncomingAckQueueBatch,
) -> ContractCommit {
    model
        .transact(canonical(model, queue_changes(batch)))
        .unwrap()
}

fn queued() -> RepositoryContractModel {
    let mut model = received();
    apply_queue(&mut model, &queue());
    model
}

#[test]
fn restored_ack_source_discovery_requires_actual_queue_commit() {
    let mut model = received();
    let prior = model.anchor();
    assert_eq!(
        model
            .queued_ack_claims_after_v1(prior, None, 1)
            .unwrap()
            .count(),
        0
    );
    apply_queue(&mut model, &queue());
    let encoded = encode_snapshot_v1(&model).unwrap();
    let restored = decode_snapshot_v1(encoded.as_bytes(), model.profile()).unwrap();
    let claims: Vec<_> = restored
        .queued_ack_claims_after_v1(restored.anchor(), None, 1)
        .unwrap()
        .collect();
    assert_eq!(claims, vec![handle(100)]);
    let record = restored.queued_incoming_ack(claims[0]).unwrap();
    assert_eq!(
        record.operation_id(),
        queue().outbox.submission().durable_operation_id()
    );
    assert_eq!(
        restored.outbox_event_claim_v1(restored.anchor(), record.operation_id()),
        Ok(None)
    );
    assert_eq!(
        restored
            .queued_ack_claims_after_v1(restored.anchor(), Some(claims[0]), 1)
            .unwrap()
            .count(),
        0
    );
    assert!(restored.queued_ack_claims_after_v1(prior, None, 1).is_err());
    for limit in [0, MAX_OUTBOX_SCAN_ROWS_V1 + 1, usize::MAX] {
        assert!(matches!(
            restored.queued_ack_claims_after_v1(restored.anchor(), None, limit),
            Err(RepositoryError::CapacityExceeded)
        ));
    }
    assert!(
        encode_snapshot_v1(&restored).unwrap().as_bytes() == encoded.as_bytes(),
        "source discovery changed the retained snapshot"
    );
}

fn reconstruct(batch: IncomingAckQueueBatch) -> Result<IncomingAckQueueBatch, RepositoryError> {
    IncomingAckQueueBatch::new(
        batch.incoming_claim,
        batch.pending_ack_nonce,
        batch.ratchet,
        batch.outbox,
        batch.attempt,
        batch.sealed_result,
        batch.result_nonce,
    )
}

fn length_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
    output.extend(bytes);
}

fn submission_bytes(output: &mut Vec<u8>, submission: &SealedSubmission) {
    output.extend(submission.durable_operation_id().as_bytes());
    output.extend(submission.opaque_route_handle().as_bytes());
    assert_eq!(submission.lane(), Lane::Standard);
    output.push(0);
    output.extend(submission.expiry().unix_ms_bucket().to_be_bytes());
    length_bytes(output, submission.ciphertext().as_bytes());
}

// Independent fixed tag-31 projection, not the production codec's encoder.
fn queue_payload(batch: &IncomingAckQueueBatch) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(batch.incoming_claim.as_bytes());
    bytes.extend(batch.pending_ack_nonce.as_bytes());
    bytes.extend(batch.ratchet.handle.as_bytes());
    bytes.extend(batch.ratchet.expected_version.to_be_bytes());
    bytes.extend(batch.ratchet.new_version.to_be_bytes());
    length_bytes(&mut bytes, batch.ratchet.sealed_state.as_bytes());
    bytes.push(1);
    bytes.extend(batch.ratchet.state_aead_nonce.unwrap().as_bytes());
    bytes.push(0);
    submission_bytes(&mut bytes, batch.outbox.submission());
    bytes.extend(
        batch
            .outbox
            .expected_device_acknowledgements()
            .to_be_bytes(),
    );
    bytes.extend(batch.attempt.operation_id.as_bytes());
    bytes.extend(batch.attempt.sequence.to_be_bytes());
    bytes.extend(batch.attempt.nonce.as_bytes());
    submission_bytes(&mut bytes, batch.attempt.exact_outer());
    length_bytes(&mut bytes, batch.sealed_result.as_bytes());
    bytes.extend(batch.result_nonce.as_bytes());
    bytes
}

// Rehash each malformed payload so a stale transaction tip cannot explain refusal.
fn wire_transaction(model: &RepositoryContractModel, tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = 3_u32.to_be_bytes().to_vec();
    for value in [nonce(60), nonce(61)] {
        body.push(5);
        length_bytes(&mut body, &value.as_bytes());
    }
    body.push(tag);
    length_bytes(&mut body, payload);
    let profile = model.profile();
    let anchor = model.anchor();
    let mut context = Vec::new();
    context.extend(profile.schema_version().to_be_bytes());
    context.extend(profile.wire_profile().to_be_bytes());
    context.extend(anchor.generation().get().to_be_bytes());
    context.extend(anchor.writer_epoch().as_bytes());
    context.extend(anchor.tip().as_bytes());
    let mut hash = Sha256::new();
    hash.update(b"wobbegong/repository-transaction-tip/v1\0");
    hash.update(&context);
    hash.update(u64::try_from(body.len()).unwrap().to_be_bytes());
    hash.update(&body);
    let mut bytes = b"WBGRTX01".to_vec();
    bytes.extend(context);
    bytes.extend(hash.finalize());
    bytes.extend(body);
    bytes
}

fn queue_record_bytes(claim: OpaqueStateHandle, record: &QueuedIncomingAck) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(claim.as_bytes());
    bytes.extend(record.pending_ack_nonce().as_bytes());
    bytes.extend(record.ratchet_version().to_be_bytes());
    bytes.extend(record.operation_id().as_bytes());
    length_bytes(&mut bytes, record.sealed_result().as_bytes());
    bytes.extend(record.result_nonce().as_bytes());
    let anchor = record.contract_commit().anchor();
    bytes.extend(anchor.generation().get().to_be_bytes());
    bytes.extend(anchor.writer_epoch().as_bytes());
    bytes.extend(anchor.tip().as_bytes());
    bytes
}

fn without_queue(model: &RepositoryContractModel) -> Vec<u8> {
    let mut older = model.clone();
    older.queued_incoming_acks.clear();
    snapshot(&older).as_bytes().to_vec()
}

fn snapshot_with_records(base: &[u8], records: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = base.to_vec();
    bytes.push(5);
    bytes.extend(u32::try_from(records.len()).unwrap().to_be_bytes());
    for record in records {
        bytes.extend(record);
    }
    bytes
}

#[test]
fn queue_constructor_pins_bounds_and_redaction() {
    assert_eq!(MAX_INCOMING_ACK_RESULT_BYTES, 4_096);
    let mut maximum = queue();
    maximum.sealed_result = SealedState::from_sealed_bytes(&vec![0x73; 4_096]).unwrap();
    let maximum = reconstruct(maximum).unwrap();
    assert_eq!(format!("{maximum:?}"), "IncomingAckQueueBatch([REDACTED])");
    let mut model = received();
    apply_queue(&mut model, &maximum);
    let record = model.queued_incoming_ack(handle(100)).unwrap();
    assert_eq!(record.sealed_result().as_bytes().len(), 4_096);
    assert_eq!(format!("{record:?}"), "QueuedIncomingAck([REDACTED])");
    let mut oversized = queue();
    oversized.sealed_result = SealedState::from_sealed_bytes(&vec![0x73; 4_097]).unwrap();
    assert_eq!(
        reconstruct(oversized),
        Err(RepositoryError::InvalidIncomingCommit)
    );
    assert!(SealedState::from_sealed_bytes(&[]).is_err());
    reopened(&model);
}

#[test]
fn queue_constructor_refuses_bootstrap_ack_loops_and_uncoupled_attempts() {
    let changes: [fn(&mut IncomingAckQueueBatch); 11] = [
        |b| {
            b.ratchet.expected_version = 0;
            b.ratchet.new_version = 1;
        },
        |b| b.ratchet.state_aead_nonce = None,
        |b| b.ratchet.first_use_prekey_claim = Some(handle(103)),
        |b| b.ratchet.new_version = 3,
        |b| b.outbox.expected_device_acknowledgements = 1,
        |b| b.attempt.sequence = 2,
        |b| b.attempt.operation_id = ack_outbox(181).submission().durable_operation_id(),
        |b| b.attempt.exact_outer = ack_outbox(181).submission().clone(),
        |b| b.result_nonce = nonce(60),
        |b| b.result_nonce = b.pending_ack_nonce,
        |b| b.ratchet.state_aead_nonce = Some(b.pending_ack_nonce),
    ];
    for change in changes {
        let mut batch = queue();
        change(&mut batch);
        assert_eq!(
            reconstruct(batch),
            Err(RepositoryError::InvalidIncomingCommit)
        );
    }
    assert!(reconstruct(queue()).is_ok());
}

#[test]
fn queue_commit_and_restart_retain_two_distinct_original_receipts() {
    let mut model = received();
    let incoming = model.incoming_commit(handle(100)).unwrap().clone();
    let batch = queue();
    let applied = apply_queue(&mut model, &batch);
    let record = model.queued_incoming_ack(handle(100)).unwrap().clone();
    assert_eq!(record.contract_commit(), applied);
    assert_ne!(applied, incoming.contract_commit());
    assert_eq!(record.pending_ack_nonce(), nonce(32));
    assert_eq!(record.ratchet_version(), 2);
    assert_eq!(record.operation_id(), batch.attempt.operation_id());
    assert_eq!(record.sealed_result(), &batch.sealed_result);
    assert_eq!(record.result_nonce(), nonce(61));
    assert_eq!(
        model.ratchet_state(handle(102)),
        Some(&batch.ratchet.sealed_state)
    );
    assert!(model.ratchet_claims_coupled(handle(102), handle(103), nonce(60)));
    assert_eq!(
        model.exact_attempt(record.operation_id(), 1),
        Some(batch.attempt.exact_outer())
    );
    assert_eq!(
        model.attempt_state(record.operation_id(), 1),
        Some(AttemptState::IntentPersisted)
    );
    assert_eq!(model.verified_device_ack_count(record.operation_id()), 0);
    assert!(model.ack_claims.is_empty());
    assert!(model.event_commits.is_empty());
    model
        .transact(canonical(
            &model,
            vec![RepositoryMutation::ClaimReplay(handle(190))],
        ))
        .unwrap();
    let restored = reopened(&model);
    assert_eq!(restored.incoming_commit(handle(100)), Some(&incoming));
    assert_eq!(restored.queued_incoming_ack(handle(100)), Some(&record));
    assert_ne!(restored.anchor(), record.contract_commit().anchor());
}

#[test]
fn queue_requires_exact_two_prior_claims_and_rolls_back_each_bad_order() {
    let good = queue_changes(&queue());
    let cases = vec![
        vec![good[2].clone()],
        vec![good[0].clone(), good[2].clone()],
        vec![good[1].clone(), good[2].clone()],
        vec![good[0].clone(), good[0].clone(), good[2].clone()],
        vec![good[2].clone(), good[0].clone(), good[1].clone()],
        vec![good[0].clone(), good[2].clone(), good[1].clone()],
        vec![
            good[0].clone(),
            good[1].clone(),
            good[2].clone(),
            RepositoryMutation::ClaimStateAeadNonce(nonce(62)),
        ],
        vec![
            good[0].clone(),
            good[1].clone(),
            good[2].clone(),
            good[2].clone(),
        ],
    ];
    for changes in cases {
        let mut model = received();
        refused(&mut model, changes, RepositoryError::InvalidIncomingCommit);
        assert!(!model.has_state_aead_nonce(nonce(60)));
        assert!(!model.has_state_aead_nonce(nonce(61)));
        assert_no_delivery(&model);
    }
    let mut model = received();
    model
        .transact(canonical(
            &model,
            vec![good[1].clone(), good[0].clone(), good[2].clone()],
        ))
        .unwrap();
    assert!(model.queued_incoming_ack(handle(100)).is_some());
}

#[test]
fn queue_refuses_wrong_receipt_session_nonce_and_stale_session() {
    let changes: [fn(&mut IncomingAckQueueBatch); 4] = [
        |b| b.incoming_claim = handle(99),
        |b| b.pending_ack_nonce = nonce(42),
        |b| b.ratchet.handle = handle(122),
        |b| {
            b.ratchet.expected_version = 2;
            b.ratchet.new_version = 3;
        },
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let mut model = received();
        let mut batch = queue();
        change(&mut batch);
        refused(
            &mut model,
            queue_changes(&batch),
            if index == 3 {
                RepositoryError::StaleRatchetState
            } else {
                RepositoryError::InvalidIncomingCommit
            },
        );
    }
    let mut absent = installed(true);
    refused(
        &mut absent,
        queue_changes(&queue()),
        RepositoryError::InvalidIncomingCommit,
    );
    let mut model = received();
    commit(&mut model, &subsequent());
    refused(
        &mut model,
        queue_changes(&queue()),
        RepositoryError::StaleRatchetState,
    );
    let mut current = queue();
    current.ratchet.expected_version = 2;
    current.ratchet.new_version = 3;
    apply_queue(&mut model, &current);
    assert_eq!(
        reopened(&model)
            .queued_incoming_ack(handle(100))
            .unwrap()
            .ratchet_version(),
        3
    );
}

#[test]
fn queue_rejects_same_obligation_again_without_allocating_fresh_nonces() {
    let mut model = queued();
    let record = model.queued_incoming_ack(handle(100)).unwrap().clone();
    let mut duplicate = queue();
    duplicate.ratchet.expected_version = 2;
    duplicate.ratchet.new_version = 3;
    duplicate.ratchet.state_aead_nonce = Some(nonce(62));
    duplicate.result_nonce = nonce(63);
    duplicate.outbox = ack_outbox(181);
    duplicate.attempt.operation_id = duplicate.outbox.submission().durable_operation_id();
    duplicate.attempt.exact_outer = duplicate.outbox.submission().clone();
    refused(
        &mut model,
        queue_changes(&duplicate),
        RepositoryError::InvalidIncomingCommit,
    );
    assert_eq!(model.queued_incoming_ack(handle(100)), Some(&record));
    assert!(!model.has_state_aead_nonce(nonce(62)));
    assert!(!model.has_state_aead_nonce(nonce(63)));
}

fn persist_attempt(model: &mut RepositoryContractModel, operation: u8, attempt_nonce: u8) {
    let outbox = ack_outbox(operation);
    let attempt = DeliveryAttempt::new(
        outbox.submission().durable_operation_id(),
        1,
        AttemptNonce::from_opaque_bytes([attempt_nonce; 12]).unwrap(),
        outbox.submission().clone(),
    )
    .unwrap();
    model
        .transact(canonical(
            model,
            vec![
                RepositoryMutation::PutOutboxIntent(outbox),
                RepositoryMutation::PutDeliveryAttempt(attempt),
            ],
        ))
        .unwrap();
}

#[test]
fn queue_collision_rolls_back_ratchet_outbox_and_both_state_nonce_claims() {
    for (operation, attempt_nonce, error) in [
        (180, 71, RepositoryError::InvalidIncomingCommit),
        (181, 70, RepositoryError::NonceReuse),
    ] {
        let mut model = received();
        persist_attempt(&mut model, operation, attempt_nonce);
        reopened(&model);
        refused(&mut model, queue_changes(&queue()), error);
        assert_eq!(model.ratchet_version(handle(102)), Some(1));
        assert!(!model.has_state_aead_nonce(nonce(60)));
        assert!(!model.has_state_aead_nonce(nonce(61)));
        assert!(model.queued_incoming_ack(handle(100)).is_none());
        assert_eq!(model.outbox.len(), 1);
        assert_eq!(model.attempts.len(), 1);
    }
    for used in [60, 61] {
        let mut model = received();
        model
            .transact(canonical(
                &model,
                vec![RepositoryMutation::ClaimStateAeadNonce(nonce(used))],
            ))
            .unwrap();
        refused(
            &mut model,
            queue_changes(&queue()),
            RepositoryError::StateAeadNonceReuse,
        );
        assert_no_delivery(&model);
    }
}

#[test]
fn queue_stale_anchor_refusal_precedes_all_effects() {
    let mut model = received();
    let stale = canonical(&model, queue_changes(&queue()));
    model
        .transact(canonical(
            &model,
            vec![RepositoryMutation::ClaimReplay(handle(190))],
        ))
        .unwrap();
    let before = snapshot(&model);
    assert_eq!(model.transact(stale), Err(RepositoryError::StaleGeneration));
    unchanged(&model, &before);
    apply_queue(&mut model, &queue());
}

fn erase_received_content(model: &mut RepositoryContractModel) {
    model
        .transact(canonical(
            model,
            vec![
                RepositoryMutation::ClaimStateAeadNonce(nonce(80)),
                RepositoryMutation::CryptoEraseRecoveredOwned {
                    target: handle(101),
                    expected_wrapping_nonce: nonce(30),
                    tombstone: TombstoneRecord::new(handle(101), sealed(160)),
                    tombstone_nonce: nonce(80),
                },
            ],
        ))
        .unwrap();
}

#[test]
fn queue_and_owned_deletion_retain_both_receipts_in_either_order() {
    for delete_first in [false, true] {
        let mut model = received();
        let incoming = model.incoming_commit(handle(100)).unwrap().clone();
        if delete_first {
            erase_received_content(&mut model);
        }
        let applied = apply_queue(&mut model, &queue());
        let queued = model.queued_incoming_ack(handle(100)).unwrap().clone();
        if !delete_first {
            erase_received_content(&mut model);
        }
        let model = reopened(&model);
        assert!(model.encrypted_content(handle(101)).is_none());
        assert!(model.has_tombstone(handle(101)));
        assert_eq!(model.incoming_commit(handle(100)), Some(&incoming));
        assert_eq!(model.queued_incoming_ack(handle(100)), Some(&queued));
        assert_eq!(queued.contract_commit(), applied);
        assert_eq!(
            model.exact_attempt(queued.operation_id(), 1),
            Some(queue().attempt.exact_outer())
        );
    }
}

#[test]
fn queue_tag31_is_exact_and_round_trips_to_the_same_model() {
    let source = received();
    let transaction = canonical(&source, queue_changes(&queue()));
    let encoded = encode_transaction_v1(source.profile(), &transaction).unwrap();
    let expected = wire_transaction(&source, 31, &queue_payload(&queue()));
    assert!(
        encoded.as_bytes() == expected,
        "tag-31 fixed projection differs"
    );
    let decoded = decode_transaction_v1(&expected, source.profile()).unwrap();
    let exact = encode_transaction_v1(source.profile(), &decoded)
        .unwrap()
        .as_bytes()
        == expected;
    assert!(exact, "queue transaction changed canonical bytes");
    let mut via_wire = source.clone();
    let committed = via_wire.transact(decoded).unwrap();
    let mut direct = source;
    assert_eq!(apply_queue(&mut direct, &queue()), committed);
    unchanged(&via_wire, &snapshot(&direct));
    reopened(&via_wire);
}

#[test]
fn queue_codec_refuses_rehashed_malformed_fields_and_every_truncation() {
    let model = received();
    let original = queue_payload(&queue());
    let result_start = original.len() - 12 - 32 - 4;
    let mut malformed = Vec::new();
    let field_changes: [fn(&mut IncomingAckQueueBatch); 5] = [
        |b| b.outbox.expected_device_acknowledgements = 1,
        |b| b.attempt.sequence = 2,
        |b| b.attempt.operation_id = ack_outbox(181).submission().durable_operation_id(),
        |b| b.attempt.exact_outer = ack_outbox(181).submission().clone(),
        |b| {
            b.ratchet.expected_version = 0;
            b.ratchet.new_version = 1;
        },
    ];
    for change in field_changes {
        let mut batch = queue();
        change(&mut batch);
        malformed.push(queue_payload(&batch));
    }
    for count in [0_u32, 4_097, u32::MAX] {
        let mut payload = original.clone();
        payload[result_start..result_start + 4].copy_from_slice(&count.to_be_bytes());
        malformed.push(payload);
    }
    let mut zero_claim = original.clone();
    zero_claim[..32].fill(0);
    malformed.push(zero_claim);
    let mut alias = original.clone();
    let end = alias.len();
    alias[end - 12..].copy_from_slice(&nonce(60).as_bytes());
    malformed.push(alias);
    let mut trailing = original.clone();
    trailing.push(0);
    malformed.push(trailing);
    for payload in malformed {
        assert!(
            decode_transaction_v1(&wire_transaction(&model, 31, &payload), model.profile())
                .is_err()
        );
    }
    assert!(
        decode_transaction_v1(&wire_transaction(&model, 32, &original), model.profile()).is_err()
    );
    let valid = wire_transaction(&model, 31, &original);
    for end in 0..valid.len() {
        assert!(decode_transaction_v1(&valid[..end], model.profile()).is_err());
    }
    assert!(decode_transaction_v1(&valid, model.profile()).is_ok());
}

#[test]
fn queue_extension5_exact_bytes_preserve_older_snapshot_endings() {
    let model = queued();
    let base = without_queue(&model);
    let record = queue_record_bytes(handle(100), model.queued_incoming_ack(handle(100)).unwrap());
    let expected = snapshot_with_records(&base, &[record]);
    assert!(
        snapshot(&model).as_bytes() == expected,
        "extension-5 fixed projection differs"
    );
    unchanged(
        &decode_snapshot_v1(&expected, model.profile()).unwrap(),
        &snapshot(&model),
    );
    let old = decode_snapshot_v1(&base, model.profile()).unwrap();
    let exact = snapshot(&old).as_bytes() == base;
    assert!(exact, "legacy snapshot changed canonical bytes");
    assert!(old.queued_incoming_ack(handle(100)).is_none());
    for older in [empty(), installed(false), installed(true), received()] {
        let bytes = snapshot(&older);
        let restored = decode_snapshot_v1(bytes.as_bytes(), older.profile()).unwrap();
        unchanged(&restored, &bytes);
        assert!(restored.queued_incoming_acks.is_empty());
    }
}

#[test]
fn queue_snapshot_refuses_bad_bounds_ordering_and_all_partial_extensions() {
    let model = queued();
    let base = without_queue(&model);
    let record = queue_record_bytes(handle(100), model.queued_incoming_ack(handle(100)).unwrap());
    let full = snapshot_with_records(&base, std::slice::from_ref(&record));
    for end in base.len() + 1..full.len() {
        assert!(decode_snapshot_v1(&full[..end], model.profile()).is_err());
    }
    for count in [
        0_u32,
        u32::try_from(MAX_INCOMING_COMMITS).unwrap() + 1,
        u32::MAX,
    ] {
        let mut bytes = base.clone();
        bytes.push(5);
        bytes.extend(count.to_be_bytes());
        bytes.extend(&record);
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
    for tag in [0, 3, 4, 6, 255] {
        let mut bytes = full.clone();
        bytes[base.len()] = tag;
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
    for length in [0_u32, 4_097, u32::MAX] {
        let mut altered = record.clone();
        altered[84..88].copy_from_slice(&length.to_be_bytes());
        assert!(
            decode_snapshot_v1(&snapshot_with_records(&base, &[altered]), model.profile()).is_err()
        );
    }
    let mut trailing = full.clone();
    trailing.push(0);
    assert!(decode_snapshot_v1(&trailing, model.profile()).is_err());
    for older in [empty(), installed(false), installed(true)] {
        let bytes =
            snapshot_with_records(snapshot(&older).as_bytes(), std::slice::from_ref(&record));
        assert!(decode_snapshot_v1(&bytes, older.profile()).is_err());
    }
    assert!(decode_snapshot_v1(&full, model.profile()).is_ok());
}

#[test]
fn queue_snapshot_records_are_sorted_unique_and_not_interchangeable() {
    let mut model = queued();
    let mut second_receive = subsequent();
    second_receive.ratchet.expected_version = 2;
    second_receive.ratchet.new_version = 3;
    commit(&mut model, &second_receive);
    let mut second = queue();
    second.incoming_claim = handle(90);
    second.pending_ack_nonce = nonce(42);
    second.ratchet.expected_version = 3;
    second.ratchet.new_version = 4;
    second.ratchet.state_aead_nonce = Some(nonce(62));
    second.result_nonce = nonce(63);
    second.outbox = ack_outbox(181);
    second.attempt = DeliveryAttempt::new(
        second.outbox.submission().durable_operation_id(),
        1,
        AttemptNonce::from_opaque_bytes([71; 12]).unwrap(),
        second.outbox.submission().clone(),
    )
    .unwrap();
    apply_queue(&mut model, &second);
    let records: Vec<_> = [90, 100]
        .into_iter()
        .map(|id| queue_record_bytes(handle(id), model.queued_incoming_ack(handle(id)).unwrap()))
        .collect();
    let base = without_queue(&model);
    let valid = snapshot_with_records(&base, &records);
    let exact = snapshot(&model).as_bytes() == valid;
    assert!(exact, "queue snapshot changed canonical bytes");
    for wrong in [
        vec![records[0].clone(), records[0].clone()],
        vec![records[1].clone(), records[0].clone()],
    ] {
        assert!(
            decode_snapshot_v1(&snapshot_with_records(&base, &wrong), model.profile()).is_err()
        );
    }
    assert_eq!(reopened(&model).queued_incoming_acks.len(), 2);
}

#[test]
fn queue_snapshot_validation_rejects_independent_record_and_outbox_tampering() {
    let source = queued();
    let changes: [fn(&mut RepositoryContractModel); 13] = [
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .incoming_claim = handle(99);
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .pending_ack_nonce = nonce(42);
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .ratchet_version = 1;
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .ratchet_version = 3;
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .result_nonce = nonce(32);
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .result_nonce = nonce(99);
        },
        |m| {
            m.state_aead_nonces.remove(&nonce(61));
        },
        |m| {
            m.queued_incoming_acks.get_mut(&handle(100)).unwrap().commit =
                m.incoming_commits[&handle(100)].commit;
        },
        |m| m.outbox.clear(),
        |m| m.attempts.clear(),
        |m| {
            m.outbox
                .values_mut()
                .next()
                .unwrap()
                .expected_device_acknowledgements = 1;
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .operation = ack_outbox(181).submission().durable_operation_id();
        },
        |m| {
            m.queued_incoming_acks
                .get_mut(&handle(100))
                .unwrap()
                .sealed_result = SealedState::from_sealed_bytes(&vec![0x73; 4_097]).unwrap();
        },
    ];
    for change in changes {
        let mut altered = source.clone();
        change(&mut altered);
        assert_eq!(
            encode_snapshot_v1(&altered).err(),
            Some(RepositoryError::InvalidSnapshotEncoding)
        );
    }
    reopened(&source);
    let mut only_queue = empty();
    only_queue.queued_incoming_acks = source.queued_incoming_acks;
    assert!(!only_queue.target_state_is_empty_except_offer_and_nonces());
    assert!(encode_snapshot_v1(&only_queue).is_err());
}
