//! Synthetic sealed persistence contracts, not ACK authentication or durability.

use crate::*;
use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn handle(byte: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn nonce(byte: u8) -> StateAeadNonce {
    StateAeadNonce::from_opaque_bytes([byte; 12]).unwrap()
}

fn sealed(byte: u8) -> SealedState {
    SealedState::from_sealed_bytes(&[byte; 32]).unwrap()
}

fn operation(byte: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
}

fn credit(byte: u8) -> OpaqueAckClaim {
    OpaqueAckClaim::from_opaque_bytes([byte; 32]).unwrap()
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
    changes: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(model.profile(), model.anchor(), changes).unwrap()
}

fn apply(model: &mut RepositoryContractModel, changes: Vec<RepositoryMutation>) -> ContractCommit {
    model.transact(transaction(model, changes)).unwrap()
}

fn snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(model).unwrap().as_bytes().to_vec()
}

fn restart(model: &RepositoryContractModel) -> RepositoryContractModel {
    let bytes = snapshot(model);
    let restored = decode_snapshot_v1(&bytes, model.profile()).unwrap();
    assert!(
        snapshot(&restored) == bytes,
        "synthetic snapshot changed on restart"
    );
    assert_eq!(restored.anchor(), model.anchor());
    restored
}

fn refuse(model: &mut RepositoryContractModel, changes: Vec<RepositoryMutation>) {
    let before = snapshot(model);
    let anchor = model.anchor();
    assert!(model.transact(transaction(model, changes)).is_err());
    assert_eq!(model.anchor(), anchor);
    assert!(
        snapshot(model) == before,
        "refusal changed synthetic snapshot"
    );
}

fn outbox(id: u8, expected: u16) -> OutboxIntent {
    let route = [181; 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![182; 32],
        )
        .unwrap(),
    )
    .unwrap();
    OutboxIntent::new(
        SealedSubmission::new(
            operation(id),
            OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(10_000).unwrap(),
            ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
        )
        .unwrap(),
        expected,
    )
}

fn context(id: u8) -> SentEventAckContext {
    SentEventAckContext::new(handle(id), nonce(id), sealed(id)).unwrap()
}

fn event_changes(id: u8, bound: bool, expected: u16) -> Vec<RepositoryMutation> {
    let outgoing = outbox(id, expected);
    let attempt = DeliveryAttempt::new(
        operation(id),
        1,
        AttemptNonce::from_opaque_bytes([id; 12]).unwrap(),
        outgoing.submission().clone(),
    )
    .unwrap();
    let mut changes = vec![
        RepositoryMutation::ClaimReplay(handle(id)),
        RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
            handle(id),
            sealed(41),
            sealed(42),
        )),
        RepositoryMutation::PutOutboxIntent(outgoing),
        RepositoryMutation::PutDeliveryAttempt(attempt),
        RepositoryMutation::RecordEventCommit(
            EventCommitIntent::new(handle(id), handle(id), [id; 32], vec![operation(id)]).unwrap(),
        ),
    ];
    if bound {
        changes.push(RepositoryMutation::ClaimStateAeadNonce(nonce(id)));
        changes.push(RepositoryMutation::RecordSentEventAckContext(context(id)));
    }
    changes
}

fn sent() -> RepositoryContractModel {
    let mut model = empty();
    apply(&mut model, event_changes(20, true, 1));
    apply(
        &mut model,
        vec![
            RepositoryMutation::ConsumePrekey(handle(31)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(30)),
            RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new_coupled(
                    handle(30),
                    0,
                    1,
                    sealed(30),
                    nonce(30),
                    Some(handle(31)),
                )
                .unwrap(),
            ),
        ],
    );
    restart(&model)
}

fn batch() -> ReceivedDeviceAckBatch {
    ReceivedDeviceAckBatch::new(
        handle(50),
        [51; 32],
        handle(20),
        operation(20),
        credit(52),
        RatchetAdvance::new_coupled(handle(30), 1, 2, sealed(53), nonce(54), None).unwrap(),
        sealed(55),
        nonce(56),
    )
    .unwrap()
}

fn reconstruct(value: ReceivedDeviceAckBatch) -> Result<ReceivedDeviceAckBatch, RepositoryError> {
    ReceivedDeviceAckBatch::new(
        value.replay,
        value.request_digest,
        value.event,
        value.operation,
        value.device_claim,
        value.ratchet,
        value.result,
        value.result_nonce,
    )
}

fn receive_changes(value: &ReceivedDeviceAckBatch) -> Vec<RepositoryMutation> {
    vec![
        RepositoryMutation::ClaimStateAeadNonce(value.ratchet.state_aead_nonce.unwrap()),
        RepositoryMutation::ClaimStateAeadNonce(value.result_nonce),
        RepositoryMutation::CommitReceivedDeviceAck(Box::new(value.clone())),
    ]
}

fn received() -> RepositoryContractModel {
    let mut model = sent();
    apply(&mut model, receive_changes(&batch()));
    restart(&model)
}

fn many_received() -> RepositoryContractModel {
    let mut model = empty();
    apply(
        &mut model,
        vec![
            RepositoryMutation::ConsumePrekey(handle(201)),
            RepositoryMutation::ClaimStateAeadNonce(nonce(200)),
            RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new_coupled(
                    handle(200),
                    0,
                    1,
                    sealed(200),
                    nonce(200),
                    Some(handle(201)),
                )
                .unwrap(),
            ),
        ],
    );
    for id in 1..=33_u8 {
        apply(&mut model, event_changes(id, true, 1));
        let batch = ReceivedDeviceAckBatch::new(
            handle(160 + id),
            [id; 32],
            handle(id),
            operation(id),
            credit(id),
            RatchetAdvance::new_coupled(
                handle(200),
                u64::from(id),
                u64::from(id) + 1,
                sealed(id),
                nonce(80 + id),
                None,
            )
            .unwrap(),
            sealed(id),
            nonce(120 + id),
        )
        .unwrap();
        apply(&mut model, receive_changes(&batch));
    }
    restart(&model)
}

#[test]
fn receipt_pages_are_bounded_exclusive_and_complete_after_reopen() {
    let model = many_received();
    let before = snapshot(&model);
    let expected = model.anchor();
    let mut cursor = None;
    let mut all = Vec::new();
    for length in [16, 16, 1, 0] {
        let page: Vec<_> = model
            .received_device_ack_page(expected, cursor)
            .unwrap()
            .collect();
        assert_eq!(page.len(), length);
        if let Some(last) = page.last() {
            cursor = Some(*last);
        }
        all.extend(page);
    }
    assert_eq!(all, (161..=193).map(handle).collect::<Vec<_>>());
    assert_eq!(all, model.received_device_ack_handles().collect::<Vec<_>>());
    let mut gap = [176; 32];
    gap[31] = 177;
    let gap = OpaqueStateHandle::from_opaque_bytes(gap).unwrap();
    assert_eq!(
        model
            .received_device_ack_page(expected, Some(gap))
            .unwrap()
            .collect::<Vec<_>>(),
        (177..=192).map(handle).collect::<Vec<_>>()
    );
    assert_eq!(
        model
            .received_device_ack_page(expected, Some(handle(255)))
            .unwrap()
            .count(),
        0
    );
    assert_eq!(snapshot(&model), before);
}

#[test]
fn receipt_page_anchor_change_refuses_instead_of_silently_resuming() {
    let mut model = received();
    let expected = model.anchor();
    let first: Vec<_> = model
        .received_device_ack_page(expected, None)
        .unwrap()
        .collect();
    assert_eq!(first, vec![handle(50)]);
    let original = snapshot(&model);
    for wrong in [
        StoreAnchor::new(
            expected.generation(),
            WriterEpoch::from_opaque_bytes([99; 16]).unwrap(),
            expected.tip(),
        ),
        StoreAnchor::new(
            expected.generation(),
            expected.writer_epoch(),
            AuthenticatedStoreTip::from_opaque_bytes([99; 32]).unwrap(),
        ),
    ] {
        assert!(matches!(
            model.received_device_ack_page(wrong, None),
            Err(RepositoryError::ForkOrRollback)
        ));
    }
    assert_eq!(snapshot(&model), original);
    apply(
        &mut model,
        vec![RepositoryMutation::ClaimReplay(handle(90))],
    );
    let before = snapshot(&model);
    assert!(matches!(
        model.received_device_ack_page(expected, Some(first[0])),
        Err(RepositoryError::ForkOrRollback)
    ));
    assert_eq!(snapshot(&model), before);
    let model = empty();
    assert_eq!(
        model
            .received_device_ack_page(model.anchor(), None)
            .unwrap()
            .count(),
        0
    );
}

fn length_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
    output.extend(bytes);
}

fn anchor_bytes(output: &mut Vec<u8>, anchor: StoreAnchor) {
    output.extend(anchor.generation().get().to_be_bytes());
    output.extend(anchor.writer_epoch().as_bytes());
    output.extend(anchor.tip().as_bytes());
}

fn context_bytes(value: &SentEventAckContext) -> Vec<u8> {
    let mut bytes = value.event.as_bytes().to_vec();
    bytes.extend(value.nonce.as_bytes());
    length_bytes(&mut bytes, value.sealed.as_bytes());
    bytes
}

// Independent fixed tag-33 projection, not the runtime encoder.
fn batch_bytes(value: &ReceivedDeviceAckBatch) -> Vec<u8> {
    let mut bytes = value.replay.as_bytes().to_vec();
    bytes.extend(value.request_digest);
    bytes.extend(value.event.as_bytes());
    bytes.extend(value.operation.as_bytes());
    bytes.extend(value.device_claim.as_bytes());
    bytes.extend(value.ratchet.handle.as_bytes());
    bytes.extend(value.ratchet.expected_version.to_be_bytes());
    bytes.extend(value.ratchet.new_version.to_be_bytes());
    length_bytes(&mut bytes, value.ratchet.sealed_state.as_bytes());
    bytes.push(1);
    bytes.extend(value.ratchet.state_aead_nonce.unwrap().as_bytes());
    bytes.push(0);
    length_bytes(&mut bytes, value.result.as_bytes());
    bytes.extend(value.result_nonce.as_bytes());
    bytes
}

// Recompute the enclosing tip so malformed-field refusal is not a hash mismatch.
fn frame(model: &RepositoryContractModel, tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = 1_u32.to_be_bytes().to_vec();
    body.push(tag);
    length_bytes(&mut body, payload);
    let mut prefix = model.profile().schema_version().to_be_bytes().to_vec();
    prefix.extend(model.profile().wire_profile().to_be_bytes());
    anchor_bytes(&mut prefix, model.anchor());
    let mut hash = Sha256::new();
    hash.update(b"wobbegong/repository-transaction-tip/v1\0");
    hash.update(&prefix);
    hash.update(u64::try_from(body.len()).unwrap().to_be_bytes());
    hash.update(&body);
    let mut wire = b"WBGRTX01".to_vec();
    wire.extend(prefix);
    wire.extend(hash.finalize());
    wire.extend(body);
    wire
}

fn sent_record_bytes(record: &SentEventAckRecord) -> Vec<u8> {
    let mut bytes = context_bytes(&record.context);
    anchor_bytes(&mut bytes, record.commit.anchor());
    bytes
}

fn received_record_bytes(record: &ReceivedDeviceAckRecord) -> Vec<u8> {
    let mut bytes = record.replay.as_bytes().to_vec();
    bytes.extend(record.request_digest);
    bytes.extend(record.event.as_bytes());
    bytes.extend(record.operation.as_bytes());
    bytes.extend(record.device_claim.as_bytes());
    bytes.extend(record.ratchet.as_bytes());
    bytes.extend(record.version.to_be_bytes());
    length_bytes(&mut bytes, record.result.as_bytes());
    bytes.extend(record.result_nonce.as_bytes());
    anchor_bytes(&mut bytes, record.commit.anchor());
    bytes
}

fn old_ending(model: &RepositoryContractModel) -> Vec<u8> {
    let mut old = model.clone();
    old.sent_event_ack_contexts.clear();
    old.received_device_acks.clear();
    snapshot(&old)
}

fn extension(base: &[u8], sent: &[Vec<u8>], received: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = base.to_vec();
    bytes.push(6);
    bytes.extend(u32::try_from(sent.len()).unwrap().to_be_bytes());
    for record in sent {
        bytes.extend(record);
    }
    bytes.extend(u32::try_from(received.len()).unwrap().to_be_bytes());
    for record in received {
        bytes.extend(record);
    }
    bytes
}

#[test]
fn constructors_pin_exact_bounds_and_redacted_debug() {
    assert_eq!(MAX_SENT_ACK_CONTEXT_BYTES, 16_384);
    assert_eq!(MAX_RECEIVED_ACK_RESULT_BYTES, 4_096);
    let maximum = SentEventAckContext::new(
        handle(20),
        nonce(20),
        SealedState::from_sealed_bytes(&vec![71; 16_384]).unwrap(),
    )
    .unwrap();
    assert_eq!(maximum.nonce(), nonce(20));
    assert_eq!(maximum.sealed_context().as_bytes().len(), 16_384);
    assert_eq!(format!("{maximum:?}"), "SentEventAckContext([REDACTED])");
    assert!(
        SentEventAckContext::new(
            handle(20),
            nonce(20),
            SealedState::from_sealed_bytes(&vec![71; 16_385]).unwrap(),
        )
        .is_err()
    );
    let mut value = batch();
    value.result = SealedState::from_sealed_bytes(&vec![72; 4_096]).unwrap();
    let value = reconstruct(value).unwrap();
    assert_eq!(format!("{value:?}"), "ReceivedDeviceAckBatch([REDACTED])");
    let mut model = sent();
    apply(&mut model, receive_changes(&value));
    let record = model.received_device_ack(handle(50)).unwrap();
    assert_eq!(record.sealed_result().as_bytes().len(), 4_096);
    assert_eq!(format!("{record:?}"), "ReceivedDeviceAckRecord([REDACTED])");
    restart(&model);
    let mut oversized = batch();
    oversized.result = SealedState::from_sealed_bytes(&vec![72; 4_097]).unwrap();
    assert!(reconstruct(oversized).is_err());
    assert!(SealedState::from_sealed_bytes(&[]).is_err());
}

#[test]
fn received_constructor_refuses_bootstrap_skips_uncoupled_or_reused_nonces() {
    let changes: [fn(&mut ReceivedDeviceAckBatch); 7] = [
        |b| b.request_digest = [0; 32],
        |b| {
            b.ratchet.expected_version = 0;
            b.ratchet.new_version = 1;
        },
        |b| b.ratchet.new_version = 3,
        |b| b.ratchet.expected_version = u64::MAX,
        |b| b.ratchet.state_aead_nonce = None,
        |b| b.ratchet.first_use_prekey_claim = Some(handle(80)),
        |b| b.result_nonce = nonce(54),
    ];
    for change in changes {
        let mut value = batch();
        change(&mut value);
        assert_eq!(
            reconstruct(value),
            Err(RepositoryError::InvalidIncomingCommit)
        );
    }
    assert!(reconstruct(batch()).is_ok());
}

#[test]
fn sent_context_requires_new_event_and_fresh_nonce_in_order() {
    let mut model = empty();
    let valid = event_changes(20, true, 1);
    let mut missing_nonce = valid.clone();
    missing_nonce.remove(5);
    refuse(&mut model, missing_nonce);
    let mut before_nonce = valid.clone();
    before_nonce.swap(5, 6);
    refuse(&mut model, before_nonce);
    let mut before_event = valid.clone();
    before_event.swap(4, 6);
    refuse(&mut model, before_event);
    let mut duplicate = valid.clone();
    duplicate.push(RepositoryMutation::RecordSentEventAckContext(context(20)));
    refuse(&mut model, duplicate);
    let mut wrong_event = valid.clone();
    wrong_event[6] = RepositoryMutation::RecordSentEventAckContext(context(21));
    refuse(&mut model, wrong_event);
    apply(
        &mut model,
        vec![RepositoryMutation::ClaimStateAeadNonce(nonce(20))],
    );
    refuse(&mut model, valid);
    let mut positive = empty();
    let commit = apply(&mut positive, event_changes(20, true, 1));
    assert_eq!(
        positive.event_commit(handle(20)).unwrap().contract_commit(),
        commit
    );
    assert_eq!(
        positive.sent_event_ack_context(handle(20)),
        Some(&context(20))
    );
    restart(&positive);
}

#[test]
fn legacy_event_cannot_be_retrofitted_with_a_context() {
    let mut model = empty();
    apply(&mut model, event_changes(20, false, 1));
    assert!(model.sent_event_ack_context(handle(20)).is_none());
    refuse(
        &mut model,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(20)),
            RepositoryMutation::RecordSentEventAckContext(context(20)),
        ],
    );
    refuse(&mut model, event_changes(20, true, 1));
    restart(&model);
}

#[test]
fn legacy_credit_cannot_bypass_a_bound_event_even_in_its_creation_transaction() {
    let legacy = RepositoryMutation::RecordVerifiedDeviceAck {
        operation_id: operation(20),
        claim: credit(52),
    };
    let mut model = empty();
    let mut changes = event_changes(20, true, 1);
    changes.push(legacy.clone());
    refuse(&mut model, changes);
    let mut changes = event_changes(20, true, 1);
    changes.insert(4, legacy.clone());
    refuse(&mut model, changes);
    let mut model = sent();
    refuse(&mut model, vec![legacy.clone()]);
    let mut old = empty();
    apply(&mut old, event_changes(20, false, 1));
    apply(&mut old, vec![legacy]);
    assert_eq!(old.verified_device_ack_count(operation(20)), 1);
    restart(&old);
}

#[test]
fn receive_is_one_atomic_ratchet_replay_credit_and_original_receipt() {
    let mut model = sent();
    let old_event = model.event_commit(handle(20)).unwrap().clone();
    let old_content = model.encrypted_content(handle(20)).unwrap().clone();
    let old_outbox = model.outbox.clone();
    let old_attempts = model.attempts.clone();
    let before = snapshot(&model);
    let prepared = transaction(&model, receive_changes(&batch()));
    assert!(snapshot(&model) == before, "synthetic snapshot changed");
    let encoded = encode_transaction_v1(model.profile(), &prepared).unwrap();
    let decoded = decode_transaction_v1(encoded.as_bytes(), model.profile()).unwrap();
    let commit = model.transact(decoded).unwrap();
    let record = model.received_device_ack(handle(50)).unwrap().clone();
    assert_eq!(record.event_claim(), handle(20));
    assert_eq!(record.operation_id(), operation(20));
    assert_eq!(record.device_claim(), credit(52));
    assert_eq!(record.ratchet_handle(), handle(30));
    assert_eq!(record.ratchet_version(), 2);
    assert_eq!(record.result_nonce(), nonce(56));
    assert_eq!(record.sealed_result(), &sealed(55));
    assert!(record.matches_request_digest([51; 32]));
    assert!(!record.matches_request_digest([0; 32]));
    assert_eq!(record.contract_commit(), commit);
    assert_eq!(model.ratchet_version(handle(30)), Some(2));
    assert_eq!(model.ratchet_state(handle(30)), Some(&sealed(53)));
    assert!(model.ratchet_claims_coupled(handle(30), handle(31), nonce(54)));
    assert!(model.replay_claims.contains(&handle(50)));
    assert!(model.has_state_aead_nonce(nonce(56)));
    assert_eq!(model.verified_device_ack_count(operation(20)), 1);
    assert_eq!(
        model.received_device_ack_handles().collect::<Vec<_>>(),
        vec![handle(50)]
    );
    assert_eq!(model.event_commit(handle(20)), Some(&old_event));
    assert_eq!(model.encrypted_content(handle(20)), Some(&old_content));
    assert_eq!(model.outbox, old_outbox);
    assert_eq!(model.attempts, old_attempts);
    assert!(model.incoming_commits.is_empty());
    assert!(model.queued_incoming_acks.is_empty());
    let mut restored = restart(&model);
    apply(
        &mut restored,
        vec![RepositoryMutation::ClaimReplay(handle(90))],
    );
    assert_eq!(restored.received_device_ack(handle(50)), Some(&record));
    refuse(&mut restored, receive_changes(&batch()));
    restart(&restored);
}

#[test]
fn receive_requires_exact_two_fresh_claims_before_the_only_batch() {
    let valid = receive_changes(&batch());
    let mut invalid = Vec::new();
    for index in 0..2 {
        let mut changes = valid.clone();
        changes.remove(index);
        invalid.push(changes);
    }
    let mut duplicate = valid.clone();
    duplicate[1] = duplicate[0].clone();
    invalid.push(duplicate);
    let mut late = valid.clone();
    late.swap(1, 2);
    invalid.push(late);
    let mut first = valid.clone();
    first.rotate_right(1);
    invalid.push(first);
    let mut extra = valid.clone();
    extra.push(RepositoryMutation::ClaimReplay(handle(90)));
    invalid.push(extra);
    let mut extra_nonce = valid.clone();
    extra_nonce.push(RepositoryMutation::ClaimStateAeadNonce(nonce(90)));
    invalid.push(extra_nonce);
    let mut duplicate_batch = valid.clone();
    duplicate_batch.push(valid[2].clone());
    invalid.push(duplicate_batch);
    for changes in invalid {
        refuse(&mut sent(), changes);
    }
    for used in [nonce(54), nonce(56)] {
        let mut model = sent();
        apply(
            &mut model,
            vec![RepositoryMutation::ClaimStateAeadNonce(used)],
        );
        refuse(&mut model, valid.clone());
    }
    let mut reversed_claims = valid;
    reversed_claims.swap(0, 1);
    let mut positive = sent();
    apply(&mut positive, reversed_claims);
    restart(&positive);
}

#[test]
fn dropped_or_stale_transaction_has_no_partial_effects() {
    let mut model = sent();
    let before = snapshot(&model);
    drop(transaction(&model, receive_changes(&batch())));
    assert!(snapshot(&model) == before, "synthetic snapshot changed");
    let stale = transaction(&model, receive_changes(&batch()));
    apply(
        &mut model,
        vec![RepositoryMutation::ClaimReplay(handle(90))],
    );
    let changed = snapshot(&model);
    assert_eq!(model.transact(stale), Err(RepositoryError::StaleGeneration));
    assert!(snapshot(&model) == changed, "synthetic snapshot changed");
    assert!(model.received_device_ack(handle(50)).is_none());
    assert_eq!(model.verified_device_ack_count(operation(20)), 0);
    assert_eq!(model.ratchet_version(handle(30)), Some(1));
    apply(&mut model, receive_changes(&batch()));
    restart(&model);
}

#[test]
fn missing_event_wrong_operation_replay_and_late_ratchet_cas_refuse_atomically() {
    let changes: [fn(&mut ReceivedDeviceAckBatch); 5] = [
        |b| b.event = handle(99),
        |b| b.operation = operation(99),
        |b| b.replay = handle(20),
        |b| b.ratchet.handle = handle(99),
        |b| {
            b.ratchet.expected_version = 2;
            b.ratchet.new_version = 3;
        },
    ];
    for change in changes {
        let mut value = batch();
        change(&mut value);
        let value = reconstruct(value).unwrap();
        refuse(&mut sent(), receive_changes(&value));
    }
    let mut model = sent();
    apply(&mut model, event_changes(21, true, 1));
    let mut wrong_operation = batch();
    wrong_operation.operation = operation(21);
    refuse(&mut model, receive_changes(&wrong_operation));
    apply(&mut model, receive_changes(&batch()));
    restart(&model);
}

#[test]
fn legacy_or_zero_ack_outbox_cannot_receive_a_device_credit() {
    for expected in [0, 2] {
        let mut model = sent();
        apply(&mut model, event_changes(21, true, expected));
        let mut value = batch();
        value.event = handle(21);
        value.operation = operation(21);
        refuse(&mut model, receive_changes(&value));
    }
    let mut model = sent();
    apply(&mut model, event_changes(21, false, 1));
    let mut value = batch();
    value.event = handle(21);
    value.operation = operation(21);
    refuse(&mut model, receive_changes(&value));
    assert!(model.sent_event_ack_context(handle(21)).is_none());
}

#[test]
fn one_operation_cannot_gain_a_second_credit_or_duplicate_digest() {
    let mut model = received();
    apply(&mut model, event_changes(21, true, 1));
    let mut next = batch();
    next.replay = handle(60);
    next.request_digest = [61; 32];
    next.device_claim = credit(62);
    next.ratchet =
        RatchetAdvance::new_coupled(handle(30), 2, 3, sealed(63), nonce(64), None).unwrap();
    next.result_nonce = nonce(66);
    refuse(&mut model, receive_changes(&next));
    next.event = handle(21);
    next.operation = operation(21);
    next.request_digest = [51; 32];
    refuse(&mut model, receive_changes(&next));
    next.request_digest = [61; 32];
    let commit = apply(&mut model, receive_changes(&next));
    assert_eq!(model.verified_device_ack_count(operation(20)), 1);
    assert_eq!(model.verified_device_ack_count(operation(21)), 1);
    assert_eq!(
        model
            .received_device_ack(handle(60))
            .unwrap()
            .contract_commit(),
        commit
    );
    restart(&model);
}

#[test]
fn deletion_retains_context_credit_and_original_received_receipt() {
    let mut model = received();
    let record = model.received_device_ack(handle(50)).unwrap().clone();
    let context = model.sent_event_ack_context(handle(20)).unwrap().clone();
    apply(
        &mut model,
        vec![RepositoryMutation::CryptoEraseOwned {
            target: handle(20),
            tombstone: TombstoneRecord::new(handle(20), sealed(90)),
        }],
    );
    let mut model = restart(&model);
    assert!(!model.has_content_material(handle(20)));
    assert!(model.has_tombstone(handle(20)));
    assert_eq!(model.sent_event_ack_context(handle(20)), Some(&context));
    assert_eq!(model.received_device_ack(handle(50)), Some(&record));
    assert_eq!(model.verified_device_ack_count(operation(20)), 1);
    refuse(&mut model, receive_changes(&batch()));
}

#[test]
fn transaction_tags_32_and_33_match_independent_projections() {
    let model = sent();
    for (tag, payload, mutation) in [
        (
            32,
            context_bytes(&context(20)),
            RepositoryMutation::RecordSentEventAckContext(context(20)),
        ),
        (
            33,
            batch_bytes(&batch()),
            RepositoryMutation::CommitReceivedDeviceAck(Box::new(batch())),
        ),
    ] {
        let expected = frame(&model, tag, &payload);
        let tx = transaction(&model, vec![mutation]);
        let actual = encode_transaction_v1(model.profile(), &tx).unwrap();
        assert!(actual.as_bytes() == expected, "transaction bytes changed");
        let restored = decode_transaction_v1(&expected, model.profile()).unwrap();
        assert!(
            encode_transaction_v1(model.profile(), &restored)
                .unwrap()
                .as_bytes()
                == expected,
            "restored transaction bytes changed"
        );
        // Structural decoding does not claim that a lone batch is a valid commit.
        refuse(&mut sent(), restored.mutations);
    }
}

#[test]
fn snapshot_received_replay_cannot_alias_an_existing_outgoing_event() {
    let model = received();
    let base = old_ending(&model);
    let sent: Vec<_> = model
        .sent_event_ack_contexts
        .values()
        .map(sent_record_bytes)
        .collect();
    let mut record = model.received_device_ack(handle(50)).unwrap().clone();
    record.replay = handle(20);
    assert!(model.replay_claims.contains(&record.replay));
    let malformed = extension(&base, &sent, &[received_record_bytes(&record)]);
    assert_eq!(
        decode_snapshot_v1(&malformed, model.profile()).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
    let mut altered = model.clone();
    altered.received_device_acks.clear();
    altered.received_device_acks.insert(record.replay, record);
    assert_eq!(
        encode_snapshot_v1(&altered).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
    restart(&model);
}

#[test]
fn new_transaction_frames_refuse_every_truncation_and_trailing_payload() {
    let model = sent();
    for (tag, payload) in [
        (32, context_bytes(&context(20))),
        (33, batch_bytes(&batch())),
    ] {
        let positive = frame(&model, tag, &payload);
        assert!(decode_transaction_v1(&positive, model.profile()).is_ok());
        for end in 0..payload.len() {
            assert!(
                decode_transaction_v1(&frame(&model, tag, &payload[..end]), model.profile())
                    .is_err()
            );
        }
        for end in 0..positive.len() {
            assert!(decode_transaction_v1(&positive[..end], model.profile()).is_err());
        }
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(decode_transaction_v1(&frame(&model, tag, &trailing), model.profile()).is_err());
        let mut trailing_frame = positive;
        trailing_frame.push(0);
        assert!(decode_transaction_v1(&trailing_frame, model.profile()).is_err());
        assert!(decode_transaction_v1(&frame(&model, 34, &payload), model.profile()).is_err());
    }
}

#[test]
fn snapshot_received_receipt_requires_the_retained_ratchet_nonce_coupling() {
    let original = received();
    let mut changed = original.clone();
    changed
        .ratchets
        .get_mut(&handle(30))
        .unwrap()
        .state_aead_nonce = None;
    let base = old_ending(&changed);
    let sent: Vec<_> = changed
        .sent_event_ack_contexts
        .values()
        .map(sent_record_bytes)
        .collect();
    let received: Vec<_> = changed
        .received_device_acks
        .values()
        .map(received_record_bytes)
        .collect();
    let malformed = extension(&base, &sent, &received);
    assert_eq!(
        decode_snapshot_v1(&malformed, changed.profile()).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
    assert_eq!(
        encode_snapshot_v1(&changed).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
    restart(&original);
}

#[test]
fn new_transaction_payload_bounds_options_and_required_fields_are_strict() {
    let model = sent();
    let context = context_bytes(&context(20));
    for length in [0_u32, 16_385, u32::MAX] {
        let mut malformed = context.clone();
        malformed[44..48].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            decode_transaction_v1(&frame(&model, 32, &malformed), model.profile()).err(),
            Some(RepositoryError::InvalidTransactionEncoding)
        );
    }
    let original = batch_bytes(&batch());
    assert_eq!(original.len(), 306);
    let mut cases = Vec::new();
    for range in [
        0..32,
        32..64,
        64..96,
        96..128,
        128..160,
        160..192,
        192..200,
        200..208,
    ] {
        let mut bytes = original.clone();
        bytes[range].fill(0);
        cases.push(bytes);
    }
    for offset in [244, 257] {
        let mut bytes = original.clone();
        bytes[offset] = 2;
        cases.push(bytes);
    }
    for length in [0_u32, 4_097, u32::MAX] {
        let mut bytes = original.clone();
        bytes[258..262].copy_from_slice(&length.to_be_bytes());
        cases.push(bytes);
    }
    let mut reused = original.clone();
    reused[294..306].copy_from_slice(&nonce(54).as_bytes());
    cases.push(reused);
    for bytes in cases {
        assert_eq!(
            decode_transaction_v1(&frame(&model, 33, &bytes), model.profile()).err(),
            Some(RepositoryError::InvalidTransactionEncoding)
        );
    }
    assert!(decode_transaction_v1(&frame(&model, 33, &original), model.profile()).is_ok());
}

#[test]
fn old_empty_snapshot_and_new_tail_six_have_exact_independent_bytes() {
    let model = empty();
    let mut expected = b"WBGRSP01".to_vec();
    expected.extend(1_u16.to_be_bytes());
    expected.extend(1_u16.to_be_bytes());
    anchor_bytes(&mut expected, model.anchor());
    expected.extend([0; 14 * 4]);
    assert!(snapshot(&model) == expected, "empty snapshot bytes changed");
    assert!(decode_snapshot_v1(&expected, model.profile()).is_ok());
    for model in [sent(), received()] {
        let base = old_ending(&model);
        let old = decode_snapshot_v1(&base, model.profile()).unwrap();
        assert!(snapshot(&old) == base, "legacy snapshot bytes changed");
        assert!(old.sent_event_ack_context(handle(20)).is_none());
        assert!(old.received_device_ack(handle(50)).is_none());
        let sent: Vec<_> = model
            .sent_event_ack_contexts
            .values()
            .map(sent_record_bytes)
            .collect();
        let received: Vec<_> = model
            .received_device_acks
            .values()
            .map(received_record_bytes)
            .collect();
        assert!(
            snapshot(&model) == extension(&base, &sent, &received),
            "snapshot tail changed"
        );
        restart(&model);
    }
}

#[test]
fn snapshot_tail_refuses_empty_missing_truncated_duplicate_unknown_and_reordered_records() {
    let mut model = received();
    apply(&mut model, event_changes(21, true, 1));
    let base = old_ending(&model);
    let sent: Vec<_> = model
        .sent_event_ack_contexts
        .values()
        .map(sent_record_bytes)
        .collect();
    let received: Vec<_> = model
        .received_device_acks
        .values()
        .map(received_record_bytes)
        .collect();
    let positive = extension(&base, &sent, &received);
    assert!(snapshot(&model) == positive, "snapshot tail changed");
    for end in base.len() + 1..positive.len() {
        assert!(decode_snapshot_v1(&positive[..end], model.profile()).is_err());
    }
    let mut cases = vec![
        extension(&base, &[], &[]),
        extension(&base, &[], &received),
        extension(&base, &[sent[0].clone(), sent[0].clone()], &received),
        extension(&base, &[sent[1].clone(), sent[0].clone()], &received),
        extension(&base, &sent, &[received[0].clone(), received[0].clone()]),
    ];
    let tail = &positive[base.len()..];
    let mut duplicate_tail = positive.clone();
    duplicate_tail.extend(tail);
    cases.push(duplicate_tail);
    let mut unknown = positive.clone();
    unknown[base.len()] = 7;
    cases.push(unknown);
    let mut extra = positive.clone();
    extra.push(0);
    cases.push(extra);
    let mut reordered_extension = positive;
    reordered_extension.push(5);
    reordered_extension.extend(0_u32.to_be_bytes());
    cases.push(reordered_extension);
    for bytes in cases {
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
}

#[test]
fn snapshot_record_fields_are_validated_beyond_structural_decoding() {
    let model = received();
    let base = old_ending(&model);
    let sent = model.sent_event_ack_contexts[&handle(20)].clone();
    let received = model.received_device_ack(handle(50)).unwrap().clone();
    let mutations: [fn(&mut ReceivedDeviceAckRecord); 12] = [
        |r| r.replay = handle(90),
        |r| r.request_digest = [0; 32],
        |r| r.event = handle(90),
        |r| r.operation = operation(90),
        |r| r.device_claim = credit(90),
        |r| r.ratchet = handle(90),
        |r| r.version = 1,
        |r| r.version = 3,
        |r| r.result_nonce = nonce(90),
        |r| r.result_nonce = nonce(20),
        |r| r.result_nonce = nonce(54),
        |r| {
            r.commit = ContractCommit {
                generation: StoreGeneration::new(1).unwrap(),
                anchor: empty().anchor(),
            }
        },
    ];
    for mutate in mutations {
        let mut changed = received.clone();
        mutate(&mut changed);
        let bytes = extension(
            &base,
            &[sent_record_bytes(&sent)],
            &[received_record_bytes(&changed)],
        );
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
    for changed_nonce in [nonce(54), nonce(90)] {
        let mut changed = sent.clone();
        changed.context.nonce = changed_nonce;
        let bytes = extension(
            &base,
            &[sent_record_bytes(&changed)],
            &[received_record_bytes(&received)],
        );
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
    let mut changed = sent.clone();
    changed.commit = received.commit;
    let bytes = extension(
        &base,
        &[sent_record_bytes(&changed)],
        &[received_record_bytes(&received)],
    );
    assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    restart(&model);
}

#[test]
fn snapshot_declared_bounds_fail_before_allocating_missing_records_or_sealed_values() {
    let model = received();
    let base = old_ending(&model);
    let sent = sent_record_bytes(&model.sent_event_ack_contexts[&handle(20)]);
    let received = received_record_bytes(model.received_device_ack(handle(50)).unwrap());
    let positive = extension(
        &base,
        std::slice::from_ref(&sent),
        std::slice::from_ref(&received),
    );
    let mut cases = Vec::new();
    for (offset, length) in [
        (
            base.len() + 1,
            u32::try_from(MAX_EVENT_COMMITS + 1).unwrap(),
        ),
        (base.len() + 5 + 44, 16_385),
        (
            base.len() + 5 + sent.len(),
            u32::try_from(MAX_OUTBOX_OPERATIONS + 1).unwrap(),
        ),
        (base.len() + 5 + sent.len() + 4 + 200, 4_097),
    ] {
        let mut bytes = positive.clone();
        bytes[offset..offset + 4].copy_from_slice(&length.to_be_bytes());
        cases.push(bytes);
    }
    for bytes in cases {
        assert!(decode_snapshot_v1(&bytes, model.profile()).is_err());
    }
    assert!(decode_snapshot_v1(&positive, model.profile()).is_ok());
}

#[test]
fn snapshot_credit_requires_the_matching_received_receipt() {
    let model = received();
    let base = old_ending(&model);
    let sent = sent_record_bytes(&model.sent_event_ack_contexts[&handle(20)]);
    assert!(decode_snapshot_v1(&extension(&base, &[sent], &[]), model.profile()).is_err());
    let mut invalid = model.clone();
    invalid.ack_claims.insert(operation(20), BTreeSet::new());
    assert_eq!(invalid.verified_device_ack_count(operation(20)), 0);
    assert!(encode_snapshot_v1(&invalid).is_err());
    let mut extra = model.clone();
    extra
        .ack_claims
        .get_mut(&operation(20))
        .unwrap()
        .insert(credit(90));
    assert!(encode_snapshot_v1(&extra).is_err());
    restart(&model);
}
