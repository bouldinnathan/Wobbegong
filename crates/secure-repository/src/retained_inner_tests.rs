//! Synthetic capsule persistence only; no endpoint authentication or native durability.

#[path = "route_failover_tests.rs"]
mod failover;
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

fn capsule() -> RetainedInnerCapsuleV1 {
    RetainedInnerCapsuleV1::new(handle(20), operation(20), nonce(70), sealed(71)).unwrap()
}
fn changes() -> Vec<RepositoryMutation> {
    let mut changes = event_changes(20, true, 1);
    changes.push(RepositoryMutation::ClaimStateAeadNonce(nonce(70)));
    changes.push(RepositoryMutation::RecordRetainedInnerV1(capsule()));
    changes
}

#[test]
fn restored_outbox_event_locator_preserves_original_commit_binding() {
    let mut model = empty();
    let stale = model.anchor();
    apply(&mut model, changes());
    let restored = restart(&model);
    let before = snapshot(&restored);
    assert_eq!(
        restored.outbox_event_claim_v1(restored.anchor(), operation(20)),
        Ok(Some(handle(20)))
    );
    assert_eq!(
        restored.outbox_event_claim_v1(restored.anchor(), operation(21)),
        Ok(None)
    );
    assert!(
        restored
            .outbox_event_claim_v1(stale, operation(20))
            .is_err()
    );
    assert_eq!(snapshot(&restored), before);
    let mut standalone = empty();
    apply(
        &mut standalone,
        vec![RepositoryMutation::PutOutboxIntent(outbox(21, 1))],
    );
    assert_eq!(
        restart(&standalone).outbox_event_claim_v1(standalone.anchor(), operation(21)),
        Ok(None)
    );
}
#[test]
fn retained_inner_atomic_roundtrip_and_legacy_absence() {
    let mut model = empty();
    assert!(model.has_no_records());
    let legacy = snapshot(&model);
    assert!(
        snapshot(&restart(&model)) == legacy,
        "legacy snapshot changed"
    );
    assert!(model.retained_inner_v1(operation(20)).is_none());
    let tx = transaction(&model, changes());
    let encoded = encode_transaction_v1(model.profile(), &tx).unwrap();
    let decoded = decode_transaction_v1(encoded.as_bytes(), model.profile()).unwrap();
    assert!(
        encode_transaction_v1(model.profile(), &decoded)
            .unwrap()
            .as_bytes()
            == encoded.as_bytes(),
        "sealed transaction changed"
    );
    model.transact(decoded).unwrap();
    let restored = restart(&model);
    assert!(!restored.has_no_records());
    assert_eq!(restored.retained_inner_v1(operation(20)), Some(&capsule()));
    assert!(format!("{:?}", capsule()).contains("[REDACTED]"));
    let mut legacy_event = empty();
    apply(&mut legacy_event, event_changes(20, true, 1));
    assert!(
        restart(&legacy_event)
            .retained_inner_v1(operation(20))
            .is_none()
    );
    refuse(
        &mut legacy_event,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce(70)),
            RepositoryMutation::RecordRetainedInnerV1(capsule()),
        ],
    );
}
#[test]
fn retained_inner_missing_or_reused_nonce_and_duplicate_refuse_atomically() {
    for mode in 0..5 {
        let mut model = empty();
        let mut mutations = changes();
        match mode {
            0 => mutations.retain(
                |m| !matches!(m, RepositoryMutation::ClaimStateAeadNonce(n) if *n == nonce(70)),
            ),
            1 => mutations.push(RepositoryMutation::RecordRetainedInnerV1(capsule())),
            2 => {
                mutations
                    .retain(|m| !matches!(m, RepositoryMutation::RecordSentEventAckContext(_)));
            }
            3 => {
                mutations.retain(|m| !matches!(m, RepositoryMutation::RecordRetainedInnerV1(_)));
                let mut r = capsule();
                r.operation = operation(99);
                mutations.push(RepositoryMutation::RecordRetainedInnerV1(r));
            }
            _ => {
                mutations.retain(|m| !matches!(m, RepositoryMutation::RecordRetainedInnerV1(_)));
                let mut r = capsule();
                r.nonce = nonce(20);
                mutations.push(RepositoryMutation::RecordRetainedInnerV1(r));
            }
        }
        refuse(&mut model, mutations);
    }
}
#[test]
fn retained_inner_requires_complete_original_fanout() {
    let mut model = empty();
    let mut mutations = changes();
    for m in &mut mutations {
        if let RepositoryMutation::RecordEventCommit(e) = m {
            e.operation_ids.push(operation(21));
        }
    }
    let outgoing = outbox(21, 1);
    let attempt = DeliveryAttempt::new(
        operation(21),
        1,
        AttemptNonce::from_opaque_bytes([21; 12]).unwrap(),
        outgoing.submission().clone(),
    )
    .unwrap();
    // Original event publication follows every fanout outbox and first attempt.
    mutations.insert(2, RepositoryMutation::PutOutboxIntent(outgoing));
    mutations.insert(3, RepositoryMutation::PutDeliveryAttempt(attempt));
    refuse(&mut model, mutations.clone());
    mutations.push(RepositoryMutation::ClaimStateAeadNonce(nonce(72)));
    mutations.push(RepositoryMutation::RecordRetainedInnerV1(
        RetainedInnerCapsuleV1::new(handle(20), operation(21), nonce(72), sealed(73)).unwrap(),
    ));
    apply(&mut model, mutations);
    assert!(restart(&model).retained_inner_v1(operation(21)).is_some());
}
#[test]
fn retained_inner_bounds_backing_and_malformed_snapshot() {
    assert!(
        RetainedInnerCapsuleV1::new(
            handle(20),
            operation(20),
            nonce(70),
            SealedState::from_sealed_bytes(&[1; 28]).unwrap()
        )
        .is_err()
    );
    assert!(
        RetainedInnerCapsuleV1::new(
            handle(20),
            operation(20),
            nonce(70),
            SealedState::from_owned_sealed_bytes(vec![1; MAX_RETAINED_INNER_CAPSULE_BYTES_V1 + 1])
                .unwrap()
        )
        .is_err()
    );
    let mut model = empty();
    let mut mutations = changes();
    for m in &mut mutations {
        if let RepositoryMutation::RecordRetainedInnerV1(r) = m {
            r.sealed =
                SealedState::from_owned_sealed_bytes(vec![1; MAX_RETAINED_INNER_CAPSULE_BYTES_V1])
                    .unwrap();
        }
    }
    let tx = transaction(&model, mutations);
    assert!(tx.backing_bound_v1().unwrap() >= MAX_RETAINED_INNER_CAPSULE_BYTES_V1);
    let bytes = encode_transaction_v1(model.profile(), &tx).unwrap();
    assert!(
        decode_transaction_v1_with_backing_limit(bytes.as_bytes(), model.profile(), 1).is_err()
    );
    model.transact(tx).unwrap();
    assert!(model.clone_backing_bound_v1().unwrap() >= MAX_RETAINED_INNER_CAPSULE_BYTES_V1);
    let original = snapshot(&model);
    assert!(decode_snapshot_v1_with_backing_limit(&original, model.profile(), 1).is_err());
    let tail_length = 1 + 4 + 32 + 32 + 12 + 4 + MAX_RETAINED_INNER_CAPSULE_BYTES_V1;
    let tail = original.len() - tail_length;
    assert_eq!(original[tail], 12);
    for bad in [
        original[..original.len() - 1].to_vec(),
        [original.as_slice(), &original[tail..]].concat(),
        [original[..tail].as_ref(), &[12, 0, 0, 0, 0]].concat(),
    ] {
        assert!(decode_snapshot_v1(&bad, model.profile()).is_err());
    }
    let mut wrong = model.clone();
    wrong.retained_inner.get_mut(&operation(20)).unwrap().event = handle(99);
    assert!(encode_snapshot_v1(&wrong).is_err());
    let mut wrong = model.clone();
    wrong.retained_inner.get_mut(&operation(20)).unwrap().nonce = nonce(20);
    assert!(encode_snapshot_v1(&wrong).is_err());
    assert!(
        snapshot(&restart(&model)) == original,
        "sealed snapshot changed"
    );
}
