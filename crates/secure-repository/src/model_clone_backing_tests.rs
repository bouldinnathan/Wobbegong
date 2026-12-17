use super::*;
use crate::*;
use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn model() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
    )
}
fn handle(value: u64) -> OpaqueStateHandle {
    let mut bytes = [1; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}
fn input(model: &RepositoryContractModel, claim: u64) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::ConsumePrekey(handle(claim))],
    )
    .unwrap()
}
fn sparse_sealed(capacity: usize) -> SealedState {
    let mut bytes = Vec::with_capacity(capacity);
    bytes.push(17);
    SealedState::from_owned_sealed_bytes(bytes).unwrap()
}

#[test]
fn empty_model_and_retained_empty_tree_roots_are_charged() {
    let original = model();
    assert!(original.clone_backing_bound_v1().unwrap() > size_of::<RepositoryContractModel>());
    let mut values = BTreeSet::new();
    values.insert(handle(1));
    values.remove(&handle(1));
    assert!(values.backing().unwrap() > size_of::<OpaqueStateHandle>());
    assert_eq!(
        values.backing(),
        BTreeSet::<OpaqueStateHandle>::new().backing()
    );
}

#[test]
fn source_spare_capacity_cannot_hide_behind_small_encoding() {
    let mut original = model();
    original.reassembly.insert(handle(1), sparse_sealed(32));
    let small = original.clone_backing_bound_v1().unwrap();
    let before = encode_snapshot_v1(&original).unwrap();
    original
        .reassembly
        .insert(handle(1), sparse_sealed(MAX_SEALED_STATE_BYTES));
    let large = original.clone_backing_bound_v1().unwrap();
    assert!(large - small >= MAX_SEALED_STATE_BYTES - 32);
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert_eq!(
        original
            .stage_transaction_with_clone_limit(input(&original, 9), small)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert!(!original.has_prekey_claim(handle(9)));
}

#[test]
fn many_individually_bounded_buffers_refuse_combined_clone_ceiling() {
    let mut original = model();
    for index in 0..65 {
        original
            .reassembly
            .insert(handle(index), sparse_sealed(MAX_SEALED_STATE_BYTES));
    }
    let before = encode_snapshot_v1(&original).unwrap();
    assert!(before.as_bytes().len() < 16 * 1024);
    assert!(original.clone_backing_bound_v1().unwrap() > 64 * 1024 * 1024);
    assert_eq!(
        original
            .stage_transaction_with_clone_limit(input(&original, 99), 64 * 1024 * 1024)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
}

#[test]
fn operation_vector_spare_capacity_is_counted_inside_records() {
    let operation = DurableOperationId::from_opaque_bytes([4; 32]).unwrap();
    let mut operations = Vec::with_capacity(4096);
    operations.push(operation);
    let intent = EventCommitIntent {
        replay_claim: handle(1),
        content_handle: handle(2),
        request_digest: [3; 32],
        operation_ids: operations,
    };
    let mut original = model();
    let commit = ContractCommit {
        generation: original.generation(),
        anchor: original.anchor(),
    };
    let before = original.clone_backing_bound_v1().unwrap();
    original
        .event_commits
        .insert(handle(1), EventCommitRecord { intent, commit });
    assert!(
        original.clone_backing_bound_v1().unwrap() - before
            >= 4096 * size_of::<DurableOperationId>()
    );
}

#[test]
fn nested_ack_sets_and_boxed_account_include_owned_storage() {
    let mut original = model();
    let before = original.clone_backing_bound_v1().unwrap();
    let claims = (0_u64..1024)
        .map(|index| {
            let mut bytes = [1; 32];
            bytes[..8].copy_from_slice(&index.to_le_bytes());
            OpaqueAckClaim::from_opaque_bytes(bytes).unwrap()
        })
        .collect();
    original.ack_claims.insert(
        DurableOperationId::from_opaque_bytes([4; 32]).unwrap(),
        claims,
    );
    let with_claims = original.clone_backing_bound_v1().unwrap();
    assert!(with_claims - before >= 1024 * size_of::<OpaqueAckClaim>());
    original.local_olm_account = Some(Box::new(LocalOlmAccountRecord {
        identity_commitment: handle(1),
        local_device_commitment: handle(2),
        revision: 1,
        sealed_state: sparse_sealed(MAX_LOCAL_OLM_ACCOUNT_BYTES),
        nonce: StateAeadNonce::from_opaque_bytes([3; 12]).unwrap(),
    }));
    assert!(
        original.clone_backing_bound_v1().unwrap() - with_claims
            >= MAX_LOCAL_OLM_ACCOUNT_BYTES + size_of::<LocalOlmAccountRecord>()
    );
}

#[test]
fn exact_clone_limit_preserves_candidate_and_one_byte_less_refuses() {
    let mut original = model();
    original.transact(input(&original, 1)).unwrap();
    let before = encode_snapshot_v1(&original).unwrap();
    let limit = original.clone_backing_bound_v1().unwrap();
    assert_eq!(
        original
            .stage_transaction_with_clone_limit(input(&original, 2), limit - 1)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    let (bounded, commit) = original
        .stage_transaction_with_clone_limit(input(&original, 2), limit)
        .unwrap();
    let (ordinary, ordinary_commit) = original.stage_transaction(input(&original, 2)).unwrap();
    assert_eq!(commit, ordinary_commit);
    assert_eq!(
        encode_snapshot_v1(&bounded).unwrap(),
        encode_snapshot_v1(&ordinary).unwrap()
    );
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert!(bounded.has_prekey_claim(handle(2)));
    assert!(!original.has_prekey_claim(handle(2)));
}

#[test]
fn budget_does_not_bypass_anchor_or_coupling_checks() {
    let original = model();
    let mut stale = input(&original, 1);
    stale.expected_writer_epoch = WriterEpoch::from_opaque_bytes([9; 16]).unwrap();
    assert_eq!(
        original.stage_transaction_with_clone_limit(stale, 0).err(),
        Some(RepositoryError::StaleWriterEpoch)
    );
    let nonce = StateAeadNonce::from_opaque_bytes([4; 12]).unwrap();
    let missing = RepositoryTransaction::new_canonical(
        original.profile(),
        original.anchor(),
        vec![RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new_coupled(handle(2), 0, 1, sparse_sealed(32), nonce, Some(handle(3)))
                .unwrap(),
        )],
    )
    .unwrap();
    assert_eq!(
        original
            .stage_transaction_with_clone_limit(missing, usize::MAX)
            .err(),
        Some(RepositoryError::InvalidStateAdvance)
    );
    assert_eq!(original.generation().get(), 1);
}

#[test]
fn late_mutation_failure_still_discards_bounded_candidate() {
    let mut original = model();
    original.transact(input(&original, 1)).unwrap();
    let before = encode_snapshot_v1(&original).unwrap();
    let transaction = RepositoryTransaction::new_canonical(
        original.profile(),
        original.anchor(),
        vec![
            RepositoryMutation::ConsumePrekey(handle(2)),
            RepositoryMutation::ConsumePrekey(handle(1)),
        ],
    )
    .unwrap();
    assert_eq!(
        original
            .stage_transaction_with_clone_limit(
                transaction,
                original.clone_backing_bound_v1().unwrap()
            )
            .err(),
        Some(RepositoryError::PrekeyAlreadyConsumed)
    );
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert!(!original.has_prekey_claim(handle(2)));
}

#[test]
fn backing_arithmetic_refuses_overflow_without_allocating() {
    assert_eq!(add(usize::MAX, 1), Err(RepositoryError::CapacityExceeded));
    assert_eq!(
        multiply(usize::MAX, 2),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        allocation(usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        tree::<OpaqueStateHandle, SealedState>(usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
}

#[test]
fn candidate_growth_refuses_without_stranding_the_next_clone() {
    let original = model();
    let before = encode_snapshot_v1(&original).unwrap();
    let limit = original.clone_backing_bound_v1().unwrap();
    let mutations = (1..=32)
        .map(|value| RepositoryMutation::ConsumePrekey(handle(value)))
        .collect();
    let transaction =
        RepositoryTransaction::new_canonical(original.profile(), original.anchor(), mutations)
            .unwrap();
    let (ordinary, _) = original.stage_transaction(transaction.clone()).unwrap();
    assert!(ordinary.clone_backing_bound_v1().unwrap() > limit);
    assert_eq!(
        original
            .stage_transaction_with_clone_limit(transaction, limit)
            .err(),
        Some(RepositoryError::CapacityExceeded)
    );
    assert_eq!(encode_snapshot_v1(&original).unwrap(), before);
    assert!(!original.has_prekey_claim(handle(1)));
    let (candidate, _) = original
        .stage_transaction_with_clone_limit(input(&original, 50), limit)
        .unwrap();
    assert!(candidate.has_prekey_claim(handle(50)));
    assert!(candidate.clone_backing_bound_v1().unwrap() <= limit);
    assert!(
        candidate
            .stage_transaction_with_clone_limit(input(&candidate, 51), limit)
            .is_ok()
    );
}

#[test]
fn outbox_and_attempt_each_charge_their_own_ciphertext_copy() {
    let operation = DurableOperationId::from_opaque_bytes([4; 32]).unwrap();
    let route = [5; 32];
    let bytes = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![6; 32_000],
        )
        .unwrap(),
    )
    .unwrap()
    .into_bytes();
    let submission = SealedSubmission::new(
        operation,
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(&bytes).unwrap(),
    )
    .unwrap();
    let mut original = model();
    let before = original.clone_backing_bound_v1().unwrap();
    original.outbox.insert(
        operation,
        OutboxIntent {
            submission: submission.clone(),
            expected_device_acknowledgements: 1,
        },
    );
    let outbox = original.clone_backing_bound_v1().unwrap();
    original.attempts.insert(
        (operation, 1),
        AttemptRecord {
            attempt: DeliveryAttempt {
                operation_id: operation,
                sequence: 1,
                nonce: AttemptNonce::from_opaque_bytes([7; 12]).unwrap(),
                exact_outer: submission,
            },
            state: AttemptState::IntentPersisted,
        },
    );
    assert!(outbox - before >= bytes.len());
    assert!(original.clone_backing_bound_v1().unwrap() - outbox >= bytes.len());
}
