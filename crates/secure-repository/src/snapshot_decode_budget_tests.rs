use super::*;
use crate::decode_budget::{Budget, tree_backing};
use std::mem::size_of;

fn measured(bytes: &[u8]) -> (RepositoryContractModel, usize) {
    let budget = Budget::new(usize::MAX);
    let decoded = budget
        .finish(decode_snapshot_inner(bytes, model().profile(), &budget))
        .unwrap();
    (decoded, budget.used())
}

fn numbered(value: u64) -> OpaqueStateHandle {
    let mut bytes = [1; 32];
    bytes[..8].copy_from_slice(&value.to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}

fn raw_snapshot(source: &RepositoryContractModel) -> Vec<u8> {
    let mut out = Encoder::with_limit(MAX_ENCODED_SNAPSHOT_BYTES);
    write_snapshot(&mut out, source).unwrap();
    out.finish()
}

#[test]
fn typed_tree_admission_checks_counts_backing_overflow_and_sticky_failure() {
    let bytes = 1_u32.to_be_bytes();
    let required = tree_backing::<OpaqueStateHandle, EncryptedContentRecord>(1).unwrap();
    assert!(
        required
            > crate::model_clone_backing::tree::<OpaqueStateHandle, EncryptedContentRecord>(1)
                .unwrap()
    );
    let budget = Budget::new(required - 1);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert_eq!(
        input.tree_count::<OpaqueStateHandle, EncryptedContentRecord>(1),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(budget.used(), 0);
    assert!(input.charge_tree::<OpaqueStateHandle, ()>(0).is_err());
    let budget = Budget::new(required);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert_eq!(
        input
            .tree_count::<OpaqueStateHandle, EncryptedContentRecord>(1)
            .unwrap(),
        1
    );
    assert_eq!(budget.used(), required);
    assert!(tree_backing::<OpaqueStateHandle, EncryptedContentRecord>(usize::MAX).is_err());
    assert_eq!(
        tree_backing::<OpaqueStateHandle, EncryptedContentRecord>(0).unwrap(),
        0
    );
    let budget = Budget::new(0);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert_eq!(
        input.tree_count::<OpaqueStateHandle, EncryptedContentRecord>(0),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    assert_eq!(budget.used(), 0);
}

#[test]
fn every_base_collection_charges_before_reading_or_allocating_its_first_entry() {
    let empty = encode_snapshot_v1(&model()).unwrap();
    let header = 8 + 2 + 2 + 8 + 16 + 32;
    // Fourteen base collection counts in the original canonical field order.
    for position in 0..14 {
        let mut bytes = empty.as_bytes()[..header].to_vec();
        bytes.extend(vec![0; 4 * position]);
        bytes.extend(1_u32.to_be_bytes());
        let budget = Budget::new(size_of::<RepositoryContractModel>());
        assert!(
            matches!(
                budget.finish(decode_snapshot_inner(&bytes, model().profile(), &budget)),
                Err(RepositoryError::CapacityExceeded)
            ),
            "collection {position}"
        );
        assert_eq!(budget.used(), size_of::<RepositoryContractModel>());
        let budget = Budget::new(usize::MAX);
        assert!(matches!(
            budget.finish(decode_snapshot_inner(&bytes, model().profile(), &budget)),
            Err(RepositoryError::InvalidSnapshotEncoding)
        ));
    }
}

#[test]
fn nested_ack_set_charges_separately_from_its_outer_map() {
    let empty = encode_snapshot_v1(&model()).unwrap();
    let mut bytes = empty.as_bytes()[..68].to_vec();
    bytes.extend([0; 8 * 4]);
    bytes.extend(1_u32.to_be_bytes());
    bytes.extend([73; 32]);
    bytes.extend(1_u32.to_be_bytes());
    let outer = size_of::<RepositoryContractModel>()
        + tree_backing::<DurableOperationId, BTreeSet<OpaqueAckClaim>>(1).unwrap();
    let budget = Budget::new(outer);
    assert!(matches!(
        budget.finish(decode_snapshot_inner(&bytes, model().profile(), &budget)),
        Err(RepositoryError::CapacityExceeded)
    ));
    assert_eq!(budget.used(), outer);
}

#[test]
fn all_extension_collections_share_the_original_decoder_budget() {
    type Decode = fn(&mut Decoder<'_>) -> Result<(), RepositoryError>;
    let decoders: [Decode; 7] = [
        |input| decode_incoming_records(input).map(|_| ()),
        |input| decode_queued_incoming_acks(input).map(|_| ()),
        |input| crate::ack_receive_codec::decode_extension(input).map(|_| ()),
        |input| crate::carrier_journal_codec::decode_extension(input).map(|_| ()),
        |input| crate::file_export_codec::decode_extension(input).map(|_| ()),
        |input| crate::contact_intent_codec::decode_extension(input).map(|_| ()),
        |input| crate::route_state_codec::decode_extension(input).map(|_| ()),
    ];
    for decode in decoders {
        let budget = Budget::new(0);
        let bytes = 1_u32.to_be_bytes();
        let mut input = Decoder::budgeted(&bytes, &budget);
        assert_eq!(
            budget.finish(decode(&mut input)),
            Err(RepositoryError::CapacityExceeded)
        );
        assert_eq!(budget.used(), 0);
    }
    // Empty sent map followed by a declared received-ACK map.
    let budget = Budget::new(0);
    let bytes = [0, 0, 0, 0, 0, 0, 0, 1];
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert!(matches!(
        budget.finish(crate::ack_receive_codec::decode_extension(&mut input)),
        Err(RepositoryError::CapacityExceeded)
    ));
    // Two absent optional records, then each of the six v2 collection counts.
    for position in 0..6 {
        let mut bytes = vec![0, 0];
        bytes.extend(vec![0; position * 4]);
        bytes.extend(1_u32.to_be_bytes());
        let budget = Budget::new(0);
        let mut input = Decoder::budgeted(&bytes, &budget);
        assert!(
            matches!(
                budget.finish(decode_v2_extension(&mut input)),
                Err(RepositoryError::CapacityExceeded)
            ),
            "v2 collection {position}"
        );
    }
}

#[test]
fn exact_snapshot_budget_preserves_bytes_and_one_byte_short_refuses() {
    for source in [
        model(),
        account_model(),
        without_account(&account_model()),
        incoming_model(true),
        incoming_model(false),
    ] {
        let encoded = encode_snapshot_v1(&source).unwrap();
        let (decoded, required) = measured(encoded.as_bytes());
        assert!(required <= MAX_SNAPSHOT_DECODE_BACKING_BYTES);
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);
        assert!(matches!(
            decode_snapshot_v1_with_backing_limit(
                encoded.as_bytes(),
                source.profile(),
                required - 1
            ),
            Err(RepositoryError::CapacityExceeded)
        ));
        let decoded =
            decode_snapshot_v1_with_backing_limit(encoded.as_bytes(), source.profile(), required)
                .unwrap();
        assert_eq!(encode_snapshot_v1(&decoded).unwrap(), encoded);
        assert_eq!(encode_snapshot_v1(&source).unwrap(), encoded);
    }
}

#[test]
fn derived_indexes_charge_event_content_operations_incoming_content_and_attempt_nonces() {
    use wobbegong_carrier_api::{
        ExactCiphertext, Expiry, Lane, OpaqueRouteHandle, SealedSubmission,
    };
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};
    let mut source = incoming_model(true);
    let operation = DurableOperationId::from_opaque_bytes([91; 32]).unwrap();
    let intent = EventCommitIntent::new(handle(92), handle(93), [94; 32], vec![operation]).unwrap();
    source.event_commits.insert(
        handle(92),
        EventCommitRecord {
            intent,
            commit: ContractCommit {
                generation: source.generation(),
                anchor: source.anchor(),
            },
        },
    );
    let envelope = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        Lane::Standard,
        100,
        [95; 32],
        vec![96; 32],
    )
    .unwrap();
    let bytes = encode_v1(&envelope).unwrap();
    let submission = SealedSubmission::new(
        operation,
        OpaqueRouteHandle::from_opaque_bytes([95; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(100).unwrap(),
        ExactCiphertext::from_canonical_bytes(bytes.as_bytes()).unwrap(),
    )
    .unwrap();
    source.attempts.insert(
        (operation, 1),
        AttemptRecord {
            attempt: DeliveryAttempt::new(
                operation,
                1,
                crate::AttemptNonce::from_opaque_bytes([97; 12]).unwrap(),
                submission,
            )
            .unwrap(),
            state: AttemptState::IntentPersisted,
        },
    );
    let budget = Budget::new(usize::MAX);
    let input = Decoder::budgeted(&[], &budget);
    charge_derived_indexes(
        &input,
        &source.event_commits,
        &source.incoming_commits,
        &source.attempts,
    )
    .unwrap();
    let required = budget.used();
    assert!(required > tree_backing::<OpaqueStateHandle, OpaqueStateHandle>(1).unwrap());
    let budget = Budget::new(required - 1);
    let input = Decoder::budgeted(&[], &budget);
    assert_eq!(
        charge_derived_indexes(
            &input,
            &source.event_commits,
            &source.incoming_commits,
            &source.attempts
        ),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(source.event_commits.len(), 1);
    assert_eq!(source.incoming_commits.len(), 1);
    assert_eq!(source.attempts.len(), 1);
}

#[test]
fn validation_scratch_is_admitted_before_checks_and_cannot_authorize_invalid_state() {
    let mut source = incoming_model(true);
    let bytes = encode_snapshot_v1(&source).unwrap();
    let (decoded, required) = measured(bytes.as_bytes());
    let scratch = crate::snapshot_backing::validation_backing(&decoded).unwrap();
    assert!(scratch > 0);
    let budget = Budget::new(required - scratch);
    assert!(matches!(
        budget.finish(decode_snapshot_inner(
            bytes.as_bytes(),
            source.profile(),
            &budget
        )),
        Err(RepositoryError::CapacityExceeded)
    ));
    assert_eq!(budget.used(), required - scratch);
    source.state_aead_nonces.clear();
    let invalid = raw_snapshot(&source);
    assert!(matches!(
        decode_snapshot_v1_with_backing_limit(&invalid, source.profile(), usize::MAX),
        Err(RepositoryError::InvalidSnapshotEncoding)
    ));
    assert!(
        decode_snapshot_v1_with_backing_limit(
            bytes.as_bytes(),
            RepositoryProfile::new(1, 2).unwrap(),
            usize::MAX
        )
        .is_err()
    );
}

#[test]
fn exact_64_mib_snapshot_fits_default_and_exact_backing_limits() {
    let source = super::streaming_tests::full_snapshot(0);
    let bytes = encode_snapshot_v1(&source).unwrap();
    assert_eq!(bytes.len(), MAX_ENCODED_SNAPSHOT_BYTES);
    let (decoded, required) = measured(bytes.as_bytes());
    assert_eq!(decoded.reassembly, source.reassembly);
    assert!(required > MAX_ENCODED_SNAPSHOT_BYTES);
    assert!(required < MAX_SNAPSHOT_DECODE_BACKING_BYTES);
    drop(decoded);
    assert!(matches!(
        decode_snapshot_v1_with_backing_limit(bytes.as_bytes(), source.profile(), required - 1),
        Err(RepositoryError::CapacityExceeded)
    ));
    let decoded =
        decode_snapshot_v1_with_backing_limit(bytes.as_bytes(), source.profile(), required)
            .unwrap();
    assert_eq!(decoded.reassembly, source.reassembly);
}

#[test]
fn oversized_construction_refuses_before_later_semantic_validation_and_cannot_be_enabled() {
    let mut source = model();
    let operations = (1..=128)
        .map(|value| DurableOperationId::from_opaque_bytes([value; 32]).unwrap())
        .collect::<Vec<_>>();
    let intent = EventCommitIntent::new(handle(101), handle(102), [103; 32], operations).unwrap();
    assert!(MAX_EVENT_COMMITS >= 4096);
    for index in 0..4096_u64 {
        source.event_commits.insert(
            numbered(index),
            EventCommitRecord {
                intent: intent.clone(),
                commit: ContractCommit {
                    generation: source.generation(),
                    anchor: source.anchor(),
                },
            },
        );
    }
    // Framed input with duplicated event ownership would fail semantic checks.
    // Its declared construction must be refused before allocating that far.
    let bytes = raw_snapshot(&source);
    assert!(bytes.len() < MAX_ENCODED_SNAPSHOT_BYTES);
    assert!(matches!(
        decode_snapshot_v1(&bytes, source.profile()),
        Err(RepositoryError::CapacityExceeded)
    ));
    assert!(matches!(
        decode_snapshot_v1_with_backing_limit(&bytes, source.profile(), usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    ));
}
