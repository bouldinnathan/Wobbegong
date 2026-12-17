use super::*;
use crate::model_clone_backing::allocation;
use crate::snapshot_backing::{collection, encoding_bound, validation_backing};
use crate::{SentEventAckContext, encode_snapshot_v1_with_backing_limit};

const WORK_LIMIT: usize = 256 * 1024 * 1024;

fn numbered(index: u64) -> OpaqueStateHandle {
    let mut bytes = [1; 32];
    bytes[..8].copy_from_slice(&index.to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}

#[test]
fn exact_backing_ceiling_preserves_canonical_bytes_and_one_byte_short_refuses() {
    for source in [
        model(),
        account_model(),
        incoming_model(false),
        incoming_model(true),
    ] {
        let before = encode_snapshot_v1(&source).unwrap();
        let bound = source.snapshot_encoding_backing_bound_v1().unwrap();
        assert!(bound < WORK_LIMIT);
        assert_eq!(
            encode_snapshot_v1_with_backing_limit(&source, bound - 1),
            Err(RepositoryError::CapacityExceeded)
        );
        let encoded = encode_snapshot_v1_with_backing_limit(&source, bound).unwrap();
        assert_eq!(encoded, before);
        let reopened = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(reopened.anchor(), source.anchor());
        assert_eq!(encode_snapshot_v1(&reopened).unwrap(), encoded);
        assert_eq!(encode_snapshot_v1(&source).unwrap(), before);
    }
}

#[test]
fn retained_original_model_must_be_subtracted_from_native_encoding_allowance() {
    let original = account_model();
    let mut candidate = original.clone();
    candidate
        .transact(transaction(
            &candidate,
            vec![RepositoryMutation::ConsumePrekey(handle(90))],
        ))
        .unwrap();
    let old = original.clone_backing_bound_v1().unwrap();
    let next = candidate.snapshot_encoding_backing_bound_v1().unwrap();
    let total = old.checked_add(next).unwrap();
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&candidate, (total - 1).checked_sub(old).unwrap()),
        Err(RepositoryError::CapacityExceeded)
    );
    let encoded =
        encode_snapshot_v1_with_backing_limit(&candidate, total.checked_sub(old).unwrap()).unwrap();
    assert_eq!(encoded, encode_snapshot_v1(&candidate).unwrap());
    assert!(!original.has_prekey_claim(handle(90)));
    assert!(candidate.has_prekey_claim(handle(90)));
}

#[test]
fn small_encoding_does_not_hide_large_retained_buffer_capacity() {
    let mut source = model();
    source
        .transact(transaction(
            &source,
            (0..8)
                .map(|index| RepositoryMutation::PutReassembly {
                    handle: numbered(index),
                    sealed_state: sealed(92),
                })
                .collect(),
        ))
        .unwrap();
    let encoded = encode_snapshot_v1(&source).unwrap();
    let small = source.snapshot_encoding_backing_bound_v1().unwrap();
    for index in 0..8 {
        let mut spare = Vec::with_capacity(crate::MAX_SEALED_STATE_BYTES);
        spare.extend_from_slice(source.reassembly[&numbered(index)].as_bytes());
        source.reassembly.insert(
            numbered(index),
            SealedState::from_owned_sealed_bytes(spare).unwrap(),
        );
    }
    assert_eq!(encode_snapshot_v1(&source).unwrap(), encoded);
    assert!(source.snapshot_encoding_backing_bound_v1().unwrap() - small >= 7 * 1024 * 1024);
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&source, small),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&source, WORK_LIMIT).unwrap(),
        encoded
    );
}

#[test]
fn invalid_semantic_state_cannot_be_authorized_by_a_sufficient_memory_bound() {
    let mut source = incoming_model(true);
    source.incoming_content_claims.clear();
    let bound = source.snapshot_encoding_backing_bound_v1().unwrap();
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&source, 0),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&source, bound),
        Err(RepositoryError::InvalidSnapshotEncoding)
    );
    assert_eq!(
        encode_snapshot_v1(&source),
        Err(RepositoryError::InvalidSnapshotEncoding)
    );
    assert!(source.incoming_content_claims.is_empty());
}

#[test]
fn historical_nonce_claims_and_live_consumers_are_accounted_separately() {
    let mut source = model();
    let empty_scratch = validation_backing(&source).unwrap();
    let empty_bound = source.snapshot_encoding_backing_bound_v1().unwrap();
    for i in 0_u64..1000 {
        let mut bytes = [1; 12];
        bytes[..8].copy_from_slice(&i.to_be_bytes());
        source
            .state_aead_nonces
            .insert(StateAeadNonce::from_opaque_bytes(bytes).unwrap());
    }
    assert_eq!(validation_backing(&source).unwrap(), empty_scratch);
    assert!(source.snapshot_encoding_backing_bound_v1().unwrap() > empty_bound);
    assert!(validation_backing(&incoming_model(true)).unwrap() > empty_scratch);
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&source, WORK_LIMIT).unwrap(),
        encode_snapshot_v1(&source).unwrap()
    );
}

#[test]
fn many_valid_rows_and_transient_collections_fit_the_declared_bound() {
    let mut source = model();
    source
        .transact(transaction(
            &source,
            (0..1000)
                .map(|i| RepositoryMutation::ConsumePrekey(numbered(i)))
                .collect(),
        ))
        .unwrap();
    let encoded = encode_snapshot_v1(&source).unwrap();
    let bound = source.snapshot_encoding_backing_bound_v1().unwrap();
    assert!(bound >= source.clone_backing_bound_v1().unwrap() + allocation(encoded.len()).unwrap());
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&source, bound).unwrap(),
        encoded
    );
    // Duplicate/invalid receipt metadata must still receive scratch before the
    // semantic validator can reject it; never size only accepted relationships.
    let mut incoming = incoming_model(true);
    let record = incoming.incoming_commits.values().next().unwrap().clone();
    let small = validation_backing(&incoming).unwrap();
    for i in 0..1000 {
        incoming
            .incoming_commits
            .insert(numbered(i), record.clone());
    }
    let large = validation_backing(&incoming).unwrap();
    assert!(large > small + 1000 * std::mem::size_of::<OpaqueStateHandle>());
    assert_eq!(
        encode_snapshot_v1_with_backing_limit(&incoming, 0),
        Err(RepositoryError::CapacityExceeded)
    );
}

#[test]
fn context_validation_borrows_payload_and_preserves_exact_wire_checks() {
    let mut payload = Vec::with_capacity(1024 * 1024);
    payload.extend_from_slice(&[99; 32]);
    let context = SentEventAckContext::new(
        handle(98),
        nonce(97),
        SealedState::from_owned_sealed_bytes(payload).unwrap(),
    )
    .unwrap();
    let pointer = context.sealed.as_bytes().as_ptr();
    let capacity = context.sealed.0.capacity();
    context.validate().unwrap();
    let mut output = Encoder::with_limit(1024);
    crate::ack_receive_codec::encode_context(&mut output, &context).unwrap();
    let bytes = output.finish();
    assert_eq!(context.sealed.as_bytes().as_ptr(), pointer);
    assert_eq!(context.sealed.0.capacity(), capacity);
    assert_eq!(&bytes[..32], &handle(98).as_bytes());
    assert_eq!(&bytes[32..44], &nonce(97).as_bytes());
    assert_eq!(&bytes[44..48], &32_u32.to_be_bytes());
    assert_eq!(&bytes[48..], &[99; 32]);
    for payload in [Vec::new(), vec![99; crate::MAX_SENT_ACK_CONTEXT_BYTES + 1]] {
        let invalid = SentEventAckContext {
            event: handle(98),
            nonce: nonce(97),
            sealed: SealedState(payload),
        };
        let expected =
            SentEventAckContext::new(invalid.event, invalid.nonce, invalid.sealed.clone())
                .err()
                .unwrap();
        assert_eq!(invalid.validate(), Err(expected));
        let mut output = Encoder::with_limit(1024 * 1024);
        assert_eq!(
            crate::ack_receive_codec::encode_context(&mut output, &invalid),
            Err(expected)
        );
        assert_eq!(output.length(), 0);
    }
}

#[test]
fn unchanged_encoded_size_limit_cannot_be_waived_by_a_large_working_limit() {
    let mut source = model();
    for i in 0..64 {
        source.reassembly.insert(
            numbered(i),
            SealedState::from_sealed_bytes(&vec![1; crate::MAX_SEALED_STATE_BYTES]).unwrap(),
        );
    }
    // Payload alone reaches 64 MiB; mandatory headers put it over the wire cap.
    assert!(source.snapshot_encoding_backing_bound_v1().is_err());
    assert!(encode_snapshot_v1_with_backing_limit(&source, usize::MAX).is_err());
    assert!(encode_snapshot_v1(&source).is_err());
    assert_eq!(source.reassembly.len(), 64);
}

#[test]
fn snapshot_collection_and_total_arithmetic_refuse_overflow() {
    assert_eq!(collection(0).unwrap(), 0);
    assert!(collection(1000).unwrap() > collection(1).unwrap());
    assert_eq!(
        collection(usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        encoding_bound(&model(), usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
}
