use super::*;
use crate::decode_budget::{Budget, recovery_scratch, vector_backing};
use crate::model_clone_backing::{Backing, allocation};
use std::mem::size_of;

fn measured(bytes: &[u8]) -> (RepositoryTransaction, usize) {
    let budget = Budget::new(usize::MAX);
    let decoded = budget
        .finish(decode_transaction_inner(bytes, profile(), &budget))
        .unwrap();
    (decoded, budget.used())
}

#[test]
fn budget_failure_and_checked_overflow_are_irreversible() {
    let budget = Budget::new(3);
    budget.charge(Ok(3)).unwrap();
    assert_eq!(budget.charge(Ok(1)), Err(RepositoryError::CapacityExceeded));
    assert_eq!(budget.used(), 3);
    assert_eq!(budget.charge(Ok(0)), Err(RepositoryError::CapacityExceeded));
    assert_eq!(
        budget.finish(Ok(())),
        Err(RepositoryError::CapacityExceeded)
    );
    let budget = Budget::new(usize::MAX);
    budget.charge(Ok(usize::MAX)).unwrap();
    assert!(budget.charge(Ok(1)).is_err());
    assert!(budget.charge(Ok(0)).is_err());
    assert!(vector_backing::<RepositoryMutation>(usize::MAX).is_err());
    assert!(recovery_scratch(usize::MAX, 1, 1, 1, 1).is_err());
}

#[test]
fn typed_vectors_boxes_and_byte_copies_refuse_before_allocation() {
    let required = vector_backing::<RepositoryMutation>(2).unwrap();
    let budget = Budget::new(required - 1);
    let input = Decoder::budgeted(&[], &budget);
    assert!(matches!(
        input.vector::<RepositoryMutation>(2),
        Err(RepositoryError::CapacityExceeded)
    ));
    assert_eq!(budget.used(), 0);
    let budget = Budget::new(required);
    let input = Decoder::budgeted(&[], &budget);
    let values = input.vector::<RepositoryMutation>(2).unwrap();
    assert_eq!(values.capacity(), 2);
    assert_eq!(budget.used(), required);

    let required = allocation(size_of::<IncomingCommitBatch>()).unwrap();
    let budget = Budget::new(required - 1);
    let input = Decoder::budgeted(&[], &budget);
    assert!(input.boxed(incoming_batch(true)).is_err());
    assert_eq!(budget.used(), 0);

    let bytes = [31; 32];
    let budget = Budget::new(allocation(bytes.len()).unwrap() - 1);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert!(input.copying_bytes(bytes.len(), 1).is_err());
    assert_eq!(budget.used(), 0);
}

#[test]
fn nested_payloads_share_charges_and_never_reset_failed_admission() {
    let bytes = [22; 8];
    let required = allocation(4).unwrap();
    let budget = Budget::new(2 * required - 1);
    let mut root = Decoder::budgeted(&bytes, &budget);
    let mut first = root.payload(4).unwrap();
    first.copying_bytes(4, 1).unwrap();
    let mut second = root.payload(4).unwrap();
    assert!(second.copying_bytes(4, 1).is_err());
    assert_eq!(budget.used(), required);
    assert!(first.vector::<u8>(0).is_err());
    assert!(root.vector::<u8>(0).is_err());
    assert!(budget.finish(Ok(())).is_err());
}

#[test]
fn all_mutation_families_charge_retained_backing_and_exact_limits() {
    let mutations = super::backing_tests::all_input_mutations();
    let tags = mutations
        .iter()
        .map(|value| encode_mutation(value).unwrap().0)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(tags, (0..=41).collect());
    let mut groups = mutations
        .iter()
        .cloned()
        .map(|value| vec![value])
        .collect::<Vec<_>>();
    groups.push(mutations);
    for values in groups {
        let source = RepositoryTransaction::new_canonical(profile(), anchor(), values).unwrap();
        let encoded = encode_transaction_v1(profile(), &source).unwrap();
        let (decoded, required) = measured(encoded.as_bytes());
        assert_eq!(decoded, source);
        assert!(decoded.backing_bound_v1().unwrap() <= required);
        assert!(required <= MAX_TRANSACTION_DECODE_BACKING_BYTES);
        assert_eq!(
            decode_transaction_v1_with_backing_limit(encoded.as_bytes(), profile(), required)
                .unwrap(),
            source
        );
        assert_eq!(
            decode_transaction_v1_with_backing_limit(encoded.as_bytes(), profile(), required - 1),
            Err(RepositoryError::CapacityExceeded)
        );
        assert_eq!(encode_transaction_v1(profile(), &decoded).unwrap(), encoded);
    }
}

#[test]
fn carrier_decode_charges_all_four_byte_buffers_before_its_constructor() {
    let source = submission(51, 52);
    let mut out = Encoder::new();
    encode_submission(&mut out, &source).unwrap();
    let bytes = out.finish();
    let required = 4 * allocation(source.ciphertext().as_bytes().len()).unwrap();
    let budget = Budget::new(required);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert_eq!(decode_submission(&mut input).unwrap(), source);
    assert_eq!(budget.used(), required);
    let budget = Budget::new(required - 1);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert!(decode_submission(&mut input).is_err());
    assert_eq!(budget.used(), 0);
    assert_eq!(
        budget.finish(Ok(())),
        Err(RepositoryError::CapacityExceeded)
    );
}

#[test]
fn maximum_recovery_fanout_charges_normalization_and_validation_scratch() {
    let nonce = |value| StateAeadNonce::from_opaque_bytes([value; 12]).unwrap();
    let source = RecoveryImportBatch::new(
        (1..=96)
            .map(|value| EncryptedContentRecord::new(handle(value), sealed(41), sealed(42)))
            .collect(),
        Vec::new(),
        (1..=96)
            .map(|value| RecoveryCatalogRecord::new(handle(value), sealed(43), nonce(value + 99)))
            .collect(),
        (0..32)
            .map(|value| {
                PinnedContactHistoryRecord::new(
                    handle(value + 128),
                    1,
                    handle(44),
                    handle(45),
                    sealed(46),
                    nonce(value + 200),
                )
                .unwrap()
            })
            .collect(),
        (1..=96).map(nonce).collect(),
    )
    .unwrap();
    let mut out = Encoder::new();
    encode_recovery_import_batch(&mut out, &source).unwrap();
    let bytes = out.finish();
    let budget = Budget::new(usize::MAX);
    let mut input = Decoder::budgeted(&bytes, &budget);
    let decoded = decode_recovery_import_batch(&mut input).unwrap();
    assert!(input.finished());
    assert_eq!(decoded, source);
    let required = budget.used();
    assert!(required > decoded.backing().unwrap());
    assert!(recovery_scratch(96, 0, 96, 32, 96).unwrap() > bytes.len());
    let budget = Budget::new(required - 1);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert!(decode_recovery_import_batch(&mut input).is_err());
    assert_eq!(
        budget.finish(Ok(())),
        Err(RepositoryError::CapacityExceeded)
    );
    let budget = Budget::new(required);
    let mut input = Decoder::budgeted(&bytes, &budget);
    assert_eq!(decode_recovery_import_batch(&mut input).unwrap(), source);
}

#[test]
fn ordinary_decoder_enforces_ceiling_and_caller_cannot_raise_it() {
    let intent = EventCommitIntent::new(
        handle(61),
        handle(62),
        [63; 32],
        (1..=128).map(operation).collect(),
    )
    .unwrap();
    let source = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::RecordEventCommit(intent); MAX_MUTATIONS_PER_TRANSACTION],
    )
    .unwrap();
    let bytes = encode_transaction_v1(profile(), &source).unwrap();
    assert!(bytes.len() < MAX_ENCODED_TRANSACTION_BYTES);
    let (decoded, required) = measured(bytes.as_bytes());
    assert_eq!(decoded, source);
    assert!(required > MAX_TRANSACTION_DECODE_BACKING_BYTES);
    assert_eq!(
        decode_transaction_v1(bytes.as_bytes(), profile()),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        decode_transaction_v1_with_backing_limit(bytes.as_bytes(), profile(), usize::MAX),
        Err(RepositoryError::CapacityExceeded)
    );
}

#[test]
fn sufficient_backing_never_replaces_tip_profile_or_nested_validation() {
    let source = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::CommitIncoming(Box::new(
            incoming_batch(true),
        ))],
    )
    .unwrap();
    let bytes = encode_transaction_v1(profile(), &source).unwrap();
    for length in 0..bytes.len() {
        assert!(
            decode_transaction_v1_with_backing_limit(
                &bytes.as_bytes()[..length],
                profile(),
                usize::MAX
            )
            .is_err()
        );
    }
    let mut corrupt = bytes.as_bytes().to_vec();
    corrupt[HEADER_BYTES - 1] ^= 1;
    assert!(decode_transaction_v1_with_backing_limit(&corrupt, profile(), usize::MAX).is_err());
    assert!(
        decode_transaction_v1_with_backing_limit(
            bytes.as_bytes(),
            RepositoryProfile::new(1, 2).unwrap(),
            usize::MAX
        )
        .is_err()
    );
    assert_eq!(
        decode_transaction_v1_with_backing_limit(bytes.as_bytes(), profile(), 0),
        Err(RepositoryError::CapacityExceeded)
    );
    assert_eq!(
        decode_transaction_v1(bytes.as_bytes(), profile()).unwrap(),
        source
    );
}
