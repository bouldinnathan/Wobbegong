// Encoding compatibility and bounded scratch; no persistence/authorization grant.
use super::*;

#[test]
fn prior_canonical_encoding_fingerprint_covers_every_mutation_family() {
    let transaction =
        RepositoryTransaction::new_canonical(profile(), anchor(), all_mutations()).unwrap();
    let encoded = encode_transaction_v1(profile(), &transaction).unwrap();
    assert_eq!(
        (
            encoded.len(),
            format!("{:x}", Sha256::digest(encoded.as_bytes()))
        ),
        (
            7147,
            String::from("ff28331b4b88291aded4959324b4081156446ab29b58ae028d466d8263e8afa5")
        ),
    );
}

// Original framing with the retained test-only complete-body encoder. This is
// deliberately independent of write_mutations and its counting/hash sinks.
fn previous_encoding(
    profile: RepositoryProfile,
    tx: &RepositoryTransaction,
) -> Result<Vec<u8>, RepositoryError> {
    let body = encode_mutations(&tx.mutations)?;
    if derive_tip(profile, tx.expected_anchor(), &body)? != tx.new_store_tip {
        return Err(RepositoryError::InvalidTransactionEncoding);
    }
    let mut out = Encoder::new();
    out.bytes(MAGIC)?;
    out.u16(profile.schema_version())?;
    out.u16(profile.wire_profile())?;
    out.u64(tx.expected_generation.get())?;
    out.bytes(&tx.expected_writer_epoch.as_bytes())?;
    out.bytes(&tx.expected_store_tip.as_bytes())?;
    out.bytes(&tx.new_store_tip.as_bytes())?;
    out.bytes(&body)?;
    Ok(out.finish())
}

#[test]
fn counting_hashing_and_output_preserve_prior_bytes_for_all_families_and_orders() {
    let all = all_mutations();
    let mut groups: Vec<_> = all.iter().map(|mutation| vec![mutation.clone()]).collect();
    groups.push(all.clone());
    groups.push(all.into_iter().rev().collect());
    for profile in [profile(), RepositoryProfile::new(2, 3).unwrap()] {
        for mutations in &groups {
            let original = encode_mutations(mutations).unwrap();
            let (tip, length) = measure_and_hash_mutations(profile, anchor(), mutations).unwrap();
            assert_eq!(length, original.len());
            assert_eq!(tip, derive_tip(profile, anchor(), &original).unwrap());
            let tx =
                RepositoryTransaction::new_canonical(profile, anchor(), mutations.clone()).unwrap();
            let bytes = encode_transaction_v1(profile, &tx).unwrap().into_bytes();
            assert_eq!(bytes, previous_encoding(profile, &tx).unwrap());
            assert_eq!(bytes.capacity(), bytes.len());
            assert_eq!(decode_transaction_v1(&bytes, profile).unwrap(), tx);
        }
    }
}

#[test]
fn large_payload_counting_and_hashing_own_no_payload_buffer_or_copied_mutation() {
    let sealed = SealedState::from_owned_sealed_bytes(vec![81; MAX_SEALED_STATE_BYTES]).unwrap();
    let pointer = sealed.as_bytes().as_ptr();
    let mutations = vec![RepositoryMutation::PutReassembly {
        handle: handle(82),
        sealed_state: sealed,
    }];
    let mut count = Encoder::counting();
    write_mutations(&mut count, &mutations).unwrap();
    assert!(matches!(count.output, Output::Count));
    assert_eq!(count.length, 4 + 1 + 4 + 32 + 4 + MAX_SEALED_STATE_BYTES);
    let mut hash = Encoder::hashing(tip_hasher(profile(), anchor(), count.length).unwrap());
    write_mutations(&mut hash, &mutations).unwrap();
    assert!(matches!(hash.output, Output::Hash(_)));
    assert_eq!(hash.length, count.length);
    let tx = RepositoryTransaction::new_canonical(profile(), anchor(), mutations).unwrap();
    let RepositoryMutation::PutReassembly { sealed_state, .. } = &tx.mutations[0] else {
        unreachable!();
    };
    assert_eq!(sealed_state.as_bytes().as_ptr(), pointer);
    let bytes = encode_transaction_v1(profile(), &tx).unwrap().into_bytes();
    assert_eq!(bytes.len(), HEADER_BYTES + count.length);
    assert_eq!(bytes.capacity(), bytes.len());
}

fn full_transaction(extra: usize) -> Vec<RepositoryMutation> {
    let last =
        MAX_ENCODED_TRANSACTION_BYTES - HEADER_BYTES - 4 - 8 * 41 - 7 * MAX_SEALED_STATE_BYTES;
    (0..8)
        .map(|index| RepositoryMutation::PutReassembly {
            handle: handle(index + 1),
            sealed_state: SealedState::from_owned_sealed_bytes(vec![
                83;
                if index < 7 {
                    MAX_SEALED_STATE_BYTES
                } else {
                    last + extra
                }
            ])
            .unwrap(),
        })
        .collect()
}

#[test]
fn exact_complete_limit_is_preserved_including_header_and_one_byte_overflow() {
    let tx =
        RepositoryTransaction::new_canonical(profile(), anchor(), full_transaction(0)).unwrap();
    let encoded = encode_transaction_v1(profile(), &tx).unwrap();
    assert_eq!(encoded.len(), MAX_ENCODED_TRANSACTION_BYTES);
    assert_eq!(
        encoded.as_bytes(),
        previous_encoding(profile(), &tx).unwrap()
    );
    assert_eq!(
        decode_transaction_v1(encoded.as_bytes(), profile()).unwrap(),
        tx
    );
    assert_eq!(
        RepositoryTransaction::new_canonical(profile(), anchor(), full_transaction(1)),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    let over = full_transaction(1);
    let (tip, _) = measure_and_hash_mutations(profile(), anchor(), &over).unwrap();
    let raw = RepositoryTransaction::new(
        anchor().generation(),
        anchor().writer_epoch(),
        anchor().tip(),
        tip,
        over,
    )
    .unwrap();
    assert_eq!(
        encode_transaction_v1(profile(), &raw),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    assert_eq!(
        previous_encoding(profile(), &raw),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    assert!(complete_length(usize::MAX).is_err());
}

#[test]
fn counting_refuses_overflow_without_advancing_and_constructor_keeps_count_limits() {
    let mut out = Encoder::counting();
    out.maximum = 8;
    out.bytes(&[1; 8]).unwrap();
    assert!(out.bytes(&[1]).is_err());
    assert_eq!(out.length, 8);
    assert!(matches!(out.output, Output::Count));
    assert_eq!(
        RepositoryTransaction::new_canonical(profile(), anchor(), Vec::new()),
        Err(RepositoryError::InvalidTransactionSize)
    );
    assert_eq!(
        RepositoryTransaction::new_canonical(
            profile(),
            anchor(),
            vec![RepositoryMutation::ClaimReplay(handle(85)); MAX_MUTATIONS_PER_TRANSACTION + 1]
        ),
        Err(RepositoryError::InvalidTransactionSize)
    );
}

#[test]
fn owned_sealed_bytes_retain_exact_storage_and_reject_hidden_spare_capacity() {
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&[86; 17]);
    let pointer = bytes.as_ptr();
    let owned = SealedState::from_owned_sealed_bytes(bytes).unwrap();
    assert_eq!(owned.as_bytes(), &[86; 17]);
    assert_eq!(owned.as_bytes().as_ptr(), pointer);
    assert_eq!(owned.0.capacity(), 64);
    assert_eq!(owned, SealedState::from_sealed_bytes(&[86; 17]).unwrap());
    assert_eq!(
        SealedState::from_owned_sealed_bytes(Vec::new()),
        Err(RepositoryError::InvalidSealedStateSize)
    );
    assert!(SealedState::from_owned_sealed_bytes(vec![87; MAX_SEALED_STATE_BYTES]).is_ok());
    let mut excess = Vec::with_capacity(MAX_SEALED_STATE_BYTES + 1);
    excess.push(88);
    assert_eq!(
        SealedState::from_owned_sealed_bytes(excess),
        Err(RepositoryError::InvalidSealedStateSize)
    );
    assert_eq!(
        SealedState::from_owned_sealed_bytes(vec![89; MAX_SEALED_STATE_BYTES + 1]),
        Err(RepositoryError::InvalidSealedStateSize)
    );
}
