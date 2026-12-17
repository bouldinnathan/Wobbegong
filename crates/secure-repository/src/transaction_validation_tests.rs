use super::*;

#[test]
fn validation_matches_canonical_bytes_for_all_mutation_families() {
    let all = all_mutations();
    let mut groups: Vec<_> = all.iter().map(|value| vec![value.clone()]).collect();
    groups.push(all.clone());
    groups.push(all.into_iter().rev().collect());
    for profile in [profile(), RepositoryProfile::new(2, 3).unwrap()] {
        for mutations in &groups {
            let tx =
                RepositoryTransaction::new_canonical(profile, anchor(), mutations.clone()).unwrap();
            let checked = validate_transaction_v1(profile, &tx).unwrap();
            let encoded = encode_transaction_v1(profile, &tx).unwrap();
            assert_eq!(checked, encoded.len());
            assert_eq!(
                decode_transaction_v1(encoded.as_bytes(), profile).unwrap(),
                tx
            );
        }
    }
}

#[test]
fn validation_rejects_changed_tip_anchor_profile_and_payload() {
    let original = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::PutReassembly {
            handle: handle(23),
            sealed_state: sealed(24),
        }],
    )
    .unwrap();
    for field in 0..5 {
        let mut tx = original.clone();
        let mut selected = profile();
        match field {
            0 => tx.new_store_tip = AuthenticatedStoreTip::from_opaque_bytes([71; 32]).unwrap(),
            1 => tx.expected_generation = StoreGeneration::new(9).unwrap(),
            2 => tx.expected_writer_epoch = WriterEpoch::from_opaque_bytes([72; 16]).unwrap(),
            3 => selected = RepositoryProfile::new(2, 3).unwrap(),
            _ => {
                tx.mutations[0] = RepositoryMutation::PutReassembly {
                    handle: handle(23),
                    sealed_state: sealed(25),
                };
            }
        }
        assert_eq!(
            validate_transaction_v1(selected, &tx),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
        assert_eq!(
            encode_transaction_v1(selected, &tx),
            Err(RepositoryError::InvalidTransactionEncoding)
        );
    }
}

fn at_limit(extra: usize) -> RepositoryTransaction {
    let last =
        MAX_ENCODED_TRANSACTION_BYTES - HEADER_BYTES - 4 - 8 * 41 - 7 * MAX_SEALED_STATE_BYTES;
    let mutations = (0..8)
        .map(|index| RepositoryMutation::PutReassembly {
            handle: handle(index + 1),
            sealed_state: SealedState::from_owned_sealed_bytes(vec![
                53;
                if index < 7 {
                    MAX_SEALED_STATE_BYTES
                } else {
                    last + extra
                }
            ])
            .unwrap(),
        })
        .collect::<Vec<_>>();
    let (tip, _) = measure_and_hash_mutations(profile(), anchor(), &mutations).unwrap();
    RepositoryTransaction::new(
        anchor().generation(),
        anchor().writer_epoch(),
        anchor().tip(),
        tip,
        mutations,
    )
    .unwrap()
}

#[test]
fn validation_enforces_complete_length_before_collecting_any_output() {
    let exact = at_limit(0);
    assert_eq!(
        validate_transaction_v1(profile(), &exact).unwrap(),
        MAX_ENCODED_TRANSACTION_BYTES
    );
    assert_eq!(
        encode_transaction_v1(profile(), &exact).unwrap().len(),
        MAX_ENCODED_TRANSACTION_BYTES
    );
    let over = at_limit(1);
    assert_eq!(
        validate_transaction_v1(profile(), &over),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    let mut count = Encoder::counting_with_limit(MAX_ENCODED_TRANSACTION_BYTES);
    write_mutations(&mut count, &exact.mutations).unwrap();
    assert!(matches!(count.output, Output::Count));
    assert_eq!(count.length(), MAX_ENCODED_TRANSACTION_BYTES - HEADER_BYTES);
}

#[test]
fn encoding_validation_cannot_replace_live_anchor_admission() {
    let tx = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::ConsumePrekey(handle(26))],
    )
    .unwrap();
    assert!(validate_transaction_v1(profile(), &tx).is_ok());
    let repository = crate::RepositoryContractModel::new(
        profile(),
        StoreGeneration::new(anchor().generation().get() + 1).unwrap(),
        anchor().writer_epoch(),
        anchor().tip(),
    );
    assert_eq!(
        repository.stage_transaction(tx).err(),
        Some(RepositoryError::StaleGeneration)
    );
    assert!(!repository.has_prekey_claim(handle(26)));
}

#[test]
fn empty_or_excess_mutation_counts_still_refuse_before_tip_validation() {
    let mut tx = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::ConsumePrekey(handle(27))],
    )
    .unwrap();
    for count in [0, MAX_MUTATIONS_PER_TRANSACTION + 1] {
        tx.mutations = vec![RepositoryMutation::ConsumePrekey(handle(27)); count];
        assert_eq!(
            validate_transaction_v1(profile(), &tx),
            Err(RepositoryError::InvalidTransactionSize)
        );
    }
}
