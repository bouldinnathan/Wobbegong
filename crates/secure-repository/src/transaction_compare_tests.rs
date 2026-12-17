use super::*;

#[test]
fn comparison_borrows_exact_input_across_every_chunk_boundary() {
    let bytes = b"canonical bytes with arbitrary writer boundaries";
    for split in 0..=bytes.len() {
        let mut output = Encoder::comparing(bytes, bytes.len()).unwrap();
        let Output::Compare { expected, failed } = &output.output else {
            panic!("comparison must borrow input, without collecting output");
        };
        assert!(std::ptr::eq(*expected, bytes.as_slice()));
        assert!(!failed);
        output.bytes(&[]).unwrap();
        output.bytes(&bytes[..split]).unwrap();
        output.bytes(&[]).unwrap();
        output.bytes(&bytes[split..]).unwrap();
        assert_eq!(output.length(), bytes.len());
        output.finish_comparison().unwrap();
    }
}

#[test]
fn every_mismatch_and_overrun_irreversibly_refuses_comparison() {
    let bytes = b"exact bytes";
    for index in 0..bytes.len() {
        let mut output = Encoder::comparing(bytes, bytes.len()).unwrap();
        output.bytes(&bytes[..index]).unwrap();
        assert!(output.u8(bytes[index] ^ 1).is_err());
        assert_eq!(output.length(), index);
        assert!(output.bytes(&bytes[index..]).is_err());
        assert!(output.bytes(&[]).is_err());
        assert!(output.finish_comparison().is_err());
    }
    let mut output = Encoder::comparing(bytes, bytes.len()).unwrap();
    output.bytes(bytes).unwrap();
    assert!(output.u8(0).is_err());
    assert_eq!(output.length(), bytes.len());
    assert!(output.bytes(&[]).is_err());
    assert!(output.finish_comparison().is_err());
}

#[test]
fn incomplete_wrong_mode_and_oversize_comparisons_refuse() {
    let bytes = b"exact bytes";
    assert!(Encoder::comparing(bytes, bytes.len() - 1).is_err());
    for length in 0..bytes.len() {
        let mut output = Encoder::comparing(bytes, bytes.len()).unwrap();
        output.bytes(&bytes[..length]).unwrap();
        assert!(output.finish_comparison().is_err());
        let mut short = Encoder::comparing(&bytes[..length], bytes.len()).unwrap();
        assert!(short.bytes(bytes).is_err());
        assert!(short.finish_comparison().is_err());
    }
    for output in [
        Encoder::counting(),
        Encoder::hashing(Sha256::new()),
        Encoder::exact(0),
    ] {
        assert!(output.finish_comparison().is_err());
    }
    Encoder::comparing(&[], 0)
        .unwrap()
        .finish_comparison()
        .unwrap();
    assert!(decode_transaction_v1(&[], profile()).is_err());
}

#[test]
fn comparison_arithmetic_failure_cannot_be_cleared() {
    let mut output = Encoder::comparing(&[], 0).unwrap();
    output.length = usize::MAX;
    output.maximum = usize::MAX;
    assert!(output.u8(1).is_err());
    output.length = 0;
    assert!(output.bytes(&[]).is_err());
    assert!(output.finish_comparison().is_err());

    if let Some(too_large) = usize::try_from(u32::MAX).unwrap().checked_add(1) {
        let mut output = Encoder::comparing(&[], 0).unwrap();
        assert!(output.u32_len(too_large).is_err());
        assert!(output.bytes(&[]).is_err());
        assert!(output.finish_comparison().is_err());
    }
}

#[test]
fn all_42_mutation_families_decode_with_exact_canonical_comparison() {
    let mutations = super::backing_tests::all_input_mutations();
    let tags = mutations
        .iter()
        .map(|value| encode_mutation(value).unwrap().0)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(tags, (0..=41).collect());
    for selected in [profile(), RepositoryProfile::new(2, 2).unwrap()] {
        let mut groups = mutations
            .iter()
            .cloned()
            .map(|value| vec![value])
            .collect::<Vec<_>>();
        groups.push(mutations.clone());
        groups.push(mutations.iter().rev().cloned().collect());
        for group in groups {
            let tx = RepositoryTransaction::new_canonical(selected, anchor(), group).unwrap();
            let encoded = encode_transaction_v1(selected, &tx).unwrap();
            let decoded = decode_transaction_v1(encoded.as_bytes(), selected).unwrap();
            assert_eq!(decoded, tx);
            assert_eq!(encode_transaction_v1(selected, &decoded).unwrap(), encoded);
        }
    }
}

#[test]
fn comparison_does_not_replace_transaction_tip_or_framing_validation() {
    let tx = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::PutReassembly {
            handle: handle(51),
            sealed_state: sealed(52),
        }],
    )
    .unwrap();
    let bytes = encode_transaction_v1(profile(), &tx).unwrap().into_bytes();
    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        assert!(
            decode_transaction_v1(&changed, profile()).is_err(),
            "byte {index}"
        );
    }
    for length in 0..bytes.len() {
        assert!(decode_transaction_v1(&bytes[..length], profile()).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_transaction_v1(&trailing, profile()).is_err());
    assert!(decode_transaction_v1(&bytes, RepositoryProfile::new(1, 2).unwrap()).is_err());
}

#[test]
fn large_transaction_comparison_retains_only_the_borrowed_input() {
    let tx = RepositoryTransaction::new_canonical(
        profile(),
        anchor(),
        vec![RepositoryMutation::PutReassembly {
            handle: handle(53),
            sealed_state: SealedState::from_owned_sealed_bytes(vec![54; MAX_SEALED_STATE_BYTES])
                .unwrap(),
        }],
    )
    .unwrap();
    let encoded = encode_transaction_v1(profile(), &tx).unwrap();
    let mut output = Encoder::comparing(encoded.as_bytes(), MAX_ENCODED_TRANSACTION_BYTES).unwrap();
    write_transaction(&mut output, profile(), &tx).unwrap();
    let Output::Compare { expected, failed } = &output.output else {
        panic!("comparison must not collect a second encoded transaction");
    };
    assert!(std::ptr::eq(*expected, encoded.as_bytes()));
    assert!(!failed);
    output.finish_comparison().unwrap();
    assert_eq!(
        decode_transaction_v1(encoded.as_bytes(), profile()).unwrap(),
        tx
    );
}
