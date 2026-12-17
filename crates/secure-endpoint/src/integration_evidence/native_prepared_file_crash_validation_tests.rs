//! Pure fixed-frame and scenario checks, not native custody, process death,
//! file-publication recovery, signature verification or completion evidence.

use super::*;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

fn operation_fixture() -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([0x5a; 32]).unwrap()
}

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "fixed fixture projection changed");
}

fn input_projection(index: usize, operation: DurableOperationId) -> Vec<u8> {
    let mut bytes = b"WBGFCR01".to_vec();
    bytes.push(u8::try_from(index).unwrap());
    bytes.extend_from_slice(&operation.as_bytes());
    bytes
}

fn ready_projection(index: usize, input: &[u8]) -> Vec<u8> {
    let mut bytes = b"WBGFCK01".to_vec();
    bytes.push(u8::try_from(index).unwrap());
    bytes.extend_from_slice(&Sha256::digest(input));
    bytes
}

fn invalid_input(bytes: &[u8], index: usize) {
    assert!(
        decode_input(bytes, index).is_err(),
        "invalid input admitted"
    );
    assert!(
        ready_bytes(index, bytes).is_err(),
        "invalid input bound to readiness"
    );
}

#[test]
fn fixed_case_and_frame_bounds_are_independently_pinned() {
    assert_eq!(CASES, 8);
    assert_eq!(INPUT_BYTES, 41);
    assert_eq!(8 + 1 + 32, INPUT_BYTES);
}

#[test]
fn scenario_matrix_has_exact_roles_sources_cuts_and_disjoint_identity_triplets() {
    let mut identities = BTreeSet::new();
    let mut receivers = BTreeSet::new();
    let mut counts = [[[0usize; 2]; 2]; 2];
    for index in 0..8 {
        let case = scenario(index).unwrap();
        let owner = match case.kind {
            Kind::First => 0,
            Kind::Recovered => 1,
        };
        let expected_owner = usize::from(index >= 4);
        let expected_dm = (index / 2) % 2 == 1;
        let expected_point = if index % 2 == 0 {
            WorkPoint::BeforeCall
        } else {
            WorkPoint::AfterCall
        };
        let id = u16::try_from(5600 + 3 * index).unwrap();
        assert_eq!(owner, expected_owner);
        assert_eq!(case.id, id);
        assert_eq!(
            case.receiver_id,
            id + u16::try_from(expected_owner).unwrap()
        );
        assert_eq!(case.dm, expected_dm);
        assert_eq!(case.point, expected_point);
        counts[owner][usize::from(case.dm)][index % 2] += 1;
        assert!(
            receivers.insert(case.receiver_id),
            "receiver fixture IDs overlap"
        );
        for offset in 0..3 {
            let allocated = id.checked_add(offset).unwrap();
            assert!((5600..=5623).contains(&allocated));
            assert!(
                identities.insert(allocated),
                "fixture identity triplets overlap"
            );
        }
    }
    assert_eq!(counts, [[[1; 2]; 2]; 2]);
    assert_eq!(receivers.len(), 8);
    assert_eq!(identities.len(), 24);
}

#[test]
fn index_parser_accepts_only_canonical_decimal_zero_through_seven() {
    for index in 0..8 {
        assert_eq!(parse_index(&index.to_string()).unwrap(), index);
    }
    for raw in [
        "",
        " ",
        "-0",
        "-1",
        "+0",
        "+1",
        "00",
        "01",
        "07",
        "0007",
        "8",
        "9",
        "255",
        "256",
        "5600",
        " 1",
        "1 ",
        "\t1",
        "1\t",
        "1\n",
        "1\r\n",
        "1\0",
        "0x1",
        "1e0",
        "1.0",
        "1_0",
        "١",
        "７",
        "\u{feff}1",
        "18446744073709551616",
    ] {
        assert!(
            parse_index(raw).is_err(),
            "noncanonical fixture index admitted"
        );
    }
    for raw in [usize::MAX.to_string(), "9".repeat(128)] {
        assert!(
            parse_index(&raw).is_err(),
            "oversized fixture index admitted"
        );
    }
}

#[test]
fn input_encoding_matches_independent_exact_layout_for_every_case() {
    let operation = operation_fixture();
    for index in 0..8 {
        let bytes = encode_input(index, operation).unwrap();
        assert_eq!(bytes.len(), 41);
        same(&bytes, &input_projection(index, operation));
        assert!(
            decode_input(&bytes, index).unwrap().eq(&operation),
            "operation changed during fixed-frame roundtrip"
        );
        same(&encode_input(index, operation).unwrap(), &bytes);
    }
}

#[test]
fn all_input_prefixes_and_trailing_bytes_refuse_readiness_too() {
    for index in 0..8 {
        let bytes = input_projection(index, operation_fixture());
        for length in 0..bytes.len() {
            invalid_input(&bytes[..length], index);
        }
        for suffix in [
            vec![0],
            vec![b'\n'],
            vec![0xff],
            bytes.clone(),
            vec![0; 128],
        ] {
            let mut changed = bytes.clone();
            changed.extend_from_slice(&suffix);
            invalid_input(&changed, index);
        }
        assert!(decode_input(&bytes, index).is_ok());
        assert!(ready_bytes(index, &bytes).is_ok());
    }
}

#[test]
fn every_magic_byte_and_nonmatching_encoded_index_refuses() {
    for index in 0..8 {
        let bytes = input_projection(index, operation_fixture());
        for offset in 0..8 {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            invalid_input(&changed, index);
        }
        for selected in 0..=u8::MAX {
            if usize::from(selected) == index {
                continue;
            }
            let mut changed = bytes.clone();
            changed[8] = selected;
            invalid_input(&changed, index);
        }
        // The expected case is external context, not inferred from frame bytes.
        for expected in 0..8 {
            if expected != index {
                invalid_input(&bytes, expected);
            }
        }
    }
}

#[test]
fn zero_operation_refuses_but_each_single_nonzero_operation_byte_is_valid() {
    for index in 0..8 {
        let mut bytes = input_projection(index, operation_fixture());
        bytes[9..41].fill(0);
        invalid_input(&bytes, index);
        for offset in 0..32 {
            let mut selected = [0; 32];
            selected[offset] = 1;
            let operation = DurableOperationId::from_opaque_bytes(selected).unwrap();
            let bytes = input_projection(index, operation);
            same(&encode_input(index, operation).unwrap(), &bytes);
            assert!(decode_input(&bytes, index).unwrap().eq(&operation));
            same(
                &ready_bytes(index, &bytes).unwrap(),
                &ready_projection(index, &bytes),
            );
        }
    }
}

#[test]
fn invalid_scenarios_refuse_all_construction_and_decoding_paths() {
    let operation = operation_fixture();
    let bytes = input_projection(0, operation);
    for index in [8, 9, 255, 256, usize::MAX] {
        assert!(scenario(index).is_err(), "out-of-range scenario admitted");
        assert!(
            encode_input(index, operation).is_err(),
            "out-of-range encoder admitted"
        );
        invalid_input(&bytes, index);
        if let Ok(encoded_index) = u8::try_from(index) {
            let mut matched_but_invalid = bytes.clone();
            matched_but_invalid[8] = encoded_index;
            invalid_input(&matched_but_invalid, index);
        }
    }
}

#[test]
fn readiness_is_exact_and_binds_the_entire_input_including_case() {
    let operation = operation_fixture();
    let mut distinct = BTreeSet::new();
    for index in 0..8 {
        let input = input_projection(index, operation);
        let ready = ready_bytes(index, &input).unwrap();
        assert_eq!(ready.len(), 41);
        same(&ready, &ready_projection(index, &input));
        same(&ready[..8], b"WBGFCK01");
        assert_eq!(usize::from(ready[8]), index);
        same(&ready[9..], &Sha256::digest(&input));
        same(&ready_bytes(index, &input).unwrap(), &ready);
        invalid_input(&ready, index);
        assert!(
            distinct.insert(ready),
            "different cases share readiness bytes"
        );
    }
    assert_eq!(distinct.len(), 8);
}

#[test]
fn readiness_changes_for_every_valid_single_operation_byte_substitution() {
    // Exhaust all 32 positions and 255 alternate byte values in one fixed case;
    // the separate matrix test checks all eight case-index bindings.
    let index = 7;
    let original = input_projection(index, operation_fixture());
    let initial_ready = ready_bytes(index, &original).unwrap();
    let mut checked_mutations = 0;
    for offset in 0..32 {
        for value in 0..=u8::MAX {
            if value == 0x5a {
                continue;
            }
            let mut selected = [0x5a; 32];
            selected[offset] = value;
            let operation = DurableOperationId::from_opaque_bytes(selected).unwrap();
            let changed = input_projection(index, operation);
            assert!(decode_input(&changed, index).unwrap().eq(&operation));
            let ready = ready_bytes(index, &changed).unwrap();
            same(&ready, &ready_projection(index, &changed));
            assert!(
                !ready.eq(&initial_ready),
                "operation mutation was not bound to readiness"
            );
            checked_mutations += 1;
        }
    }
    assert_eq!(checked_mutations, 32 * 255);
    same(&ready_bytes(index, &original).unwrap(), &initial_ready);
}
