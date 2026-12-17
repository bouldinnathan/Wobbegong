#![cfg(feature = "integration-evidence")]

//! Structural codec tests only. Synthetic ciphertext/digests do not authenticate.

use wobbegong_secure_endpoint::integration_evidence::{
    EndpointWireError, EndpointWireErrorCode, FILE_HPKE_PROFILE_ID_V1,
    MAX_FILE_CIPHERTEXT_BYTES_V1, MAX_FILE_ENVELOPES_V1, MAX_FILE_PACKAGE_BYTES_V1,
    MAX_FILE_PAYLOAD_BYTES_V1, decode_canonical_encrypted_file_package_v1,
    decode_canonical_physical_file_bundle_v1, encode_canonical_physical_file_bundle_v1,
    encode_encrypted_file_package_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, Lane, WireProfileId, encode_v1};

type Fields = Vec<(u64, Vec<u8>)>;
type StructuralCheck = fn(&[u8]) -> Result<(), EndpointWireError>;

// Deliberately independent of the endpoint CBOR writer. It also permits the
// malformed field order/value fixtures that a checked constructor cannot make.
fn head(major: u8, value: u64) -> Vec<u8> {
    let mut result = vec![major << 5];
    match value {
        0..=23 => result[0] |= u8::try_from(value).unwrap(),
        24..=255 => {
            result[0] |= 0x18;
            result.push(u8::try_from(value).unwrap());
        }
        256..=65_535 => {
            result[0] |= 0x19;
            result.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
        }
        65_536..=4_294_967_295 => {
            result[0] |= 0x1a;
            result.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
        }
        _ => {
            result[0] |= 0x1b;
            result.extend_from_slice(&value.to_be_bytes());
        }
    }
    result
}

fn unsigned(value: u64) -> Vec<u8> {
    head(0, value)
}

fn bytes(value: &[u8]) -> Vec<u8> {
    let mut result = head(2, u64::try_from(value.len()).unwrap());
    result.extend_from_slice(value);
    result
}

fn array(values: &[&[u8]]) -> Vec<u8> {
    let mut result = head(4, u64::try_from(values.len()).unwrap());
    for value in values {
        result.extend_from_slice(&bytes(value));
    }
    result
}

fn map(fields: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut result = head(5, u64::try_from(fields.len()).unwrap());
    for (key, value) in fields {
        result.extend_from_slice(&unsigned(*key));
        result.extend_from_slice(value);
    }
    result
}

fn replace(fields: &Fields, key: usize, value: Vec<u8>) -> Vec<u8> {
    let mut changed = fields.clone();
    assert_eq!(changed[key].0, u64::try_from(key).unwrap());
    changed[key].1 = value;
    map(&changed)
}

fn envelope(tag: u8, payload_length: usize) -> Vec<u8> {
    let value = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        Lane::Standard,
        900,
        [tag; 32],
        vec![tag; payload_length],
    )
    .unwrap();
    encode_v1(&value).unwrap().as_bytes().to_vec()
}

fn physical_fields(envelopes: &[&[u8]]) -> Fields {
    vec![
        (0, unsigned(14)),
        (1, unsigned(1)),
        (2, bytes(&[0x11; 16])),
        (3, unsigned(800)),
        (4, array(envelopes)),
        (5, bytes(&[0x22; 32])),
        (6, bytes(&[0x33; 32])),
    ]
}

fn encrypted_fields(ciphertext: &[u8]) -> Fields {
    vec![
        (0, unsigned(30)),
        (1, unsigned(8)),
        (2, bytes(&[0x44; 16])),
        (3, unsigned(800)),
        (4, bytes(&[0x55; 32])),
        (5, bytes(ciphertext)),
    ]
}

fn physical_result(input: &[u8]) -> Result<(), EndpointWireError> {
    decode_canonical_physical_file_bundle_v1(
        input,
        MAX_FILE_PACKAGE_BYTES_V1,
        MAX_FILE_ENVELOPES_V1,
    )
    .map(|_| ())
}

fn encrypted_result(input: &[u8]) -> Result<(), EndpointWireError> {
    decode_canonical_encrypted_file_package_v1(input, MAX_FILE_PACKAGE_BYTES_V1).map(|_| ())
}

fn is_borrowed(whole: &[u8], part: &[u8]) {
    let start = whole.as_ptr() as usize;
    let address = part.as_ptr() as usize;
    assert!(address >= start);
    assert!(address + part.len() <= start + whole.len());
}

#[test]
fn physical_exact_projection_preserves_order_duplicates_and_borrowed_bytes() {
    let first = envelope(9, 17);
    let second = envelope(7, 29);
    let items = [second.as_slice(), first.as_slice(), second.as_slice()];
    let expected = map(&physical_fields(&items));
    assert_eq!(&expected[..6], &[0xa7, 0, 14, 1, 1, 2]);
    let encoded =
        encode_canonical_physical_file_bundle_v1([0x11; 16], 800, &items, [0x22; 32], [0x33; 32])
            .unwrap();
    assert_eq!(encoded.as_bytes(), expected);
    let decoded = decode_canonical_physical_file_bundle_v1(&expected, expected.len(), 3).unwrap();
    assert_eq!(decoded.as_bytes().as_ptr(), expected.as_ptr());
    assert_eq!(decoded.as_bytes(), expected);
    assert_eq!(decoded.bundle_handle(), [0x11; 16]);
    assert_eq!(decoded.expiry_bucket(), 800);
    assert_eq!(decoded.manifest_digest(), [0x22; 32]);
    assert_eq!(decoded.manifest_authenticator(), [0x33; 32]);
    assert_eq!(decoded.envelopes(), &items);
    for item in decoded.envelopes() {
        is_borrowed(&expected, item);
    }
    assert_eq!(
        format!("{encoded:?}"),
        "EncodedPhysicalFileBundleV1([redacted])"
    );
    assert_eq!(
        format!("{decoded:?}"),
        "CanonicalPhysicalFileBundleV1([redacted])"
    );
}

#[test]
fn encrypted_exact_projection_borrows_unverified_ciphertext() {
    let ciphertext = [0x66; 17];
    let expected = map(&encrypted_fields(&ciphertext));
    assert_eq!(&expected[..7], &[0xa6, 0, 0x18, 30, 1, 8, 2]);
    let encoded =
        encode_encrypted_file_package_v1([0x44; 16], 800, [0x55; 32], &ciphertext).unwrap();
    assert_eq!(encoded.as_bytes(), expected);
    let decoded = decode_canonical_encrypted_file_package_v1(&expected, expected.len()).unwrap();
    assert_eq!(decoded.as_bytes().as_ptr(), expected.as_ptr());
    assert_eq!(decoded.as_bytes(), expected);
    assert_eq!(decoded.bundle_handle(), [0x44; 16]);
    assert_eq!(decoded.expiry_bucket(), 800);
    assert_eq!(decoded.encapsulated_key(), [0x55; 32]);
    assert_eq!(decoded.ciphertext(), ciphertext);
    is_borrowed(&expected, decoded.ciphertext());
    assert_eq!(
        format!("{encoded:?}"),
        "EncodedEncryptedFilePackageV1([redacted])"
    );
    assert_eq!(
        format!("{decoded:?}"),
        "CanonicalEncryptedFilePackageV1([redacted])"
    );
}

#[test]
fn positive_expiry_boundaries_have_independent_exact_encodings() {
    let item = envelope(1, 17);
    for expiry in [1, 23, 24, 255, 256, 65_535, 65_536, u64::MAX] {
        let physical = encode_canonical_physical_file_bundle_v1(
            [0x11; 16],
            expiry,
            &[&item],
            [0x22; 32],
            [0x33; 32],
        )
        .unwrap();
        assert_eq!(
            physical.as_bytes(),
            replace(&physical_fields(&[&item]), 3, unsigned(expiry))
        );
        assert!(physical_result(physical.as_bytes()).is_ok());
        let encrypted =
            encode_encrypted_file_package_v1([0x44; 16], expiry, [0x55; 32], &[0x66; 17]).unwrap();
        assert_eq!(
            encrypted.as_bytes(),
            replace(&encrypted_fields(&[0x66; 17]), 3, unsigned(expiry))
        );
        assert!(encrypted_result(encrypted.as_bytes()).is_ok());
    }
}

#[test]
fn structural_zero_fields_are_not_confused_with_authentication() {
    let item = envelope(2, 17);
    let physical =
        encode_canonical_physical_file_bundle_v1([0; 16], 1, &[&item], [0; 32], [0; 32]).unwrap();
    let decoded =
        decode_canonical_physical_file_bundle_v1(physical.as_bytes(), physical.as_bytes().len(), 1)
            .unwrap();
    assert_eq!(decoded.bundle_handle(), [0; 16]);
    assert_eq!(decoded.manifest_digest(), [0; 32]);
    assert_eq!(decoded.manifest_authenticator(), [0; 32]);
    assert!(
        encode_canonical_physical_file_bundle_v1([1; 16], 0, &[&item], [2; 32], [3; 32]).is_err()
    );
    assert!(physical_result(&replace(&physical_fields(&[&item]), 3, unsigned(0))).is_err());
    for (handle, expiry, encapped) in [
        ([0; 16], 1, [1; 32]),
        ([1; 16], 0, [1; 32]),
        ([1; 16], 1, [0; 32]),
    ] {
        assert!(encode_encrypted_file_package_v1(handle, expiry, encapped, &[0; 17]).is_err());
    }
    let fields = encrypted_fields(&[0; 17]);
    for (key, value) in [(2, bytes(&[0; 16])), (3, unsigned(0)), (4, bytes(&[0; 32]))] {
        assert!(encrypted_result(&replace(&fields, key, value)).is_err());
    }
    // Structurally nonzero encapsulation plus synthetic zeros is not HPKE proof.
    assert!(encrypted_result(&map(&fields)).is_ok());
}

#[test]
fn envelope_count_zero_257_and_caller_limits_refuse() {
    let item = envelope(1, 17);
    for count in [0, 257] {
        let items = vec![item.as_slice(); count];
        assert!(
            encode_canonical_physical_file_bundle_v1([1; 16], 1, &items, [2; 32], [3; 32]).is_err()
        );
        assert!(physical_result(&map(&physical_fields(&items))).is_err());
    }
    let items = vec![item.as_slice(); 256];
    let encoded =
        encode_canonical_physical_file_bundle_v1([1; 16], 1, &items, [2; 32], [3; 32]).unwrap();
    let decoded =
        decode_canonical_physical_file_bundle_v1(encoded.as_bytes(), encoded.as_bytes().len(), 256)
            .unwrap();
    assert_eq!(decoded.envelopes().len(), 256);
    assert!(
        decode_canonical_physical_file_bundle_v1(encoded.as_bytes(), encoded.as_bytes().len(), 255)
            .is_err()
    );
    for count in [0, 257, usize::MAX] {
        assert_eq!(
            decode_canonical_physical_file_bundle_v1(
                encoded.as_bytes(),
                MAX_FILE_PACKAGE_BYTES_V1,
                count
            )
            .unwrap_err()
            .code(),
            EndpointWireErrorCode::InvalidLimits
        );
    }
}

#[test]
fn all_registered_envelope_classes_are_preserved_without_repadding() {
    let items: Vec<_> = [17, 1_024, 4_096, 65_400]
        .into_iter()
        .map(|length| envelope(5, length))
        .collect();
    assert_eq!(
        items.iter().map(Vec::len).collect::<Vec<_>>(),
        [1_024, 4_096, 16_384, 65_536]
    );
    let slices: Vec<_> = items.iter().map(Vec::as_slice).collect();
    let encoded =
        encode_canonical_physical_file_bundle_v1([0x11; 16], 800, &slices, [0x22; 32], [0x33; 32])
            .unwrap();
    assert_eq!(encoded.as_bytes(), map(&physical_fields(&slices)));
    let decoded = decode_canonical_physical_file_bundle_v1(
        encoded.as_bytes(),
        encoded.as_bytes().len(),
        slices.len(),
    )
    .unwrap();
    assert_eq!(decoded.envelopes(), slices);
}

#[test]
fn whole_bundle_bound_rejects_256_full_size_envelopes() {
    let large = envelope(3, 65_400);
    assert_eq!(large.len(), 65_536);
    let accepted_items = vec![large.as_slice(); 255];
    let accepted = encode_canonical_physical_file_bundle_v1(
        [1; 16],
        u64::MAX,
        &accepted_items,
        [2; 32],
        [3; 32],
    )
    .unwrap();
    assert!(accepted.as_bytes().len() < MAX_FILE_PACKAGE_BYTES_V1);
    assert!(physical_result(accepted.as_bytes()).is_ok());
    drop(accepted);
    let rejected_items = vec![large.as_slice(); 256];
    assert!(
        encode_canonical_physical_file_bundle_v1(
            [1; 16],
            u64::MAX,
            &rejected_items,
            [2; 32],
            [3; 32]
        )
        .is_err()
    );
    let oversized = map(&physical_fields(&rejected_items));
    assert!(oversized.len() > MAX_FILE_PACKAGE_BYTES_V1);
    assert_eq!(
        physical_result(&oversized).unwrap_err().code(),
        EndpointWireErrorCode::ObjectLimit
    );
}

#[test]
fn encrypted_ciphertext_and_complete_object_ceilings_are_exact() {
    assert_eq!(MAX_FILE_PACKAGE_BYTES_V1, 16_777_216);
    assert_eq!(MAX_FILE_ENVELOPES_V1, 256);
    assert_eq!(MAX_FILE_PAYLOAD_BYTES_V1, 16_777_125);
    assert_eq!(MAX_FILE_CIPHERTEXT_BYTES_V1, 16_777_141);
    assert_eq!(FILE_HPKE_PROFILE_ID_V1, 8);
    let ciphertext = vec![7; MAX_FILE_CIPHERTEXT_BYTES_V1];
    let encoded =
        encode_encrypted_file_package_v1([1; 16], u64::MAX, [2; 32], &ciphertext).unwrap();
    assert_eq!(encoded.as_bytes().len(), MAX_FILE_PACKAGE_BYTES_V1);
    let decoded =
        decode_canonical_encrypted_file_package_v1(encoded.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap();
    assert_eq!(decoded.ciphertext(), ciphertext);
    let mut oversized = encoded.as_bytes().to_vec();
    oversized.push(0);
    assert_eq!(
        encrypted_result(&oversized).unwrap_err().code(),
        EndpointWireErrorCode::ObjectLimit
    );
    let oversized_ciphertext = vec![7; MAX_FILE_CIPHERTEXT_BYTES_V1 + 1];
    assert!(encode_encrypted_file_package_v1([1; 16], 1, [2; 32], &oversized_ciphertext).is_err());
    for length in [0, 1, 15, 16] {
        assert!(encode_encrypted_file_package_v1([1; 16], 1, [2; 32], &vec![7; length]).is_err());
        assert!(encrypted_result(&map(&encrypted_fields(&vec![7; length]))).is_err());
    }
}

#[test]
fn caller_byte_limits_are_checked_before_parsing() {
    let item = envelope(1, 17);
    let physical = map(&physical_fields(&[&item]));
    let encrypted = map(&encrypted_fields(&[4; 17]));
    for limit in [0, MAX_FILE_PACKAGE_BYTES_V1 + 1, usize::MAX] {
        assert_eq!(
            decode_canonical_physical_file_bundle_v1(&physical, limit, 1)
                .unwrap_err()
                .code(),
            EndpointWireErrorCode::InvalidLimits
        );
        assert_eq!(
            decode_canonical_encrypted_file_package_v1(&encrypted, limit)
                .unwrap_err()
                .code(),
            EndpointWireErrorCode::InvalidLimits
        );
    }
    assert_eq!(
        decode_canonical_physical_file_bundle_v1(&physical, physical.len() - 1, 1)
            .unwrap_err()
            .code(),
        EndpointWireErrorCode::ObjectLimit
    );
    assert_eq!(
        decode_canonical_encrypted_file_package_v1(&encrypted, encrypted.len() - 1)
            .unwrap_err()
            .code(),
        EndpointWireErrorCode::ObjectLimit
    );
    assert!(decode_canonical_physical_file_bundle_v1(&physical, physical.len(), 1).is_ok());
    assert!(decode_canonical_encrypted_file_package_v1(&encrypted, encrypted.len()).is_ok());
}

#[test]
fn every_truncation_and_trailing_byte_is_rejected() {
    let item = envelope(1, 17);
    for (valid, check) in [
        (
            map(&physical_fields(&[&item])),
            physical_result as StructuralCheck,
        ),
        (
            map(&encrypted_fields(&[4; 17])),
            encrypted_result as StructuralCheck,
        ),
    ] {
        assert!(check(&valid).is_ok());
        for end in 0..valid.len() {
            assert!(check(&valid[..end]).is_err());
        }
        for tail in [0, 0xff] {
            let mut trailing = valid.clone();
            trailing.push(tail);
            assert_eq!(
                check(&trailing).unwrap_err().code(),
                EndpointWireErrorCode::TrailingBytes
            );
        }
    }
}

#[test]
fn malformed_map_order_keys_shapes_and_profiles_refuse() {
    let item = envelope(1, 17);
    for (fields, check) in [
        (
            physical_fields(&[&item]),
            physical_result as StructuralCheck,
        ),
        (
            encrypted_fields(&[4; 17]),
            encrypted_result as StructuralCheck,
        ),
    ] {
        for major in [0, 2, 3, 4, 6, 7] {
            let mut wrong = map(&fields);
            wrong[0] = (major << 5) | u8::try_from(fields.len()).unwrap();
            assert!(check(&wrong).is_err());
        }
        let mut changed = fields.clone();
        changed.swap(2, 3);
        assert!(check(&map(&changed)).is_err());
        changed = fields.clone();
        changed[3].0 = 2;
        assert!(check(&map(&changed)).is_err());
        changed = fields.clone();
        changed[2].0 = 99;
        assert!(check(&map(&changed)).is_err());
        changed = fields.clone();
        changed.pop();
        assert!(check(&map(&changed)).is_err());
        changed = fields.clone();
        changed.push((99, unsigned(1)));
        assert!(check(&map(&changed)).is_err());
        assert_eq!(
            check(&replace(&fields, 0, unsigned(999)))
                .unwrap_err()
                .code(),
            EndpointWireErrorCode::UnsupportedSchema
        );
        assert_eq!(
            check(&replace(&fields, 1, unsigned(999)))
                .unwrap_err()
                .code(),
            EndpointWireErrorCode::UnsupportedProfile
        );
        for key in 0..fields.len() {
            for wrong in [vec![0xf6], vec![0xf4], vec![0x20], vec![0x60], vec![0xa0]] {
                assert!(check(&replace(&fields, key, wrong)).is_err());
            }
        }
    }
}

#[test]
fn fixed_field_lengths_and_hostile_declared_lengths_refuse() {
    let item = envelope(1, 17);
    let physical = physical_fields(&[&item]);
    let encrypted = encrypted_fields(&[4; 17]);
    for (fields, check, fixed) in [
        (
            &physical,
            physical_result as StructuralCheck,
            vec![(2, 16), (5, 32), (6, 32)],
        ),
        (
            &encrypted,
            encrypted_result as StructuralCheck,
            vec![(2, 16), (4, 32)],
        ),
    ] {
        for (key, size) in fixed {
            for length in [0, size - 1, size + 1] {
                assert!(check(&replace(fields, key, bytes(&vec![1; length]))).is_err());
            }
            assert!(check(&replace(fields, key, head(2, u64::MAX))).is_err());
        }
    }
    assert!(physical_result(&replace(&physical, 4, head(4, u64::MAX))).is_err());
    let mut impossible_envelope = head(4, 1);
    impossible_envelope.extend_from_slice(&head(2, u64::MAX));
    assert!(physical_result(&replace(&physical, 4, impossible_envelope)).is_err());
    assert!(encrypted_result(&replace(&encrypted, 5, head(2, u64::MAX))).is_err());
}

fn widen_head(value: &[u8]) -> Vec<u8> {
    let major = value[0] & 0xe0;
    let mut result = match value[0] & 0x1f {
        small @ 0..=23 => vec![major | 0x18, small],
        24 => vec![major | 0x19, 0, value[1]],
        25 => vec![major | 0x1a, 0, 0, value[1], value[2]],
        _ => panic!("fixture only widens small canonical heads"),
    };
    let original_head = match value[0] & 0x1f {
        0..=23 => 1,
        24 => 2,
        25 => 3,
        _ => unreachable!(),
    };
    result.extend_from_slice(&value[original_head..]);
    result
}

#[test]
fn nonminimal_integer_length_map_and_array_heads_refuse() {
    let item = envelope(1, 17);
    for (fields, check) in [
        (
            physical_fields(&[&item]),
            physical_result as StructuralCheck,
        ),
        (
            encrypted_fields(&[4; 17]),
            encrypted_result as StructuralCheck,
        ),
    ] {
        assert_eq!(
            check(&widen_head(&map(&fields))).unwrap_err().code(),
            EndpointWireErrorCode::NonCanonicalEncoding
        );
        for (key, (_, value)) in fields.iter().enumerate() {
            assert_eq!(
                check(&replace(&fields, key, widen_head(value)))
                    .unwrap_err()
                    .code(),
                EndpointWireErrorCode::NonCanonicalEncoding
            );
            let mut wrong = head(5, u64::try_from(fields.len()).unwrap());
            for (index, (field_key, field_value)) in fields.iter().enumerate() {
                let encoded_key = unsigned(*field_key);
                wrong.extend_from_slice(&if index == key {
                    widen_head(&encoded_key)
                } else {
                    encoded_key
                });
                wrong.extend_from_slice(field_value);
            }
            assert_eq!(
                check(&wrong).unwrap_err().code(),
                EndpointWireErrorCode::NonCanonicalEncoding
            );
        }
        let mut indefinite = map(&fields);
        indefinite[0] = 0xbf;
        indefinite.push(0xff);
        assert!(check(&indefinite).is_err());
    }
    let mut nonminimal_envelope = head(4, 1);
    nonminimal_envelope.extend_from_slice(&widen_head(&bytes(&item)));
    assert_eq!(
        physical_result(&replace(&physical_fields(&[&item]), 4, nonminimal_envelope))
            .unwrap_err()
            .code(),
        EndpointWireErrorCode::NonCanonicalEncoding
    );
}

#[test]
fn embedded_envelopes_require_exact_canonical_carrier_bytes() {
    let valid = envelope(1, 17);
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut padding = valid.clone();
    assert_eq!(padding.last(), Some(&0));
    *padding.last_mut().unwrap() = 1;
    for malformed in [
        Vec::new(),
        vec![1],
        vec![1; 1_023],
        vec![1; 65_537],
        trailing,
        padding,
    ] {
        assert!(
            encode_canonical_physical_file_bundle_v1([1; 16], 1, &[&malformed], [2; 32], [3; 32])
                .is_err()
        );
        assert!(physical_result(&map(&physical_fields(&[&malformed]))).is_err());
    }
    assert!(physical_result(&map(&physical_fields(&[&valid]))).is_ok());
}

#[test]
fn disjoint_schemas_profiles_and_legacy_wbgf_have_no_fallback() {
    let item = envelope(1, 17);
    let physical = physical_fields(&[&item]);
    let encrypted = encrypted_fields(&[4; 17]);
    assert!(encrypted_result(&map(&physical)).is_err());
    assert!(physical_result(&map(&encrypted)).is_err());
    for profile in [0, 2, 3, 7, 8, u64::MAX] {
        assert!(physical_result(&replace(&physical, 1, unsigned(profile))).is_err());
    }
    for profile in [0, 1, 2, 3, 7, 9, u64::MAX] {
        assert!(encrypted_result(&replace(&encrypted, 1, unsigned(profile))).is_err());
    }
    for legacy in [
        b"WBGF".to_vec(),
        [b"WBGF\0\x01\0\x01".as_slice(), &[0; 64]].concat(),
        item,
    ] {
        assert!(physical_result(&legacy).is_err());
        assert!(encrypted_result(&legacy).is_err());
    }
}

#[test]
fn rejections_have_only_fixed_content_free_diagnostics() {
    let item = envelope(1, 17);
    for error in [
        physical_result(&replace(&physical_fields(&[&item]), 0, unsigned(99))).unwrap_err(),
        encrypted_result(&replace(&encrypted_fields(&[4; 17]), 0, unsigned(99))).unwrap_err(),
    ] {
        assert_eq!(error.code(), EndpointWireErrorCode::UnsupportedSchema);
        assert_eq!(
            error.to_string(),
            "endpoint wire rejected: UnsupportedSchema"
        );
        assert_eq!(
            format!("{error:?}"),
            "EndpointWireError { code: UnsupportedSchema }"
        );
    }
}
