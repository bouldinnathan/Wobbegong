#![cfg(feature = "integration-evidence")]

use ed25519_dalek::SigningKey;
use wobbegong_secure_endpoint::integration_evidence::{
    DeleteOwnedContentCapabilityCommitment, EndpointWireErrorCode, MAX_DELETE_OWNED_EVENT_BYTES_V1,
    decode_canonical_delete_owned_v1, delete_owned_authorization_statement,
    encode_canonical_delete_owned_v1,
};
use wobbegong_secure_endpoint::{DeleteOwnedEventV1, EndpointError, EventId};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};

fn identity() -> IdentityRoot {
    IdentityRoot::from_bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes()).unwrap()
}

fn event(generation: u64, commitment: [u8; 32], signature: [u8; 64]) -> DeleteOwnedEventV1 {
    DeleteOwnedEventV1::from_signed_parts(
        EventId::from_bytes([0x11; 32]),
        EventId::from_bytes([0x22; 32]),
        identity(),
        DeviceId::from_bytes([0x33; 32]),
        generation,
        commitment,
        signature,
    )
    .unwrap()
}

fn bytes(event: &DeleteOwnedEventV1) -> Vec<u8> {
    encode_canonical_delete_owned_v1(event).as_bytes().to_vec()
}

fn assert_code(value: &[u8], expected: EndpointWireErrorCode) {
    assert_eq!(
        decode_canonical_delete_owned_v1(value, MAX_DELETE_OWNED_EVENT_BYTES_V1)
            .unwrap_err()
            .code(),
        expected
    );
}

fn published_bytes() -> Vec<u8> {
    let source = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    published_field(source, "DELETE-OWNED-POSITIVE-001", "segments=")
}

fn published_field(source: &str, vector: &str, prefix: &str) -> Vec<u8> {
    let marker = format!("vector={vector}");
    let line = source
        .lines()
        .skip_while(|line| *line != marker)
        .skip(1)
        .take_while(|line| !line.is_empty())
        .find(|line| line.starts_with(prefix))
        .unwrap();
    expand_segments(line.strip_prefix(prefix).unwrap())
}

fn expand_segments(value: &str) -> Vec<u8> {
    let mut output = Vec::new();
    let mut start = 0;
    let mut depth = 0;
    for (index, byte) in value.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                expand_segment(&mut output, &value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    expand_segment(&mut output, &value[start..]);
    output
}

fn expand_segment(output: &mut Vec<u8>, segment: &str) {
    if let Some(hex) = segment
        .strip_prefix("HEX(")
        .and_then(|v| v.strip_suffix(')'))
    {
        for index in (0..hex.len()).step_by(2) {
            output.push(u8::from_str_radix(&hex[index..index + 2], 16).unwrap());
        }
    } else if let Some(repeat) = segment
        .strip_prefix("REPEAT(")
        .and_then(|v| v.strip_suffix(')'))
    {
        let mut parts = repeat.split(',');
        let byte = u8::from_str_radix(parts.next().unwrap(), 16).unwrap();
        let count = parts.next().unwrap().parse::<usize>().unwrap();
        output.extend(std::iter::repeat_n(byte, count));
    } else {
        panic!("unsupported vector segment: {segment}");
    }
}

#[test]
fn published_positive_round_trips_exactly() {
    let expected = published_bytes();
    assert_eq!(expected.len(), 249);
    assert_eq!(&expected[..7], &[0xa9, 0x00, 0x0c, 0x01, 0x02, 0x02, 0x58]);
    let decoded =
        decode_canonical_delete_owned_v1(&expected, MAX_DELETE_OWNED_EVENT_BYTES_V1).unwrap();
    assert_eq!(
        encode_canonical_delete_owned_v1(&decoded.to_event()).as_bytes(),
        expected
    );
    assert_eq!(decoded.as_bytes().as_ptr(), expected.as_ptr());
    let source = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    let statement = delete_owned_authorization_statement(
        EventId::from_bytes([0x11; 32]),
        EventId::from_bytes([0x22; 32]),
        IdentityRoot::from_bytes([0x33; 32]).unwrap(),
        DeviceId::from_bytes([0x44; 32]),
        1,
        DeleteOwnedContentCapabilityCommitment::from_bytes([0x55; 32]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        statement,
        published_field(source, "DELETE-OWNED-POSITIVE-001", "signature_preimage=")
    );
}

#[test]
fn published_negative_delete_vectors_reject() {
    let source = include_str!("../../../docs/schemas/secure-v1/vectors/negative-v1.txt");
    for (vector, code) in [
        (
            "DELETE-OWNED-ZERO-GENERATION",
            EndpointWireErrorCode::InvalidField,
        ),
        (
            "DELETE-OWNED-ZERO-COMMITMENT",
            EndpointWireErrorCode::InvalidField,
        ),
        (
            "DELETE-OWNED-WRONG-PROFILE",
            EndpointWireErrorCode::UnsupportedProfile,
        ),
    ] {
        assert_code(&published_field(source, vector, "segments="), code);
    }
}

#[test]
fn round_trip_generation_widths_and_boundaries() {
    for generation in [
        1,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        u64::from(u32::MAX),
        u64::from(u32::MAX) + 1,
        u64::MAX,
    ] {
        let source = event(generation, [0x44; 32], [0x55; 64]);
        let encoded = encode_canonical_delete_owned_v1(&source);
        let decoded =
            decode_canonical_delete_owned_v1(encoded.as_bytes(), MAX_DELETE_OWNED_EVENT_BYTES_V1)
                .unwrap();
        assert_eq!(decoded.to_event(), source);
        assert!(encoded.as_bytes().len() <= 257);
        assert_eq!(
            encode_canonical_delete_owned_v1(&decoded.to_event()).as_bytes(),
            encoded.as_bytes()
        );
    }
}

#[test]
fn every_truncation_and_caller_bound_rejects() {
    let encoded = bytes(&event(1, [4; 32], [5; 64]));
    for end in 0..encoded.len() {
        assert!(
            decode_canonical_delete_owned_v1(&encoded[..end], MAX_DELETE_OWNED_EVENT_BYTES_V1)
                .is_err()
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_code(&trailing, EndpointWireErrorCode::TrailingBytes);
    assert_code(
        &vec![0; MAX_DELETE_OWNED_EVENT_BYTES_V1 + 1],
        EndpointWireErrorCode::ObjectLimit,
    );
    assert!(decode_canonical_delete_owned_v1(&encoded, 0).is_err());
    assert_eq!(
        decode_canonical_delete_owned_v1(&encoded, encoded.len() - 1)
            .unwrap_err()
            .code(),
        EndpointWireErrorCode::ObjectLimit,
    );
    assert!(decode_canonical_delete_owned_v1(&encoded, encoded.len()).is_ok());
    assert!(
        decode_canonical_delete_owned_v1(&encoded, MAX_DELETE_OWNED_EVENT_BYTES_V1 + 1).is_err()
    );
}

#[test]
fn malformed_shape_keys_order_tags_and_nonminimal_encoding_reject() {
    let encoded = bytes(&event(1, [4; 32], [5; 64]));
    for bad in [
        vec![0xbf],
        vec![0x9f],
        vec![0xc0],
        vec![0xd8, 0x18, 0x00],
        vec![0xa8],
    ] {
        assert!(decode_canonical_delete_owned_v1(&bad, MAX_DELETE_OWNED_EVENT_BYTES_V1).is_err());
    }
    let mut nested = encoded.clone();
    nested[146] = 0x81;
    assert_code(&nested, EndpointWireErrorCode::MalformedEncoding);
    for (offset, value, code) in [
        (2, 11, EndpointWireErrorCode::UnsupportedSchema),
        (4, 3, EndpointWireErrorCode::UnsupportedProfile),
    ] {
        let mut mutation = encoded.clone();
        mutation[offset] = value;
        assert_code(&mutation, code);
    }
    let mut unknown = encoded.clone();
    unknown[1] = 9;
    assert!(decode_canonical_delete_owned_v1(&unknown, MAX_DELETE_OWNED_EVENT_BYTES_V1).is_err());
    let mut duplicate = encoded.clone();
    duplicate[3] = 0;
    assert!(decode_canonical_delete_owned_v1(&duplicate, MAX_DELETE_OWNED_EVENT_BYTES_V1).is_err());
    let mut reordered = encoded.clone();
    reordered[1] = 1;
    assert!(decode_canonical_delete_owned_v1(&reordered, MAX_DELETE_OWNED_EVENT_BYTES_V1).is_err());
    let mut map = encoded.clone();
    map.splice(0..1, [0xb9, 0, 9]);
    assert_code(&map, EndpointWireErrorCode::NonCanonicalEncoding);
    let mut schema = encoded.clone();
    schema.splice(2..3, [0x18, 0x0c]);
    assert_code(&schema, EndpointWireErrorCode::NonCanonicalEncoding);
    let mut profile = encoded.clone();
    profile.splice(4..5, [0x18, 0x02]);
    assert_code(&profile, EndpointWireErrorCode::NonCanonicalEncoding);
}

#[test]
fn byte_lengths_and_generation_forms_reject_before_field_copy() {
    let original = bytes(&event(1, [4; 32], [5; 64]));
    for (offset, length) in [(6, 32), (41, 32), (76, 32), (111, 32), (148, 32), (183, 64)] {
        assert_eq!(&original[offset..offset + 2], &[0x58, length]);
        for wrong in [length - 1, length + 1] {
            let mut changed = original.clone();
            changed[offset + 1] = wrong;
            assert_code(&changed, EndpointWireErrorCode::InvalidField);
        }
        for header in [vec![0x59, 0, length], vec![0x5f]] {
            let mut changed = original.clone();
            changed.splice(offset..offset + 2, header);
            assert_code(&changed, EndpointWireErrorCode::NonCanonicalEncoding);
        }
        let mut declared_huge = original.clone();
        declared_huge.splice(
            offset..offset + 2,
            [0x5b, 255, 255, 255, 255, 255, 255, 255, 255],
        );
        assert_code(&declared_huge, EndpointWireErrorCode::InvalidField);
    }
    let mut nonminimal = original.clone();
    nonminimal.splice(146..147, [0x18, 1]);
    assert_code(&nonminimal, EndpointWireErrorCode::NonCanonicalEncoding);
    for value in [0x20, 0x80, 0xa0, 0xc0, 0xf6, 0xf9, 0xff] {
        let mut changed = original.clone();
        changed[146] = value;
        assert_code(&changed, EndpointWireErrorCode::MalformedEncoding);
    }
}

#[test]
fn zero_fields_invalid_root_and_constructor_reject() {
    let encoded = bytes(&event(1, [4; 32], [5; 64]));
    for range in [8..40, 43..75, 113..145] {
        let mut zero_id = encoded.clone();
        zero_id[range].fill(0);
        let decoded =
            decode_canonical_delete_owned_v1(&zero_id, MAX_DELETE_OWNED_EVENT_BYTES_V1).unwrap();
        assert_eq!(
            encode_canonical_delete_owned_v1(&decoded.to_event()).as_bytes(),
            zero_id
        );
    }
    let mut zero_generation = encoded.clone();
    zero_generation[146] = 0;
    assert_code(&zero_generation, EndpointWireErrorCode::InvalidField);
    for (range, code) in [
        (150..182, EndpointWireErrorCode::InvalidField),
        (185..249, EndpointWireErrorCode::InvalidField),
    ] {
        let mut mutation = encoded.clone();
        mutation[range].fill(0);
        assert_code(&mutation, code);
    }
    let mut bad_root = encoded.clone();
    let invalid = (0..=u8::MAX)
        .find(|value| IdentityRoot::from_bytes([*value; 32]).is_err())
        .unwrap();
    bad_root[78..110].fill(invalid);
    assert_code(&bad_root, EndpointWireErrorCode::InvalidField);
    for args in [
        (0, [4; 32], [5; 64]),
        (1, [0; 32], [5; 64]),
        (1, [4; 32], [0; 64]),
    ] {
        assert_eq!(
            DeleteOwnedEventV1::from_signed_parts(
                EventId::from_bytes([1; 32]),
                EventId::from_bytes([2; 32]),
                identity(),
                DeviceId::from_bytes([3; 32]),
                args.0,
                args.1,
                args.2
            ),
            Err(EndpointError::AuthorizationRejected)
        );
    }
}

#[test]
fn accepted_bit_mutations_reencode_and_diagnostics_redact() {
    let original = bytes(&event(1, [4; 32], [0xab; 64]));
    let encoded = encode_canonical_delete_owned_v1(&event(1, [4; 32], [0xab; 64]));
    let decoded =
        decode_canonical_delete_owned_v1(&original, MAX_DELETE_OWNED_EVENT_BYTES_V1).unwrap();
    assert_eq!(format!("{encoded:?}"), "EncodedDeleteOwnedV1([redacted])");
    assert_eq!(format!("{decoded:?}"), "CanonicalDeleteOwnedV1([redacted])");
    let mut with_trailing = original.clone();
    with_trailing.extend_from_slice(b"synthetic private sentinel");
    let error = decode_canonical_delete_owned_v1(&with_trailing, MAX_DELETE_OWNED_EVENT_BYTES_V1)
        .unwrap_err();
    assert_eq!(format!("{error}"), "endpoint wire rejected: TrailingBytes");
    assert_eq!(
        format!("{error:?}"),
        "EndpointWireError { code: TrailingBytes }"
    );
    for offset in 0..original.len() {
        for bit in 0..8 {
            let mut mutated = original.clone();
            mutated[offset] ^= 1 << bit;
            if let Ok(parsed) =
                decode_canonical_delete_owned_v1(&mutated, MAX_DELETE_OWNED_EVENT_BYTES_V1)
            {
                assert_eq!(
                    encode_canonical_delete_owned_v1(&parsed.to_event()).as_bytes(),
                    mutated
                );
            }
        }
    }
}
