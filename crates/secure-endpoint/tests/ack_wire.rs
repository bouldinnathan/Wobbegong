#![cfg(feature = "integration-evidence")]

use ed25519_dalek::SigningKey;
use wobbegong_secure_endpoint::integration_evidence::{
    EndpointWireErrorCode, MAX_DEVICE_ACK_EVENT_BYTES_V1, decode_canonical_device_ack_v1,
    device_ack_authorization_statement, encode_canonical_device_ack_v1,
};
use wobbegong_secure_endpoint::{DeviceAckEventV1, EndpointError, EventId};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};

fn identity() -> IdentityRoot {
    IdentityRoot::from_bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes()).unwrap()
}

fn event(generation: u64, signature: [u8; 64]) -> DeviceAckEventV1 {
    DeviceAckEventV1::from_signed_parts(
        EventId::from_bytes([0x0c; 32]),
        EventId::from_bytes([0x16; 32]),
        identity(),
        DeviceId::from_bytes([0x2c; 32]),
        generation,
        signature,
    )
    .unwrap()
}

fn bytes(event: &DeviceAckEventV1) -> Vec<u8> {
    encode_canonical_device_ack_v1(event).as_bytes().to_vec()
}

fn assert_code(value: &[u8], code: EndpointWireErrorCode) {
    assert_eq!(
        decode_canonical_device_ack_v1(value, MAX_DEVICE_ACK_EVENT_BYTES_V1)
            .unwrap_err()
            .code(),
        code
    );
}

fn published_bytes() -> Vec<u8> {
    let source = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    let line = source
        .lines()
        .skip_while(|line| *line != "vector=DEVICE-ACK-POSITIVE-001")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .find(|line| line.starts_with("segments="))
        .unwrap();
    expand_segments(line.strip_prefix("segments=").unwrap())
}

fn expand_segments(value: &str) -> Vec<u8> {
    let mut output = Vec::new();
    let mut start = 0;
    let mut depth = 0;
    let mut segments = Vec::new();
    for (index, byte) in value.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                segments.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    segments.push(&value[start..]);
    for segment in segments {
        if let Some(hex) = segment
            .strip_prefix("HEX(")
            .and_then(|v| v.strip_suffix(')'))
        {
            output.extend(
                (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()),
            );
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
    output
}

#[test]
fn published_positive_vector_is_exact() {
    let expected = published_bytes();
    assert_eq!(&expected[..7], &[0xa8, 0x00, 0x0b, 0x01, 0x02, 0x02, 0x58]);
    assert!(
        expected
            .windows(4)
            .any(|window| window == [0x03, 0x58, 0x20, 0x22])
    );
    assert!(
        expected
            .windows(4)
            .any(|window| window == [0x06, 0x01, 0x07, 0x58])
    );
    assert_eq!(expected.len(), 214);
    // Repeated public fields/signatures are codec fixtures, not authenticated ACKs.
    let parsed = decode_canonical_device_ack_v1(&expected, MAX_DEVICE_ACK_EVENT_BYTES_V1).unwrap();
    assert_eq!(
        encode_canonical_device_ack_v1(&parsed.to_event()).as_bytes(),
        expected
    );
    let source = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    let segments = source
        .lines()
        .skip_while(|line| *line != "vector=DEVICE-ACK-ENDPOINT-POSITIVE-001")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix("segments="))
        .unwrap();
    let valid = expand_segments(segments);
    let parsed = decode_canonical_device_ack_v1(&valid, MAX_DEVICE_ACK_EVENT_BYTES_V1).unwrap();
    assert_eq!(
        encode_canonical_device_ack_v1(&parsed.to_event()).as_bytes(),
        valid
    );
}

#[test]
fn round_trip_generation_boundaries_and_exact_reencode() {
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
        let source = event(generation, [0x55; 64]);
        let encoded = encode_canonical_device_ack_v1(&source);
        let parsed =
            decode_canonical_device_ack_v1(encoded.as_bytes(), MAX_DEVICE_ACK_EVENT_BYTES_V1)
                .unwrap();
        let decoded = parsed.to_event();
        assert_eq!(decoded.ack_event_id(), EventId::from_bytes([0x0c; 32]));
        assert_eq!(
            decoded.acknowledged_event_id(),
            EventId::from_bytes([0x16; 32])
        );
        assert_eq!(decoded.acknowledging_identity(), identity());
        assert_eq!(
            decoded.acknowledging_device(),
            DeviceId::from_bytes([0x2c; 32])
        );
        assert_eq!(decoded.acknowledging_manifest_generation(), generation);
        assert_eq!(decoded.authorization_signature(), [0x55; 64]);
        assert_eq!(
            encode_canonical_device_ack_v1(&decoded).as_bytes(),
            encoded.as_bytes()
        );
    }
}

#[test]
fn truncation_trailing_and_limits_fail_closed() {
    let encoded = bytes(&event(1, [9; 64]));
    for end in 0..encoded.len() {
        assert!(
            decode_canonical_device_ack_v1(&encoded[..end], MAX_DEVICE_ACK_EVENT_BYTES_V1).is_err()
        );
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_code(&trailing, EndpointWireErrorCode::TrailingBytes);
    assert_code(
        &vec![0; MAX_DEVICE_ACK_EVENT_BYTES_V1 + 1],
        EndpointWireErrorCode::ObjectLimit,
    );
    assert!(decode_canonical_device_ack_v1(&encoded, 0).is_err());
    assert!(decode_canonical_device_ack_v1(&encoded, MAX_DEVICE_ACK_EVENT_BYTES_V1 + 1).is_err());
}

#[test]
fn wrong_schema_profile_keys_and_nonminimal_headers_reject() {
    let encoded = bytes(&event(1, [9; 64]));
    for (offset, value, code) in [
        (2, 10, EndpointWireErrorCode::UnsupportedSchema),
        (4, 3, EndpointWireErrorCode::UnsupportedProfile),
    ] {
        let mut mutation = encoded.clone();
        mutation[offset] = value;
        assert_code(&mutation, code);
    }
    assert_eq!(&encoded[..8], &[0xa8, 0, 11, 1, 2, 2, 0x58, 0x20]);
    for value in [1, 8] {
        let mut mutation = encoded.clone();
        mutation[1] = value;
        assert!(decode_canonical_device_ack_v1(&mutation, MAX_DEVICE_ACK_EVENT_BYTES_V1).is_err());
    }
    let mut schema = encoded.clone();
    schema.splice(2..3, [0x18, 0x0b]);
    assert_code(&schema, EndpointWireErrorCode::NonCanonicalEncoding);
    let mut profile = encoded.clone();
    profile.splice(4..5, [0x18, 0x02]);
    assert_code(&profile, EndpointWireErrorCode::NonCanonicalEncoding);
    let mut generation = encoded.clone();
    assert_eq!(&generation[145..150], &[6, 1, 7, 0x58, 0x40]);
    generation[146] = 0;
    assert_code(&generation, EndpointWireErrorCode::InvalidField);
    let mut signature = encoded;
    signature[150..].fill(0);
    assert_code(&signature, EndpointWireErrorCode::InvalidField);
}

#[test]
fn zero_identifiers_are_shape_allowed_and_invalid_identity_is_rejected() {
    let mut encoded = bytes(&event(1, [9; 64]));
    assert_eq!(&encoded[..8], &[0xa8, 0, 11, 1, 2, 2, 0x58, 0x20]);
    for range in [8..40, 43..75, 113..145] {
        encoded[range].fill(0);
    }
    let parsed = decode_canonical_device_ack_v1(&encoded, MAX_DEVICE_ACK_EVENT_BYTES_V1).unwrap();
    let decoded = parsed.to_event();
    assert_eq!(decoded.ack_event_id(), EventId::from_bytes([0; 32]));
    assert_eq!(
        decoded.acknowledged_event_id(),
        EventId::from_bytes([0; 32])
    );
    assert_eq!(
        decoded.acknowledging_device(),
        DeviceId::from_bytes([0; 32])
    );
    assert_eq!(encode_canonical_device_ack_v1(&decoded).as_bytes(), encoded);
    let invalid = (0..=u8::MAX)
        .find(|value| IdentityRoot::from_bytes([*value; 32]).is_err())
        .unwrap();
    encoded[78..110].fill(invalid);
    assert_code(&encoded, EndpointWireErrorCode::InvalidField);
}

#[test]
fn constructors_and_diagnostics_preserve_boundaries() {
    assert_eq!(
        DeviceAckEventV1::from_signed_parts(
            EventId::from_bytes([1; 32]),
            EventId::from_bytes([2; 32]),
            identity(),
            DeviceId::from_bytes([3; 32]),
            0,
            [1; 64],
        ),
        Err(EndpointError::AuthorizationRejected)
    );
    assert_eq!(
        DeviceAckEventV1::from_signed_parts(
            EventId::from_bytes([1; 32]),
            EventId::from_bytes([2; 32]),
            identity(),
            DeviceId::from_bytes([3; 32]),
            1,
            [0; 64],
        ),
        Err(EndpointError::AuthorizationRejected)
    );
    let encoded = encode_canonical_device_ack_v1(&event(1, [0xab; 64]));
    let parsed =
        decode_canonical_device_ack_v1(encoded.as_bytes(), MAX_DEVICE_ACK_EVENT_BYTES_V1).unwrap();
    assert!(!format!("{encoded:?}").contains("ab"));
    assert!(!format!("{parsed:?}").contains("ab"));
    let statement = device_ack_authorization_statement(&event(1, [1; 64]));
    assert!(statement.starts_with(b"wobbegong.secure-v1.device-ack-authorization\0"));
}

#[test]
fn accepted_bit_mutations_reencode_identically() {
    let original = bytes(&event(1, [9; 64]));
    for offset in 0..original.len() {
        for bit in 0..8 {
            let mut mutated = original.clone();
            mutated[offset] ^= 1 << bit;
            if let Ok(parsed) =
                decode_canonical_device_ack_v1(&mutated, MAX_DEVICE_ACK_EVENT_BYTES_V1)
            {
                assert_eq!(
                    encode_canonical_device_ack_v1(&parsed.to_event()).as_bytes(),
                    mutated
                );
            }
        }
    }
}
