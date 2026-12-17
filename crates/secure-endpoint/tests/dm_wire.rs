#![cfg(feature = "integration-evidence")]

use ed25519_dalek::SigningKey;
use wobbegong_secure_endpoint::integration_evidence::{
    DmTextDecodeLimits, DmTextWireErrorCode, MAX_DM_TEXT_EVENT_BYTES_V1,
    decode_canonical_dm_text_v1, encode_canonical_dm_text_v1,
};
use wobbegong_secure_endpoint::{ConversationId, DmTextEventV1, EventId};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};

fn event(body: &str, generation: u64, signature: [u8; 64]) -> DmTextEventV1 {
    DmTextEventV1::from_signed_parts(
        ConversationId::from_bytes([0x09; 32]),
        EventId::from_bytes([0x0c; 32]),
        IdentityRoot::from_bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes())
            .unwrap(),
        DeviceId::from_bytes([0x07; 32]),
        generation,
        body.to_owned(),
        signature,
    )
    .unwrap()
}

fn positive() -> (DmTextEventV1, [u8; 64]) {
    let signature = [0x55; 64];
    (event("wire fixture", 7, signature), signature)
}

fn bytes(event: &DmTextEventV1) -> Vec<u8> {
    encode_canonical_dm_text_v1(event).as_bytes().to_vec()
}

fn assert_rejected(value: &[u8]) {
    assert!(decode_canonical_dm_text_v1(value, DmTextDecodeLimits::default()).is_err());
}

fn assert_error(value: &[u8], expected: DmTextWireErrorCode) {
    assert_eq!(
        decode_canonical_dm_text_v1(value, DmTextDecodeLimits::default())
            .unwrap_err()
            .code(),
        expected
    );
}

#[test]
fn round_trip_is_borrowed_and_preserves_event() {
    let (source, signature) = positive();
    let encoded = encode_canonical_dm_text_v1(&source);
    let decoded =
        decode_canonical_dm_text_v1(encoded.as_bytes(), DmTextDecodeLimits::default()).unwrap();
    assert_eq!(decoded.as_bytes(), encoded.as_bytes());
    assert_eq!(decoded.as_bytes().as_ptr(), encoded.as_bytes().as_ptr());
    assert_eq!(decoded.event_id(), EventId::from_bytes([0x0c; 32]));
    assert_eq!(
        decoded.conversation_id(),
        ConversationId::from_bytes([9; 32])
    );
    assert_eq!(decoded.author_device(), DeviceId::from_bytes([7; 32]));
    assert_eq!(
        decoded.author_identity().to_bytes(),
        SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes()
    );
    assert_eq!(decoded.body(), "wire fixture");
    assert_eq!(decoded.author_manifest_generation(), 7);
    assert_eq!(decoded.authorization_signature(), signature);
    assert_eq!(decoded.to_event(), source);
    let body = decoded.body().as_bytes().as_ptr() as usize;
    let start = encoded.as_bytes().as_ptr() as usize;
    assert!(body >= start && body < start + encoded.as_bytes().len());
    assert!(!format!("{encoded:?}").contains("wire fixture"));
    assert!(!format!("{decoded:?}").contains("wire fixture"));
}

#[test]
fn boundary_lengths_and_u64_max_generation_round_trip() {
    for body in ["x", "é", &"x".repeat(8192)] {
        let source = event(body, u64::MAX, [0x44; 64]);
        let encoded = encode_canonical_dm_text_v1(&source);
        let decoded =
            decode_canonical_dm_text_v1(encoded.as_bytes(), DmTextDecodeLimits::default()).unwrap();
        assert_eq!(decoded.body(), body);
        assert_eq!(decoded.author_manifest_generation(), u64::MAX);
    }
}

#[test]
fn published_positive_vector_is_exact() {
    let expected = published_bytes();
    let root = IdentityRoot::from_bytes(hex32(
        "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
    ))
    .unwrap();
    let signature = hex64(
        "a80f947d8b30c6fa882553db94dc2dde486339d135ddec147a5c32138ec4aa6437d3170c0d38b7c80acb25d1696504fba55d7401623a9b4aa0c9ec277f610f0c",
    );
    let source = DmTextEventV1::from_signed_parts(
        ConversationId::from_bytes([9; 32]),
        EventId::from_bytes([12; 32]),
        root,
        DeviceId::from_bytes([7; 32]),
        1,
        "hi".into(),
        signature,
    )
    .unwrap();
    assert_eq!(
        encode_canonical_dm_text_v1(&source).as_bytes(),
        expected.as_slice()
    );
}

#[test]
fn published_mutations_reencode_exactly_when_accepted() {
    let original = published_bytes();
    for index in 0..original.len() {
        for bit in 0..8 {
            let mut mutated = original.clone();
            mutated[index] ^= 1 << bit;
            if let Ok(decoded) =
                decode_canonical_dm_text_v1(&mutated, DmTextDecodeLimits::default())
            {
                assert_eq!(
                    encode_canonical_dm_text_v1(&decoded.to_event()).as_bytes(),
                    mutated
                );
            }
        }
    }
}

#[test]
fn independent_oracle_negative_vectors_are_rejected_by_rust() {
    let records = include_str!("../../../docs/schemas/secure-v1/vectors/negative-v1.txt");
    for name in [
        "DM-TEXT-EMPTY-WIRE-001",
        "DM-TEXT-INVALID-UTF8-WIRE-001",
        "DM-TEXT-OVERBOUND-WIRE-001",
    ] {
        let marker = format!("vector={name}\n");
        let record = records.split_once(&marker).unwrap().1;
        let record = record.split("\n\n").next().unwrap();
        let segments = record
            .lines()
            .find_map(|line| line.strip_prefix("segments="))
            .unwrap();
        assert_rejected(&expand_segments(segments));
    }
}

#[test]
fn registered_size_constants_and_max_body_fit() {
    assert_eq!(MAX_DM_TEXT_EVENT_BYTES_V1, 8_704);
    assert_eq!(
        MAX_DM_TEXT_EVENT_BYTES_V1,
        wobbegong_secure_recovery_wire::MAX_RECOVERY_CANONICAL_DM_BYTES_V1
    );
    let encoded = encode_canonical_dm_text_v1(&event(&"x".repeat(8_192), u64::MAX, [1; 64]));
    assert!(encoded.as_bytes().len() <= MAX_DM_TEXT_EVENT_BYTES_V1);
}

#[test]
fn malformed_roots_and_all_truncations_reject() {
    let source = event("body", 1, [1; 64]);
    let encoded = bytes(&source);
    for end in 0..encoded.len() {
        assert_rejected(&encoded[..end]);
    }
    for (index, replacement) in [
        (0, 0x98),
        (1, 0x0b),
        (2, 0x01),
        (3, 0x02),
        (4, 0x03),
        (5, 0x04),
        (6, 0x05),
    ] {
        let mut bad = encoded.clone();
        bad[index] = replacement;
        assert!(decode_canonical_dm_text_v1(&bad, DmTextDecodeLimits::default()).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_canonical_dm_text_v1(&trailing, DmTextDecodeLimits::default()).is_err());
}

#[test]
fn malformed_cbor_and_limits_reject() {
    let source = event("body", 1, [1; 64]);
    let encoded = bytes(&source);
    for bad in [
        vec![0xbf],
        vec![0x9f],
        vec![0xc0],
        vec![0x1a, 0, 0, 0, 1],
        vec![0x3a, 0, 0, 0, 1],
        vec![0x78, 0xff],
        vec![0x58, 0xff],
    ] {
        assert!(decode_canonical_dm_text_v1(&bad, DmTextDecodeLimits::default()).is_err());
    }
    assert!(DmTextDecodeLimits::new(8705, 8192).is_err());
    assert!(DmTextDecodeLimits::new(0, 8192).is_err());
    assert!(DmTextDecodeLimits::new(8704, 0).is_err());
    assert!(DmTextDecodeLimits::new(8704, 8193).is_err());
    assert!(
        decode_canonical_dm_text_v1(
            &encoded,
            DmTextDecodeLimits::new(encoded.len() - 1, 8192).unwrap()
        )
        .is_err()
    );
    assert!(
        decode_canonical_dm_text_v1(
            encoded.as_slice(),
            DmTextDecodeLimits::new(8704, 3).unwrap()
        )
        .is_err()
    );
}

#[test]
fn canonical_generation_width_boundaries_round_trip() {
    for generation in [
        1_u64,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        u64::from(u32::MAX) + 1,
        u64::MAX,
    ] {
        let source = event("body", generation, [1; 64]);
        let encoded = encode_canonical_dm_text_v1(&source);
        let decoded =
            decode_canonical_dm_text_v1(encoded.as_bytes(), DmTextDecodeLimits::default()).unwrap();
        assert_eq!(decoded.author_manifest_generation(), generation);
    }
}

#[test]
fn body_utf8_bounds_and_zero_fields_reject() {
    let source = event("body", 1, [1; 64]);
    let encoded = bytes(&source);
    assert_eq!(&encoded[145..149], &[6, 1, 7, 0x64]);
    let mut invalid_utf8 = encoded.clone();
    invalid_utf8[149] = 0xff;
    assert_error(&invalid_utf8, DmTextWireErrorCode::InvalidUtf8);
    let mut empty_bytes = encoded.clone();
    empty_bytes[148] = 0x60;
    empty_bytes.drain(149..153);
    assert_error(&empty_bytes, DmTextWireErrorCode::TextBounds);
    let max = bytes(&event(&"x".repeat(8_192), 1, [1; 64]));
    assert_eq!(&max[145..151], &[6, 1, 7, 0x79, 0x20, 0]);
    let mut over = max.clone();
    over[148] = 0x79;
    over[149] = 0x20;
    over[150] = 0x01;
    over.insert(151 + 8_192, b'x');
    assert_error(&over, DmTextWireErrorCode::TextBounds);
    let mut huge = encoded.clone();
    huge.splice(
        148..149,
        [0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    );
    assert_error(&huge, DmTextWireErrorCode::TextBounds);
    for value in [0xc0, 0x80] {
        let mut nested = encoded.clone();
        nested[148] = value;
        assert_error(&nested, DmTextWireErrorCode::MalformedEncoding);
    }
    let mut zero_generation = encoded.clone();
    zero_generation[146] = 0;
    assert_error(&zero_generation, DmTextWireErrorCode::InvalidField);
    let mut zero_sig = encoded.clone();
    let sig_start = zero_sig.len() - 64;
    zero_sig[sig_start..].fill(0);
    assert_error(&zero_sig, DmTextWireErrorCode::InvalidField);
}

#[test]
fn unknown_duplicate_and_reordered_keys_reject() {
    let encoded = bytes(&event("body", 1, [1; 64]));
    let mut unknown = encoded.clone();
    unknown[1] = 9;
    assert!(decode_canonical_dm_text_v1(&unknown, DmTextDecodeLimits::default()).is_err());
    let mut duplicate = encoded.clone();
    duplicate[3] = 0;
    assert!(decode_canonical_dm_text_v1(&duplicate, DmTextDecodeLimits::default()).is_err());
    let mut reordered = encoded.clone();
    reordered[1] = 1;
    assert!(decode_canonical_dm_text_v1(&reordered, DmTextDecodeLimits::default()).is_err());
}

#[test]
fn nonshortest_integer_and_string_headers_reject() {
    let encoded = bytes(&event("body", 1, [1; 64]));
    let mut map = encoded.clone();
    map.splice(0..1, [0xb8, 9]);
    assert_error(&map, DmTextWireErrorCode::NonCanonicalEncoding);
    let mut schema = encoded.clone();
    schema.splice(2..3, [0x18, 0x0a]);
    assert_error(&schema, DmTextWireErrorCode::NonCanonicalEncoding);
    let mut profile = encoded.clone();
    profile.splice(4..5, [0x18, 0x02]);
    assert_error(&profile, DmTextWireErrorCode::NonCanonicalEncoding);
    let mut generation = encoded.clone();
    generation.splice(146..147, [0x18, 1]);
    assert_error(&generation, DmTextWireErrorCode::NonCanonicalEncoding);
    let mut body = encoded.clone();
    body.splice(148..149, [0x79, 0, 4]);
    assert_error(&body, DmTextWireErrorCode::NonCanonicalEncoding);
    let mut id = encoded.clone();
    id.splice(6..8, [0x59, 0, 32]);
    assert_error(&id, DmTextWireErrorCode::NonCanonicalEncoding);
    let mut key = encoded.clone();
    key.splice(1..2, [0x18, 0]);
    assert_error(&key, DmTextWireErrorCode::NonCanonicalEncoding);
}

#[test]
fn utf8_limits_count_bytes_without_normalizing_text() {
    for body in ["é".repeat(4_096), "e\u{301}".repeat(2_730)] {
        let encoded = bytes(&event(&body, 1, [1; 64]));
        let decoded = decode_canonical_dm_text_v1(&encoded, DmTextDecodeLimits::default()).unwrap();
        assert_eq!(decoded.body(), body);
    }
    let mut oversized = bytes(&event(&"é".repeat(4_096), 1, [1; 64]));
    assert_eq!(&oversized[148..151], &[0x79, 0x20, 0]);
    oversized[150] = 2;
    oversized.splice(151 + 8_192..151 + 8_192, "é".bytes());
    assert_error(&oversized, DmTextWireErrorCode::TextBounds);
}

#[test]
fn object_limit_precedes_parsing_and_zero_identifier_rules_are_unchanged() {
    assert_error(
        &vec![0; MAX_DM_TEXT_EVENT_BYTES_V1 + 1],
        DmTextWireErrorCode::ObjectLimit,
    );
    let mut encoded = bytes(&event("body", 1, [1; 64]));
    // The shape constructor permits zero event, device and conversation IDs.
    // Neither decoding nor encoding turns them into authenticated authority.
    for range in [8..40, 78..110, 113..145] {
        encoded[range].fill(0);
    }
    let decoded = decode_canonical_dm_text_v1(&encoded, DmTextDecodeLimits::default()).unwrap();
    assert_eq!(decoded.event_id(), EventId::from_bytes([0; 32]));
    assert_eq!(decoded.author_device(), DeviceId::from_bytes([0; 32]));
    assert_eq!(
        decoded.conversation_id(),
        ConversationId::from_bytes([0; 32])
    );
    assert_eq!(
        encode_canonical_dm_text_v1(&decoded.to_event()).as_bytes(),
        encoded
    );
    // Preserve the identity constructor's existing accepted point encodings;
    // don't invent a zero-key rule in the DM codec. Cryptographic authorization
    // is separate from point parsing.
    encoded[43..75].fill(0);
    assert_eq!(
        decode_canonical_dm_text_v1(&encoded, DmTextDecodeLimits::default())
            .unwrap()
            .author_identity(),
        IdentityRoot::from_bytes([0; 32]).unwrap()
    );
    let invalid_point_byte = (0..=u8::MAX)
        .find(|byte| IdentityRoot::from_bytes([*byte; 32]).is_err())
        .expect("at least one synthetic repeated-byte encoding is not a curve point");
    encoded[43..75].fill(invalid_point_byte);
    assert_error(&encoded, DmTextWireErrorCode::InvalidField);
}

#[test]
fn diagnostics_are_redacted_and_fake_nonzero_signature_is_shape_only() {
    let encoded = encode_canonical_dm_text_v1(&event("secret body", 1, [9; 64]));
    let decoded =
        decode_canonical_dm_text_v1(encoded.as_bytes(), DmTextDecodeLimits::default()).unwrap();
    let debug = format!("{decoded:?}");
    assert!(!debug.contains("secret body"));
    assert!(!debug.contains("09"));
    let error =
        decode_canonical_dm_text_v1(&encoded.as_bytes()[..2], DmTextDecodeLimits::default())
            .unwrap_err();
    assert!(!format!("{error}").contains("secret"));
}

fn hex32(value: &str) -> [u8; 32] {
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}
fn hex64(value: &str) -> [u8; 64] {
    value
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

fn published_bytes() -> Vec<u8> {
    let source_text = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    let line = source_text
        .lines()
        .skip_while(|line| *line != "vector=DM-TEXT-POSITIVE-001")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .find(|line| line.starts_with("segments="))
        .unwrap();
    expand_segments(line.strip_prefix("segments=").unwrap())
}

fn expand_segments(value: &str) -> Vec<u8> {
    let mut result = Vec::new();
    let mut segments = Vec::new();
    let mut start = 0;
    let mut depth = 0;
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
            result.extend(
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
            let count: usize = parts.next().unwrap().parse().unwrap();
            result.extend(std::iter::repeat_n(byte, count));
        } else {
            panic!("unsupported vector segment: {segment}");
        }
    }
    result
}
