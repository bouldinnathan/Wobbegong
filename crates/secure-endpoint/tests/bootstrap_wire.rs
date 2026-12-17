#![cfg(feature = "integration-evidence")]

// Public synthetic signature fixtures, not native prekey/history authentication.
use ed25519_dalek::{Signature, SigningKey};
use std::collections::BTreeMap;
use wobbegong_secure_endpoint::ExpiryBucket;
use wobbegong_secure_endpoint::integration_evidence::{
    ContactInviteRequestV1, EndpointWireErrorCode, MAX_CONTACT_INVITE_BYTES_V1,
    MAX_OLM_ONE_TIME_PREKEY_BYTES_V1, OlmOneTimePrekeyBundleV1, decode_canonical_contact_invite_v1,
    decode_canonical_olm_one_time_prekey_v1, encode_canonical_contact_invite_v1,
    encode_canonical_olm_one_time_prekey_v1, olm_one_time_prekey_authorization_statement,
};
use wobbegong_secure_identity::{
    DeviceId, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, ManifestHash,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};

fn root() -> IdentityRoot {
    IdentityRoot::from_bytes(SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes()).unwrap()
}

fn invite() -> ExpiringContactInviteV1 {
    ExpiringContactInviteV1::from_signed_parts(
        root(),
        [7; 32],
        99,
        InviteDirectionV1::Offer,
        [8; 64],
    )
    .unwrap()
}

fn bundle() -> OlmOneTimePrekeyBundleV1 {
    OlmOneTimePrekeyBundleV1::from_signed_parts(
        root(),
        DeviceId::from_bytes([9; 32]),
        3,
        ManifestHash::from_bytes([10; 32]),
        [11; 32],
        [12; 32],
        ExpiryBucket::new(99).unwrap(),
        [13; 64],
    )
    .unwrap()
}

fn code<T: std::fmt::Debug>(
    result: Result<T, wobbegong_secure_endpoint::integration_evidence::EndpointWireError>,
) -> EndpointWireErrorCode {
    result.unwrap_err().code()
}

// Independent test CBOR projection: does not call the implementation encoder.
fn head(major: u8, value: u64) -> Vec<u8> {
    let mut bytes = vec![major << 5];
    match value {
        0..=23 => bytes[0] |= u8::try_from(value).unwrap(),
        24..=255 => {
            bytes[0] |= 0x18;
            bytes.push(u8::try_from(value).unwrap());
        }
        256..=65_535 => {
            bytes[0] |= 0x19;
            bytes.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
        }
        65_536..=4_294_967_295 => {
            bytes[0] |= 0x1a;
            bytes.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
        }
        _ => {
            bytes[0] |= 0x1b;
            bytes.extend_from_slice(&value.to_be_bytes());
        }
    }
    bytes
}

fn uint(value: u64) -> Vec<u8> {
    head(0, value)
}
fn bstr(value: &[u8]) -> Vec<u8> {
    let mut bytes = head(2, u64::try_from(value.len()).unwrap());
    bytes.extend_from_slice(value);
    bytes
}
fn map(fields: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = head(5, u64::try_from(fields.len()).unwrap());
    for (key, value) in fields {
        bytes.extend_from_slice(&uint(*key));
        bytes.extend_from_slice(value);
    }
    bytes
}
fn invite_fields(value: &ExpiringContactInviteV1) -> Vec<(u64, Vec<u8>)> {
    vec![
        (0, uint(6)),
        (1, uint(4)),
        (2, bstr(&value.identity_root().to_bytes())),
        (3, bstr(&value.material())),
        (4, uint(value.expiry_bucket())),
        (5, uint(u64::from(value.direction().wire_value()))),
        (6, bstr(&value.signature())),
    ]
}
fn bundle_fields(value: &OlmOneTimePrekeyBundleV1) -> Vec<(u64, Vec<u8>)> {
    vec![
        (0, uint(29)),
        (1, uint(2)),
        (2, bstr(&value.recipient_identity().to_bytes())),
        (3, bstr(&value.recipient_device().to_bytes())),
        (4, uint(value.manifest_generation())),
        (5, bstr(&value.manifest_hash().to_bytes())),
        (6, bstr(&value.olm_identity_key())),
        (7, bstr(&value.one_time_key())),
        (8, uint(value.expiry().get())),
        (9, bstr(&value.authorization_signature())),
    ]
}
fn invite_accepts(bytes: &[u8]) -> bool {
    decode_canonical_contact_invite_v1(bytes, 512).is_ok()
}
fn bundle_accepts(bytes: &[u8]) -> bool {
    decode_canonical_olm_one_time_prekey_v1(bytes, 512).is_ok()
}

fn field_shapes(fields: &[(u64, Vec<u8>)], byte_fields: &[usize], accepts: fn(&[u8]) -> bool) {
    assert!(accepts(&map(fields)));
    for index in 0..fields.len() {
        let mut missing = fields.to_vec();
        missing.remove(index);
        assert!(!accepts(&map(&missing)));
        let mut duplicate = fields.to_vec();
        duplicate.insert(index, fields[index].clone());
        assert!(!accepts(&map(&duplicate)));
        let mut unknown = fields.to_vec();
        unknown[index].0 = 100;
        assert!(!accepts(&map(&unknown)));
        for malformed in [
            vec![0xf4],
            vec![0xf6],
            vec![0x20],
            vec![0xc0, 0],
            if byte_fields.contains(&index) {
                uint(1)
            } else {
                bstr(&[1])
            },
        ] {
            let mut changed = fields.to_vec();
            changed[index].1 = malformed;
            assert!(!accepts(&map(&changed)));
        }
        if index + 1 < fields.len() {
            let mut reordered = fields.to_vec();
            reordered.swap(index, index + 1);
            assert!(!accepts(&map(&reordered)));
        }
    }
    for &index in byte_fields {
        let width = if index == fields.len() - 1 { 64 } else { 32 };
        for length in [0, width - 1, width + 1] {
            let mut changed = fields.to_vec();
            changed[index].1 = bstr(&vec![1; length]);
            assert!(!accepts(&map(&changed)));
        }
        // Root field2 retains IdentityRoot's existing Ed25519 parsing, not a
        // blanket nonzero-byte policy. Authentication is tested separately.
        if index != 2 {
            let mut zero = fields.to_vec();
            zero[index].1 = bstr(&vec![0; width]);
            assert!(!accepts(&map(&zero)));
        }
    }
}

#[test]
fn contact_invite_round_trip_borrows_exact_bytes_and_copies() {
    let encoded = encode_canonical_contact_invite_v1(&invite());
    let bytes = encoded.as_bytes();
    assert_eq!(bytes, map(&invite_fields(&invite())));
    let decoded = decode_canonical_contact_invite_v1(bytes, MAX_CONTACT_INVITE_BYTES_V1).unwrap();
    assert_eq!(decoded.as_bytes(), bytes);
    assert_eq!(decoded.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(decoded.to_invite(), invite());
    assert!(format!("{decoded:?}").contains("redacted"));
}

#[test]
fn contact_invite_truncation_trailing_and_map_shape_refuse() {
    let bytes = encode_canonical_contact_invite_v1(&invite())
        .as_bytes()
        .to_vec();
    for length in 0..bytes.len() {
        assert!(
            decode_canonical_contact_invite_v1(&bytes[..length], MAX_CONTACT_INVITE_BYTES_V1)
                .is_err()
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        code(decode_canonical_contact_invite_v1(
            &trailing,
            MAX_CONTACT_INVITE_BYTES_V1
        )),
        EndpointWireErrorCode::TrailingBytes
    );
    let mut count = bytes.clone();
    count[0] = 0xa6;
    assert_eq!(
        code(decode_canonical_contact_invite_v1(
            &count,
            MAX_CONTACT_INVITE_BYTES_V1
        )),
        EndpointWireErrorCode::MalformedEncoding
    );
    // An unsupported schema is not an authentic historical schema-7 object.
    let mut wrong_schema = invite_fields(&invite());
    wrong_schema[0].1 = uint(7);
    assert_eq!(
        code(decode_canonical_contact_invite_v1(
            &map(&wrong_schema),
            MAX_CONTACT_INVITE_BYTES_V1
        )),
        EndpointWireErrorCode::UnsupportedSchema
    );
    assert_eq!(
        code(decode_canonical_contact_invite_v1(&bytes, 0)),
        EndpointWireErrorCode::InvalidLimits
    );
}

#[test]
fn contact_invite_field_mutations_refuse_zero_unknown_duplicate_and_noncanonical() {
    let fields = invite_fields(&invite());
    field_shapes(&fields, &[2, 3, 6], invite_accepts);
    for (index, value) in [(0, 29), (1, 2), (4, 0), (5, 2), (5, u64::MAX)] {
        let mut changed = fields.clone();
        changed[index].1 = uint(value);
        assert!(!invite_accepts(&map(&changed)));
    }
    for (index, value) in [(0, 6_u64), (1, 4), (4, 99), (5, 0)] {
        let mut changed = fields.clone();
        changed[index].1 = [vec![0x1b], value.to_be_bytes().to_vec()].concat();
        assert!(!invite_accepts(&map(&changed)));
    }
}

#[test]
fn olm_prekey_round_trip_and_exact_limits() {
    let encoded = encode_canonical_olm_one_time_prekey_v1(&bundle()).unwrap();
    let bytes = encoded.as_bytes();
    assert_eq!(bytes, map(&bundle_fields(&bundle())));
    let decoded =
        decode_canonical_olm_one_time_prekey_v1(bytes, MAX_OLM_ONE_TIME_PREKEY_BYTES_V1).unwrap();
    assert_eq!(decoded.as_bytes(), bytes);
    assert_eq!(decoded.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(
        encode_canonical_olm_one_time_prekey_v1(&decoded.to_bundle())
            .unwrap()
            .as_bytes(),
        bytes
    );
    assert!(format!("{encoded:?}").contains("redacted"));
    assert_eq!(
        code(decode_canonical_olm_one_time_prekey_v1(bytes, 0)),
        EndpointWireErrorCode::InvalidLimits
    );
}

#[test]
fn olm_prekey_truncation_trailing_schema_and_field_refusal() {
    let bytes = encode_canonical_olm_one_time_prekey_v1(&bundle())
        .unwrap()
        .as_bytes()
        .to_vec();
    for length in 0..bytes.len() {
        assert!(
            decode_canonical_olm_one_time_prekey_v1(
                &bytes[..length],
                MAX_OLM_ONE_TIME_PREKEY_BYTES_V1
            )
            .is_err()
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        code(decode_canonical_olm_one_time_prekey_v1(
            &trailing,
            MAX_OLM_ONE_TIME_PREKEY_BYTES_V1
        )),
        EndpointWireErrorCode::TrailingBytes
    );
    let mut count = bytes.clone();
    count[0] = 0xa9;
    assert_eq!(
        code(decode_canonical_olm_one_time_prekey_v1(
            &count,
            MAX_OLM_ONE_TIME_PREKEY_BYTES_V1
        )),
        EndpointWireErrorCode::MalformedEncoding
    );
    let mut schema = bundle_fields(&bundle());
    schema[0].1 = uint(7);
    assert_eq!(
        code(decode_canonical_olm_one_time_prekey_v1(
            &map(&schema),
            MAX_OLM_ONE_TIME_PREKEY_BYTES_V1
        )),
        EndpointWireErrorCode::UnsupportedSchema
    );
    let mut profile = bundle_fields(&bundle());
    profile[1].1 = uint(3);
    assert_eq!(
        code(decode_canonical_olm_one_time_prekey_v1(
            &map(&profile),
            MAX_OLM_ONE_TIME_PREKEY_BYTES_V1
        )),
        EndpointWireErrorCode::UnsupportedProfile
    );
    let fields = bundle_fields(&bundle());
    field_shapes(&fields, &[2, 3, 5, 6, 7, 9], bundle_accepts);
    for index in [4, 8] {
        let mut changed = fields.clone();
        changed[index].1 = uint(0);
        assert!(!bundle_accepts(&map(&changed)));
    }
    for (index, value) in [(0, 29_u64), (1, 2), (4, 3), (8, 99)] {
        let mut changed = fields.clone();
        changed[index].1 = [vec![0x1b], value.to_be_bytes().to_vec()].concat();
        assert!(!bundle_accepts(&map(&changed)));
    }
}

#[test]
fn diagnostics_are_content_free() {
    let invite_error =
        decode_canonical_contact_invite_v1(&[0xff], MAX_CONTACT_INVITE_BYTES_V1).unwrap_err();
    let bundle_error =
        decode_canonical_olm_one_time_prekey_v1(&[0xff], MAX_OLM_ONE_TIME_PREKEY_BYTES_V1)
            .unwrap_err();
    for text in [format!("{invite_error:?}"), format!("{bundle_error:?}")] {
        assert!(!text.contains("41"));
        assert!(!text.contains("ff"));
    }
}

#[test]
fn maximum_integers_both_directions_and_caller_limits() {
    for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
        let value = ExpiringContactInviteV1::from_signed_parts(
            root(),
            [7; 32],
            u64::MAX,
            direction,
            [8; 64],
        )
        .unwrap();
        let expected = map(&invite_fields(&value));
        assert_eq!(
            encode_canonical_contact_invite_v1(&value).as_bytes(),
            expected
        );
        assert_eq!(
            decode_canonical_contact_invite_v1(&expected, expected.len())
                .unwrap()
                .to_invite(),
            value
        );
        assert!(decode_canonical_contact_invite_v1(&expected, expected.len() - 1).is_err());
        assert_eq!(
            code(decode_canonical_contact_invite_v1(&expected, 513)),
            EndpointWireErrorCode::InvalidLimits
        );
    }
    let value = OlmOneTimePrekeyBundleV1::from_signed_parts(
        root(),
        DeviceId::from_bytes([9; 32]),
        u64::MAX,
        ManifestHash::from_bytes([10; 32]),
        [11; 32],
        [12; 32],
        ExpiryBucket::new(u64::MAX).unwrap(),
        [13; 64],
    )
    .unwrap();
    let expected = map(&bundle_fields(&value));
    assert_eq!(
        encode_canonical_olm_one_time_prekey_v1(&value)
            .unwrap()
            .as_bytes(),
        expected
    );
    assert_eq!(
        decode_canonical_olm_one_time_prekey_v1(&expected, expected.len())
            .unwrap()
            .to_bundle(),
        value
    );
    assert!(decode_canonical_olm_one_time_prekey_v1(&expected, expected.len() - 1).is_err());
    assert_eq!(
        code(decode_canonical_olm_one_time_prekey_v1(&expected, 513)),
        EndpointWireErrorCode::InvalidLimits
    );
    assert!(!invite_accepts(&vec![0; 513]));
    assert!(!bundle_accepts(&vec![0; 513]));
}

fn prekey_statement(value: &OlmOneTimePrekeyBundleV1) -> Vec<u8> {
    olm_one_time_prekey_authorization_statement(
        value.recipient_identity(),
        value.recipient_device(),
        value.manifest_generation(),
        value.manifest_hash(),
        value.olm_identity_key(),
        value.one_time_key(),
        value.expiry(),
    )
    .unwrap()
}

#[test]
fn parsing_does_not_authenticate_nonzero_signature_bytes() {
    let bytes = map(&invite_fields(&invite()));
    let parsed = decode_canonical_contact_invite_v1(&bytes, 512)
        .unwrap()
        .to_invite();
    assert!(
        verify_expiring_contact_v1(
            root(),
            root().safety_code(),
            &parsed,
            InviteDirectionV1::Offer,
            1
        )
        .is_err()
    );
    let bytes = map(&bundle_fields(&bundle()));
    let parsed = decode_canonical_olm_one_time_prekey_v1(&bytes, 512)
        .unwrap()
        .to_bundle();
    assert!(
        SigningKey::from_bytes(&[0x32; 32])
            .verifying_key()
            .verify_strict(
                &prekey_statement(&parsed),
                &Signature::from_bytes(&parsed.authorization_signature())
            )
            .is_err()
    );
}

#[test]
fn invite_request_requires_future_expiry_and_preserves_inputs() {
    for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
        for (current, expiry) in [(500, 900), (u64::MAX - 1, u64::MAX)] {
            let request = ContactInviteRequestV1::new(
                ExpiryBucket::new(current).unwrap(),
                ExpiryBucket::new(expiry).unwrap(),
                direction,
            )
            .unwrap();
            assert_eq!(request.current_bucket().get(), current);
            assert_eq!(request.expiry_bucket().get(), expiry);
            assert_eq!(request.direction(), direction);
        }
        for (current, expiry) in [(900, 900), (901, 900), (u64::MAX, u64::MAX)] {
            assert!(
                ContactInviteRequestV1::new(
                    ExpiryBucket::new(current).unwrap(),
                    ExpiryBucket::new(expiry).unwrap(),
                    direction
                )
                .is_err()
            );
        }
    }
}

struct Published {
    schema: &'static str,
    expectation: &'static str,
    bytes: Vec<u8>,
    fields: BTreeMap<&'static str, &'static str>,
}

fn hex(value: &str) -> Vec<u8> {
    let encoded = value
        .strip_prefix("HEX(")
        .and_then(|v| v.strip_suffix(')'))
        .expect("fixed HEX notation required");
    assert!(encoded.len() <= 2048 && encoded.len().is_multiple_of(2));
    assert!(
        encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn published(source: &'static str) -> Vec<Published> {
    let mut result = Vec::new();
    for block in source.split("\n\n") {
        let mut fields = BTreeMap::new();
        for line in block.lines().filter(|line| !line.is_empty()) {
            let (name, value) = line.split_once('=').expect("fixed vector field required");
            assert!(
                fields.insert(name, value).is_none(),
                "duplicate vector field"
            );
        }
        if !fields.contains_key("vector") {
            continue;
        }
        result.push(Published {
            schema: fields["schema"],
            expectation: fields["expect"],
            bytes: hex(fields["segments"]),
            fields,
        });
    }
    result
}

#[test]
fn published_python_signatures_and_exact_bytes_cross_check() {
    let records = published(include_str!(
        "../../../docs/schemas/secure-v1/vectors/bootstrap-positive-v1.txt"
    ));
    assert_eq!(records.len(), 2);
    let identity_key = SigningKey::from_bytes(&[0x31; 32]).verifying_key();
    let expected_root = IdentityRoot::from_bytes(identity_key.to_bytes()).unwrap();
    let authorization = SigningKey::from_bytes(&[0x32; 32]).verifying_key();
    let mut coverage = [0; 2];
    for record in records {
        assert_eq!(record.expectation, "accept");
        match record.schema {
            "contact-invite-v1" => {
                coverage[0] += 1;
                let invite = decode_canonical_contact_invite_v1(&record.bytes, 512)
                    .unwrap()
                    .to_invite();
                assert_eq!(invite.identity_root(), expected_root);
                assert_eq!(record.bytes, map(&invite_fields(&invite)));
                assert_eq!(
                    encode_canonical_contact_invite_v1(&invite).as_bytes(),
                    record.bytes
                );
                assert_eq!(
                    hex(record.fields["signature_preimage"]),
                    expiring_contact_invite_statement_v1(
                        expected_root,
                        invite.material(),
                        invite.expiry_bucket(),
                        invite.direction()
                    )
                    .unwrap()
                );
                let verified = verify_expiring_contact_v1(
                    expected_root,
                    expected_root.safety_code(),
                    &invite,
                    InviteDirectionV1::Offer,
                    500,
                )
                .unwrap();
                assert_eq!(verified.identity_root(), expected_root);
            }
            "olm-one-time-prekey-v1" => {
                coverage[1] += 1;
                let bundle = decode_canonical_olm_one_time_prekey_v1(&record.bytes, 512)
                    .unwrap()
                    .to_bundle();
                assert_eq!(bundle.recipient_identity(), expected_root);
                assert_eq!(
                    hex(record.fields["authorization_public_key"]),
                    authorization.to_bytes()
                );
                assert_eq!(record.bytes, map(&bundle_fields(&bundle)));
                assert_eq!(
                    encode_canonical_olm_one_time_prekey_v1(&bundle)
                        .unwrap()
                        .as_bytes(),
                    record.bytes
                );
                let statement = prekey_statement(&bundle);
                assert_eq!(hex(record.fields["signature_preimage"]), statement);
                authorization
                    .verify_strict(
                        &statement,
                        &Signature::from_bytes(&bundle.authorization_signature()),
                    )
                    .unwrap();
                // A signature/projection cross-check only: the manifest/device/
                // Olm fields are synthetic, not proof of native membership.
            }
            _ => panic!("unexpected published bootstrap schema"),
        }
    }
    assert_eq!(coverage, [1, 1]);
}

#[test]
fn every_published_negative_is_rejected() {
    let records = published(include_str!(
        "../../../docs/schemas/secure-v1/vectors/bootstrap-negative-v1.txt"
    ));
    assert_eq!(records.len(), 6);
    let mut coverage = [0; 2];
    for record in records {
        assert_eq!(record.expectation, "reject");
        match record.schema {
            "contact-invite-v1" => {
                coverage[0] += 1;
                assert!(!invite_accepts(&record.bytes));
            }
            "olm-one-time-prekey-v1" => {
                coverage[1] += 1;
                assert!(!bundle_accepts(&record.bytes));
            }
            _ => panic!("unexpected published bootstrap schema"),
        }
    }
    assert_eq!(coverage, [3, 3]);
}
