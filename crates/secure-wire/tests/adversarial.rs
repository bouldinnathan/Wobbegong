use wobbegong_secure_wire::{
    CarrierEnvelopeV1, DecodeLimits, HARD_MAX_ENVELOPE_BYTES, Lane, ROUTE_HANDLE_BYTES, WireError,
    WireErrorCode, WireProfileId, decode_canonical_v1, encode_v1, encoded_len,
};

fn envelope_with(ciphertext: Vec<u8>) -> CarrierEnvelopeV1 {
    match CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        Lane::Standard,
        42,
        [0x11; ROUTE_HANDLE_BYTES],
        ciphertext,
    ) {
        Ok(value) => value,
        Err(error) => panic!("unexpected constructor error: {error}"),
    }
}

fn canonical_example() -> Vec<u8> {
    let envelope = envelope_with(vec![0xaa, 0xbb, 0xcc]);
    match encode_v1(&envelope) {
        Ok(value) => value.into_bytes(),
        Err(error) => panic!("unexpected encoder error: {error}"),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn error_code<T>(result: Result<T, WireError>) -> WireErrorCode {
    match result {
        Ok(_) => panic!("expected a bounded wire error"),
        Err(error) => error.code(),
    }
}

#[test]
fn published_carrier_vector_is_exact_and_round_trips() {
    let bytes = canonical_example();
    let prefix = [
        0xa7, 0x00, 0x01, 0x01, 0x01, 0x02, 0x00, 0x03, 0x18, 0x2a, 0x04, 0x58, 0x20,
    ];
    assert_eq!(bytes.len(), 1_024);
    assert_eq!(&bytes[..prefix.len()], &prefix);
    assert_eq!(&bytes[13..45], &[0x11; ROUTE_HANDLE_BYTES]);
    assert_eq!(
        &bytes[45..54],
        &[0x05, 0x43, 0xaa, 0xbb, 0xcc, 0x06, 0x59, 0x03, 0xca]
    );
    assert!(bytes[54..].iter().all(|byte| *byte == 0));

    let decoded = match decode_canonical_v1(&bytes, DecodeLimits::default()) {
        Ok(value) => value,
        Err(error) => panic!("unexpected decoder error: {error}"),
    };
    assert_eq!(decoded.as_bytes(), bytes);
    assert_eq!(decoded.envelope().lane(), Lane::Standard);
    assert_eq!(decoded.envelope().expiry_bucket(), 42);
    assert_eq!(
        decoded.envelope().opaque_route_handle(),
        &[0x11; ROUTE_HANDLE_BYTES]
    );
    assert_eq!(
        decoded.envelope().exact_canonical_ciphertext_bytes(),
        &[0xaa, 0xbb, 0xcc]
    );
    assert_eq!(encoded_len(decoded.envelope()), Ok(1_024));
}

#[test]
fn constructor_rejects_reserved_and_unencodable_values() {
    assert_eq!(
        error_code(CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            42,
            [0; ROUTE_HANDLE_BYTES],
            vec![1],
        )),
        WireErrorCode::ZeroRouteHandle
    );
    assert_eq!(
        error_code(CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            0,
            [1; ROUTE_HANDLE_BYTES],
            vec![1],
        )),
        WireErrorCode::InvalidExpiryBucket
    );
    assert_eq!(
        error_code(CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            42,
            [1; ROUTE_HANDLE_BYTES],
            Vec::new(),
        )),
        WireErrorCode::EmptyCiphertext
    );
    assert_eq!(
        error_code(CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            42,
            [1; ROUTE_HANDLE_BYTES],
            vec![1; HARD_MAX_ENVELOPE_BYTES],
        )),
        WireErrorCode::EnvelopeLimit
    );
    assert_eq!(
        error_code(WireProfileId::from_u16(2)),
        WireErrorCode::UnsupportedProfile
    );
}

#[test]
fn alternate_cbor_forms_fail_closed() {
    let canonical = canonical_example();

    let mut indefinite_map = canonical.clone();
    indefinite_map[0] = 0xbf;
    assert_eq!(
        error_code(decode_canonical_v1(
            &indefinite_map,
            DecodeLimits::default()
        )),
        WireErrorCode::NonCanonical
    );

    let mut wrong_map_size = canonical.clone();
    wrong_map_size[0] = 0xa6;
    assert_eq!(
        error_code(decode_canonical_v1(
            &wrong_map_size,
            DecodeLimits::default()
        )),
        WireErrorCode::InvalidMap
    );

    let mut duplicate_key = canonical.clone();
    duplicate_key[3] = 0;
    assert_eq!(
        error_code(decode_canonical_v1(&duplicate_key, DecodeLimits::default())),
        WireErrorCode::UnexpectedKey
    );

    let mut tagged_profile = canonical.clone();
    tagged_profile[4] = 0xc0;
    assert_eq!(
        error_code(decode_canonical_v1(
            &tagged_profile,
            DecodeLimits::default()
        )),
        WireErrorCode::UnexpectedType
    );

    let mut floating_profile = canonical.clone();
    floating_profile[4] = 0xf9;
    assert_eq!(
        error_code(decode_canonical_v1(
            &floating_profile,
            DecodeLimits::default()
        )),
        WireErrorCode::UnexpectedType
    );

    let mut nonminimal_schema = canonical.clone();
    nonminimal_schema[53] = 0xc9;
    nonminimal_schema.insert(2, 0x18);
    nonminimal_schema.pop();
    assert_eq!(nonminimal_schema.len(), 1_024);
    assert_eq!(
        error_code(decode_canonical_v1(
            &nonminimal_schema,
            DecodeLimits::default()
        )),
        WireErrorCode::NonCanonical
    );
}

#[test]
fn schema_profile_lane_and_visible_fields_are_strict() {
    let canonical = canonical_example();

    let mut unknown_schema = canonical.clone();
    unknown_schema[2] = 2;
    assert_eq!(
        error_code(decode_canonical_v1(
            &unknown_schema,
            DecodeLimits::default()
        )),
        WireErrorCode::UnsupportedSchema
    );

    let mut unknown_profile = canonical.clone();
    unknown_profile[4] = 2;
    assert_eq!(
        error_code(decode_canonical_v1(
            &unknown_profile,
            DecodeLimits::default()
        )),
        WireErrorCode::UnsupportedProfile
    );

    let mut unknown_lane = canonical.clone();
    unknown_lane[6] = 4;
    assert_eq!(
        error_code(decode_canonical_v1(&unknown_lane, DecodeLimits::default())),
        WireErrorCode::UnsupportedLane
    );

    let mut zero_route = canonical.clone();
    zero_route[13..45].fill(0);
    assert_eq!(
        error_code(decode_canonical_v1(&zero_route, DecodeLimits::default())),
        WireErrorCode::ZeroRouteHandle
    );

    let mut nonzero_padding = canonical.clone();
    nonzero_padding[1_023] = 1;
    assert_eq!(
        error_code(decode_canonical_v1(
            &nonzero_padding,
            DecodeLimits::default()
        )),
        WireErrorCode::NonCanonical
    );
}

#[test]
fn declared_lengths_and_trailing_bytes_are_rejected() {
    let canonical = canonical_example();

    let mut truncated_padding = canonical.clone();
    truncated_padding[53] = 0xcb;
    assert_eq!(
        error_code(decode_canonical_v1(
            &truncated_padding,
            DecodeLimits::default()
        )),
        WireErrorCode::Truncated
    );

    let mut trailing = canonical;
    trailing[53] = 0xc9;
    assert_eq!(
        error_code(decode_canonical_v1(&trailing, DecodeLimits::default())),
        WireErrorCode::TrailingBytes
    );
}

#[test]
fn caller_limits_are_enforced_before_returning_values() {
    let canonical = canonical_example();

    let envelope_limit = match DecodeLimits::new(1_023, 100, 1, 15) {
        Ok(value) => value,
        Err(error) => panic!("unexpected limits error: {error}"),
    };
    assert_eq!(
        error_code(decode_canonical_v1(&canonical, envelope_limit)),
        WireErrorCode::EnvelopeLimit
    );

    let ciphertext_limit = match DecodeLimits::new(1_024, 2, 1, 15) {
        Ok(value) => value,
        Err(error) => panic!("unexpected limits error: {error}"),
    };
    assert_eq!(
        error_code(decode_canonical_v1(&canonical, ciphertext_limit)),
        WireErrorCode::CiphertextLimit
    );

    let item_limit = match DecodeLimits::new(1_024, 3, 1, 14) {
        Ok(value) => value,
        Err(error) => panic!("unexpected limits error: {error}"),
    };
    assert_eq!(
        error_code(decode_canonical_v1(&canonical, item_limit)),
        WireErrorCode::ItemLimit
    );
}

#[test]
fn unregistered_sizes_and_oversize_inputs_are_rejected_without_normalization() {
    let mut unregistered = canonical_example();
    unregistered.pop();
    assert_eq!(
        error_code(decode_canonical_v1(&unregistered, DecodeLimits::default())),
        WireErrorCode::NonCanonical
    );

    let oversize = vec![0; HARD_MAX_ENVELOPE_BYTES + 1];
    assert_eq!(
        error_code(decode_canonical_v1(&oversize, DecodeLimits::default())),
        WireErrorCode::EnvelopeLimit
    );
}

#[test]
fn errors_are_bounded_codes_without_input_detail() {
    let Err(error) = WireProfileId::from_u16(0xbeef) else {
        panic!("unregistered profile unexpectedly accepted");
    };
    assert_eq!(error.to_string(), "secure-wire: E_PROFILE_UNSUPPORTED");
    assert!(!error.to_string().contains("beef"));
}
