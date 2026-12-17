#![cfg(feature = "integration-evidence")]

use wobbegong_secure_endpoint::integration_evidence::{
    MAX_OLM_MESSAGE_FRAME_BYTES_V1, MAX_OLM_NATIVE_BYTES_V1, MAX_PATH_HPKE_FRAME_BYTES_V1,
    MAX_PATH_INNER_BYTES_V1, decode_canonical_olm_message_frame_v1,
    decode_canonical_path_hpke_frame_v1, encode_olm_message_frame_v1, encode_path_hpke_frame_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

#[test]
fn path_minimal_round_trip_borrows_ciphertext() {
    let encoded = encode_path_hpke_frame_v1([0x11; 32], &[0x22; 17]).unwrap();
    let bytes = encoded.as_bytes();
    let decoded = decode_canonical_path_hpke_frame_v1(bytes, MAX_PATH_HPKE_FRAME_BYTES_V1).unwrap();
    assert_eq!(decoded.as_bytes(), bytes);
    assert_eq!(decoded.encapsulated_key(), [0x11; 32]);
    assert_eq!(decoded.ciphertext(), &[0x22; 17]);
    let start = bytes.as_ptr() as usize;
    let end = start + bytes.len();
    let ciphertext = decoded.ciphertext().as_ptr() as usize;
    assert!(ciphertext >= start && ciphertext < end);
    assert!(format!("{encoded:?}").contains("[redacted]"));
    assert!(format!("{decoded:?}").contains("[redacted]"));
}

#[test]
fn olm_minimal_round_trip_preserves_native_slice() {
    let native = [0x33; 1];
    let encoded = encode_olm_message_frame_v1(0, &native).unwrap();
    let decoded =
        decode_canonical_olm_message_frame_v1(encoded.as_bytes(), MAX_OLM_MESSAGE_FRAME_BYTES_V1)
            .unwrap();
    assert_eq!(decoded.message_type(), 0);
    assert_eq!(decoded.native_bytes(), &native);
    let start = encoded.as_bytes().as_ptr() as usize;
    let end = start + encoded.as_bytes().len();
    let native = decoded.native_bytes().as_ptr() as usize;
    assert!(native >= start && native < end);
}

#[test]
fn message_type_one_is_the_only_other_registered_type() {
    for message_type in [0, 1] {
        let encoded = encode_olm_message_frame_v1(message_type, &[0x44; 9]).unwrap();
        let decoded = decode_canonical_olm_message_frame_v1(
            encoded.as_bytes(),
            MAX_OLM_MESSAGE_FRAME_BYTES_V1,
        )
        .unwrap();
        assert_eq!(decoded.message_type(), message_type);
    }
    assert!(encode_olm_message_frame_v1(2, &[1]).is_err());
    assert!(encode_olm_message_frame_v1(0, &[]).is_err());
}

#[test]
fn registered_boundaries_fit_and_plus_one_rejects() {
    const MAX_PATH_CIPHERTEXT: usize = MAX_PATH_INNER_BYTES_V1 + 16;
    let path_payload = vec![2; MAX_PATH_CIPHERTEXT];
    let path = encode_path_hpke_frame_v1([1; 32], &path_payload).unwrap();
    assert_eq!(path.as_bytes().len(), MAX_PATH_HPKE_FRAME_BYTES_V1);
    let too_large_path = vec![2; MAX_PATH_CIPHERTEXT + 1];
    assert!(encode_path_hpke_frame_v1([1; 32], &too_large_path).is_err());

    let olm_native = vec![3; MAX_OLM_NATIVE_BYTES_V1];
    let olm = encode_olm_message_frame_v1(1, &olm_native).unwrap();
    assert_eq!(olm.as_bytes().len(), MAX_OLM_MESSAGE_FRAME_BYTES_V1);
    let too_large_olm = vec![3; MAX_OLM_NATIVE_BYTES_V1 + 1];
    assert!(encode_olm_message_frame_v1(1, &too_large_olm).is_err());
}

#[test]
fn caller_limits_are_fail_closed() {
    let path = encode_path_hpke_frame_v1([1; 32], &[2; 17]).unwrap();
    let olm = encode_olm_message_frame_v1(0, &[3]).unwrap();
    for bytes in [path.as_bytes(), olm.as_bytes()] {
        assert!(decode_canonical_path_hpke_frame_v1(bytes, 0).is_err());
        assert!(decode_canonical_olm_message_frame_v1(bytes, 0).is_err());
        assert!(
            decode_canonical_path_hpke_frame_v1(bytes, MAX_PATH_HPKE_FRAME_BYTES_V1 + 1).is_err()
        );
        assert!(
            decode_canonical_olm_message_frame_v1(bytes, MAX_OLM_MESSAGE_FRAME_BYTES_V1 + 1)
                .is_err()
        );
    }
}

#[test]
fn truncation_and_trailing_bytes_reject() {
    let path = encode_path_hpke_frame_v1([1; 32], &[2; 17]).unwrap();
    let olm = encode_olm_message_frame_v1(0, &[3]).unwrap();
    for end in 0..path.as_bytes().len() {
        assert!(
            decode_canonical_path_hpke_frame_v1(
                &path.as_bytes()[..end],
                MAX_PATH_HPKE_FRAME_BYTES_V1
            )
            .is_err()
        );
    }
    for end in 0..olm.as_bytes().len() {
        assert!(
            decode_canonical_olm_message_frame_v1(
                &olm.as_bytes()[..end],
                MAX_OLM_MESSAGE_FRAME_BYTES_V1
            )
            .is_err()
        );
    }
    let mut trailing = path.as_bytes().to_vec();
    trailing.push(0);
    assert!(decode_canonical_path_hpke_frame_v1(&trailing, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err());
    let mut trailing = olm.as_bytes().to_vec();
    trailing.push(0);
    assert!(
        decode_canonical_olm_message_frame_v1(&trailing, MAX_OLM_MESSAGE_FRAME_BYTES_V1).is_err()
    );
}

#[test]
fn wrong_schema_profile_types_and_legacy_binary_reject() {
    let path = encode_path_hpke_frame_v1([1; 32], &[2; 17]).unwrap();
    let olm = encode_olm_message_frame_v1(0, &[3]).unwrap();
    let mut wrong = path.as_bytes().to_vec();
    wrong[2] = 24;
    assert!(decode_canonical_path_hpke_frame_v1(&wrong, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err());
    let mut wrong = olm.as_bytes().to_vec();
    wrong[2] = 23;
    assert!(decode_canonical_olm_message_frame_v1(&wrong, MAX_OLM_MESSAGE_FRAME_BYTES_V1).is_err());
    for legacy in [vec![1, 0, 0, 0, 17], vec![1, 0, 0, 0, 1, 3]] {
        assert!(
            decode_canonical_path_hpke_frame_v1(&legacy, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err()
        );
        assert!(
            decode_canonical_olm_message_frame_v1(&legacy, MAX_OLM_MESSAGE_FRAME_BYTES_V1).is_err()
        );
    }
}

#[test]
fn constants_match_registered_transport_limits() {
    assert_eq!(MAX_PATH_HPKE_FRAME_BYTES_V1, 65_478);
    assert_eq!(MAX_PATH_INNER_BYTES_V1, 65_423);
    assert_eq!(MAX_OLM_MESSAGE_FRAME_BYTES_V1, 65_423);
    assert_eq!(MAX_OLM_NATIVE_BYTES_V1, 65_411);
}

#[test]
fn published_minimal_goldens_are_exact() {
    let published = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    for segment in [
        "segments=HEX(a20017015831),REPEAT(11,32),REPEAT(22,17)",
        "segments=HEX(a400181801020200034155)",
    ] {
        assert!(published.lines().any(|line| line == segment));
    }
    let path = encode_path_hpke_frame_v1([0x11; 32], &[0x22; 17]).unwrap();
    let mut expected = vec![0xa2, 0x00, 0x17, 0x01, 0x58, 0x31];
    expected.extend_from_slice(&[0x11; 32]);
    expected.extend_from_slice(&[0x22; 17]);
    assert_eq!(path.as_bytes(), expected);

    let olm = encode_olm_message_frame_v1(0, &[0x55]).unwrap();
    assert_eq!(
        olm.as_bytes(),
        &[
            0xa4, 0x00, 0x18, 0x18, 0x01, 0x02, 0x02, 0x00, 0x03, 0x41, 0x55
        ]
    );
}

#[test]
fn nonshortest_lengths_unknown_keys_and_wrong_profile_reject() {
    let path = encode_path_hpke_frame_v1([1; 32], &[2; 17]).unwrap();
    let mut nonshort = path.as_bytes().to_vec();
    nonshort.splice(4..6, [0x59, 0x00, 0x31]);
    assert!(decode_canonical_path_hpke_frame_v1(&nonshort, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err());
    let mut unknown = path.as_bytes().to_vec();
    unknown[0] = 0xa3;
    unknown.extend_from_slice(&[0x02, 0x00]);
    assert!(decode_canonical_path_hpke_frame_v1(&unknown, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err());

    let olm = encode_olm_message_frame_v1(0, &[3]).unwrap();
    let mut wrong_profile = olm.as_bytes().to_vec();
    wrong_profile[5] = 3;
    assert!(
        decode_canonical_olm_message_frame_v1(&wrong_profile, MAX_OLM_MESSAGE_FRAME_BYTES_V1)
            .is_err()
    );
    let mut unknown = olm.as_bytes().to_vec();
    unknown[0] = 0xa5;
    unknown.extend_from_slice(&[0x04, 0x00]);
    assert!(
        decode_canonical_olm_message_frame_v1(&unknown, MAX_OLM_MESSAGE_FRAME_BYTES_V1).is_err()
    );
}

#[test]
fn accepted_small_mutations_reencode_to_the_same_canonical_bytes() {
    let path = encode_path_hpke_frame_v1([1; 32], &[2; 17]).unwrap();
    for offset in 0..path.as_bytes().len() {
        for bit in 0..8 {
            let mut mutated = path.as_bytes().to_vec();
            mutated[offset] ^= 1 << bit;
            if let Ok(decoded) =
                decode_canonical_path_hpke_frame_v1(&mutated, MAX_PATH_HPKE_FRAME_BYTES_V1)
            {
                assert_eq!(
                    encode_path_hpke_frame_v1(decoded.encapsulated_key(), decoded.ciphertext())
                        .unwrap()
                        .as_bytes(),
                    mutated
                );
            }
        }
    }
    let olm = encode_olm_message_frame_v1(0, &[3]).unwrap();
    for offset in 0..olm.as_bytes().len() {
        for bit in 0..8 {
            let mut mutated = olm.as_bytes().to_vec();
            mutated[offset] ^= 1 << bit;
            if let Ok(decoded) =
                decode_canonical_olm_message_frame_v1(&mutated, MAX_OLM_MESSAGE_FRAME_BYTES_V1)
            {
                assert_eq!(
                    encode_olm_message_frame_v1(decoded.message_type(), decoded.native_bytes())
                        .unwrap()
                        .as_bytes(),
                    mutated
                );
            }
        }
    }
}

#[test]
fn path_frame_at_inner_tag_boundary_fits_carrier_when_constructed() {
    // This exercises the real carrier CBOR layout at the largest path payload
    // that can fit after carrier overhead, including a worst-case expiry.
    let path_payload = vec![8; MAX_PATH_INNER_BYTES_V1 + 16];
    let path = encode_path_hpke_frame_v1([7; 32], &path_payload).unwrap();
    assert_eq!(path.as_bytes().len(), MAX_PATH_HPKE_FRAME_BYTES_V1);
    let envelope = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        wobbegong_secure_wire::Lane::Standard,
        u64::MAX,
        [9; 32],
        path.as_bytes().to_vec(),
    )
    .unwrap();
    let canonical = encode_v1(&envelope).unwrap();
    assert_eq!(canonical.as_bytes().len(), 65_536);
}
