//! Synthetic public keys and sealed-looking bytes, never sender authentication.
use super::*;
use hpke::rand_core::TryRng;
use wobbegong_secure_identity::DeviceId;
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn hex(value: &str) -> Vec<u8> {
    assert!(value.len() <= 4096 && value.len().is_multiple_of(2));
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn independent_manifest_projection_fixture_and_literal_context_match() {
    let vectors = include_str!("../../../../docs/schemas/secure-v1/vectors/file-positive-v1.txt");
    let value = |name: &str| -> Vec<u8> {
        hex(vectors
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap())
    };
    let carrier = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            crate::Lane::Standard,
            42,
            [0x22; 32],
            vec![0xaa, 0xbb, 0xcc],
        )
        .unwrap(),
    )
    .unwrap();
    let bundle = encode_canonical_physical_file_bundle_v1(
        [0x11; 16],
        42,
        &[carrier.as_bytes()],
        [0x22; 32],
        [0x33; 32],
    )
    .unwrap();
    let parsed =
        decode_canonical_physical_file_bundle_v1(bundle.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1, 256)
            .unwrap();
    let digest = manifest_digest(&parsed);
    assert_eq!(digest.as_slice(), value("manifest_projection_digest"));
    assert_eq!(DIGEST.len() + 1 + parsed.digest_fields().len(), 1087);
    let bundle = encode_canonical_physical_file_bundle_v1(
        [0x11; 16],
        42,
        &[carrier.as_bytes()],
        digest,
        [0; 32],
    )
    .unwrap();
    let parsed =
        decode_canonical_physical_file_bundle_v1(bundle.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1, 256)
            .unwrap();
    let tag = manifest_mac(&[0x77; 32], parsed.auth_fields())
        .unwrap()
        .finalize()
        .into_bytes();
    assert_eq!(tag.as_slice(), value("manifest_projection_authenticator"));
    let projection = [AUTH, &[0xa6], parsed.auth_fields()].concat();
    assert_eq!(projection.len(), 1120);
    assert_eq!(
        Sha256::digest(&projection).as_slice(),
        value("manifest_auth_projection_sha256")
    );
    let bundle = encode_canonical_physical_file_bundle_v1(
        [0x11; 16],
        42,
        &[carrier.as_bytes()],
        digest,
        tag.into(),
    )
    .unwrap();
    assert_eq!(
        Sha256::digest(bundle.as_bytes()).as_slice(),
        value("authenticated_fixture_sha256")
    );

    let (_, route, _) = fixture();
    let expected_info = [
        b"wobbegong/file-package/info/v1\0".as_slice(),
        &hex("001e001f000e00080001002000010001"),
        &[0x42; 32],
        &route.recipient_prekey,
        &hex("000000000000000101"),
        &[0x43; 32],
        &hex("00000000000000002a"),
        &[0x47; 16],
    ]
    .concat();
    assert_eq!(context(&route, [0x47; 16]), expected_info);
    assert_eq!(
        export_context(&expected_info),
        [
            b"wobbegong/file-package/manifest-key/v1\0".as_slice(),
            &expected_info
        ]
        .concat()
    );
    let header = file_header([0x47; 16], 42, [0x48; 32]);
    let expected_aad = [
        b"wobbegong/file-package/aad/v1\0".as_slice(),
        &hex("a500181e01080250"),
        &[0x47; 16],
        &hex("03182a045820"),
        &[0x48; 32],
    ]
    .concat();
    assert_eq!(aad(&header[1..]), expected_aad);
}

#[test]
fn payload_count_length_and_operation_pairing_are_bounded() {
    let (_, route, submissions) = fixture();
    let envelopes = vec![submissions[0].ciphertext().as_bytes(); 256];
    let bundle =
        encode_canonical_physical_file_bundle_v1([1; 16], 42, &envelopes, [2; 32], [3; 32])
            .unwrap();
    let operations: Vec<_> = (1u16..=256)
        .map(|n| {
            let mut id = [0; 32];
            id[30..].copy_from_slice(&n.to_be_bytes());
            id
        })
        .collect();
    let payload = encode_payload(bundle.as_bytes(), &operations).unwrap();
    assert_eq!(decode_payload(&payload).unwrap().operations, operations);
    assert!(encode_payload(bundle.as_bytes(), &operations[..255]).is_err());
    assert!(decode_payload(&vec![0; super::super::MAX_FILE_PAYLOAD_BYTES_V1 + 1]).is_err());
    assert!(decode_payload(&hex("a400181f0108025bffffffffffffffff")).is_err());
    let mut unknown_count = payload.to_vec();
    let at = unknown_count.len() - operations.len() * 34 - 3;
    unknown_count[at..at + 3].copy_from_slice(&[0x99, 1, 1]);
    assert!(decode_payload(&unknown_count).is_err());
    // A new package can attribute a different ID as a candidate, not authenticate
    // that ID for the existing signed/path-encrypted message's atomic receive.
    let forged = forged(&route, |plain| {
        let len = plain.len();
        plain[len - 32..].fill(0x46);
    });
    let result = opened(&forged, &route, &[0x41; 32]).unwrap();
    assert_eq!(
        result.submissions()[1].durable_operation_id().as_bytes(),
        [0x46; 32]
    );
}

fn fixture() -> ([u8; 32], RecipientRoute, Vec<SealedSubmission>) {
    let sk = [0x41; 32];
    let private = <RouteKem as KemTrait>::PrivateKey::from_bytes(&sk).unwrap();
    let pk = RouteKem::sk_to_pk(&private)
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap();
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes([0x42; 32]),
        pk,
        1,
        crate::RouteDirection::Outbound,
        crate::OpaqueRouteHandle::from_bytes([0x43; 32]),
        crate::Lane::Standard,
        ExpiryBucket::new(42).unwrap(),
    )
    .unwrap();
    let submissions = [0x45, 0x44]
        .iter()
        .map(|id| {
            let bytes = encode_v1(
                &CarrierEnvelopeV1::new(
                    WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                    route.lane,
                    route.expiry.get(),
                    route.route_handle.to_bytes(),
                    vec![0x46; 7],
                )
                .unwrap(),
            )
            .unwrap();
            carrier_submission(
                CarrierOperationId::from_opaque_bytes([*id; 32]).unwrap(),
                &route,
                bytes.as_bytes(),
            )
            .unwrap()
        })
        .collect();
    (sk, route, submissions)
}
fn now() -> ExpiryBucket {
    ExpiryBucket::new(41).unwrap()
}
fn fixed(
    submissions: &[SealedSubmission],
    route: &RecipientRoute,
) -> EncodedEncryptedFilePackageV1 {
    seal_with_entropy(submissions, route, now(), |out| {
        out.fill(0x47);
        Ok(())
    })
    .unwrap()
}
fn opened(
    bytes: &[u8],
    route: &RecipientRoute,
    sk: &[u8; 32],
) -> Result<OpenedEncryptedFilePackageV1, FilePackageError> {
    open_encrypted_file_package_for_evidence_v1(bytes, route, sk, now(), MAX_FILE_PACKAGE_BYTES_V1)
}

#[test]
fn exact_candidates_survive_with_encrypted_operations_and_random_outer_context() {
    let (sk, route, submissions) = fixture();
    let package = fixed(&submissions, &route);
    let result = opened(package.as_bytes(), &route, &sk).unwrap();
    let exact = result.submissions() == [submissions[1].clone(), submissions[0].clone()];
    assert!(exact, "sealed candidates changed");
    // Deliberately unauthenticated synthetic inner bytes remain candidates only.
    for hidden in [
        route.route_handle.to_bytes(),
        submissions[0].durable_operation_id().as_bytes(),
        route.recipient_prekey,
    ] {
        assert!(!package.as_bytes().windows(32).any(|w| w == hidden));
    }
    let fresh = seal_encrypted_file_package_for_evidence_v1(&submissions, &route, now()).unwrap();
    let other = seal_encrypted_file_package_for_evidence_v1(&submissions, &route, now()).unwrap();
    let one =
        decode_canonical_encrypted_file_package_v1(fresh.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap();
    let two =
        decode_canonical_encrypted_file_package_v1(other.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap();
    let fresh_context = one.bundle_handle() != two.bundle_handle()
        && one.encapsulated_key() != two.encapsulated_key();
    assert!(fresh_context, "fresh context was repeated");
    assert!(opened(fresh.as_bytes(), &route, &sk).is_ok());
    // Container opening intentionally has no replay ledger or side effects.
    assert!(opened(fresh.as_bytes(), &route, &sk).is_ok());
    assert_eq!(
        format!("{result:?}"),
        "OpenedEncryptedFilePackageV1([redacted])"
    );
}

#[test]
fn every_outer_byte_mutation_and_truncation_rejects() {
    let (sk, route, submissions) = fixture();
    let package = fixed(&submissions[..1], &route);
    for index in 0..package.as_bytes().len() {
        let mut altered = package.as_bytes().to_vec();
        altered[index] ^= 1;
        assert!(
            opened(&altered, &route, &sk).is_err(),
            "altered byte accepted"
        );
        assert!(
            opened(&package.as_bytes()[..index], &route, &sk).is_err(),
            "truncation accepted"
        );
    }
    let mut trailing = package.as_bytes().to_vec();
    trailing.push(0);
    assert!(opened(&trailing, &route, &sk).is_err());
}

#[test]
fn each_route_context_field_is_bound_and_expiry_strict() {
    let (sk, route, submissions) = fixture();
    let package = fixed(&submissions, &route);
    let mut variants = Vec::new();
    let mut r = route.clone();
    r.recipient_device = DeviceId::from_bytes([0x71; 32]);
    variants.push(r);
    let mut r = route.clone();
    r.recipient_prekey = [0x72; 32];
    variants.push(r);
    let mut r = route.clone();
    r.route_epoch += 1;
    variants.push(r);
    let mut r = route.clone();
    r.direction = crate::RouteDirection::Inbound;
    variants.push(r);
    let mut r = route.clone();
    r.route_handle = crate::OpaqueRouteHandle::from_bytes([0x73; 32]);
    variants.push(r);
    let mut r = route.clone();
    r.expiry = ExpiryBucket::new(43).unwrap();
    variants.push(r);
    for changed in variants {
        assert!(opened(package.as_bytes(), &changed, &sk).is_err());
    }
    for current in [42, 43, u64::MAX] {
        assert!(
            open_encrypted_file_package_for_evidence_v1(
                package.as_bytes(),
                &route,
                &sk,
                ExpiryBucket::new(current).unwrap(),
                MAX_FILE_PACKAGE_BYTES_V1
            )
            .is_err()
        );
        assert!(
            seal_encrypted_file_package_for_evidence_v1(
                &submissions,
                &route,
                ExpiryBucket::new(current).unwrap()
            )
            .is_err()
        );
    }
    for wrong in [[0; 32], [0x75; 32]] {
        assert!(opened(package.as_bytes(), &route, &wrong).is_err());
    }
    for cap in [
        0,
        package.as_bytes().len() - 1,
        MAX_FILE_PACKAGE_BYTES_V1 + 1,
    ] {
        assert!(
            open_encrypted_file_package_for_evidence_v1(
                package.as_bytes(),
                &route,
                &sk,
                now(),
                cap
            )
            .is_err()
        );
    }
}

#[test]
fn entropy_failure_never_falls_back_or_yields_a_package() {
    let (_, route, submissions) = fixture();
    for fail_at in [1, 2] {
        let mut calls = 0;
        assert!(
            seal_with_entropy(&submissions, &route, now(), |out| {
                calls += 1;
                out.fill(0x91);
                if calls == fail_at {
                    Err(FilePackageError)
                } else {
                    Ok(())
                }
            })
            .is_err()
        );
        assert_eq!(calls, fail_at);
    }
    assert!(
        seal_with_entropy(&submissions, &route, now(), |out| {
            out.fill(0);
            Ok(())
        })
        .is_err()
    );
    let mut rng = OneDraw {
        bytes: Zeroizing::new([0x61; 32]),
        consumed: false,
    };
    let mut bytes = [0; 32];
    rng.try_fill_bytes(&mut bytes).unwrap();
    assert!(bytes == [0x61; 32] && *rng.bytes == [0; 32] && rng.consumed);
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || rng.try_fill_bytes(&mut bytes)
        ))
        .is_err()
    );
}

#[test]
fn duplicate_empty_mixed_routes_and_low_order_key_reject() {
    let (_, route, submissions) = fixture();
    assert!(seal_encrypted_file_package_for_evidence_v1(&[], &route, now()).is_err());
    assert!(
        seal_encrypted_file_package_for_evidence_v1(
            &[submissions[0].clone(), submissions[0].clone()],
            &route,
            now()
        )
        .is_err()
    );
    let mut other = route.clone();
    other.route_handle = crate::OpaqueRouteHandle::from_bytes([0x81; 32]);
    assert!(seal_encrypted_file_package_for_evidence_v1(&submissions, &other, now()).is_err());
    let mut low = route.clone();
    low.recipient_prekey = [0; 32];
    low.recipient_prekey[0] = 1;
    assert!(seal_encrypted_file_package_for_evidence_v1(&submissions, &low, now()).is_err());
}

// A sender knows the public recipient key and can create arbitrary outer HPKE.
// Validate authenticated-but-invalid payloads, not just ciphertext bit flips.
fn forged(route: &RecipientRoute, mutate: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let (_, _, submissions) = fixture();
    let handle = [0x47; 16];
    let info = context(route, handle);
    let public = <RouteKem as KemTrait>::PublicKey::from_bytes(&route.recipient_prekey).unwrap();
    let mut rng = OneDraw {
        bytes: Zeroizing::new([0x47; 32]),
        consumed: false,
    };
    let (enc, mut sender) = setup_sender_with_rng::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public,
        &info,
        &mut rng,
    )
    .unwrap();
    let sk = [0x41; 32];
    let private = <RouteKem as KemTrait>::PrivateKey::from_bytes(&sk).unwrap();
    let mut recv =
        setup_receiver::<RouteAead, RouteKdf, RouteKem>(&OpModeR::Base, &private, &enc, &info)
            .unwrap();
    let package = fixed(&submissions, route);
    let parsed =
        decode_canonical_encrypted_file_package_v1(package.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)
            .unwrap();
    let mut plaintext = recv
        .open(parsed.ciphertext(), &aad(parsed.header_fields()))
        .unwrap();
    mutate(&mut plaintext);
    let ciphertext = sender
        .seal(&plaintext, &aad(parsed.header_fields()))
        .unwrap();
    encode_encrypted_file_package_v1(
        handle,
        route.expiry.get(),
        enc.to_bytes().as_slice().try_into().unwrap(),
        &ciphertext,
    )
    .unwrap()
    .0
}

#[test]
fn authenticated_but_noncanonical_or_bad_manifest_payload_rejects() {
    let (sk, route, _) = fixture();
    for mutation in 0..7 {
        let bytes = forged(&route, |plain| {
            let payload = decode_payload(plain).unwrap();
            let base = payload.bundle.as_bytes().as_ptr() as usize - plain.as_ptr() as usize;
            let bundle_len = payload.bundle.as_bytes().len();
            let len = plain.len();
            match mutation {
                0 => plain[base + bundle_len - 1] ^= 1,  // manifest MAC
                1 => plain[base + bundle_len - 36] ^= 1, // digest
                2 => plain[base + 7] ^= 1,               // inner handle
                3 => plain[len - 32..].fill(0),          // zero operation
                4 => {
                    let first: Vec<_> = plain[len - 66..len - 34].to_vec();
                    plain[len - 32..].copy_from_slice(&first);
                } // duplicate
                5 => plain.push(0),
                _ => plain[5] = 1, // wrong payload profile
            }
        });
        assert!(opened(&bytes, &route, &sk).is_err());
    }
}
