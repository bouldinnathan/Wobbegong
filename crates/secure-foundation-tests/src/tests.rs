use ed25519_dalek::{Signer, SigningKey};
use wobbegong_carrier_api::{
    DurableOperationId, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle, SealedSubmission,
};
use wobbegong_carrier_file::{BundleAuthenticationKey, decode_bundle, encode_bundle};
use wobbegong_secure_identity::{DeviceCredential, DeviceId, DevicePublicKeys};
use wobbegong_secure_recovery_wire::{
    MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1, RecoveryOfferV1,
    RecoveryTransferChunkHeaderV1, RecoveryTransferChunkV1, encode_recovery_offer_v1,
    encode_recovery_transfer_chunk_v1, recovery_offer_authorization_statement_v1,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

const ROUTE: [u8; 32] = [0x52; 32];
const OPERATION: [u8; 32] = [0x4f; 32];
const EXPIRY: u64 = 4_102_444_800_000;

fn canonical_bytes(payload: &[u8]) -> Vec<u8> {
    let envelope = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        Lane::Standard,
        EXPIRY,
        ROUTE,
        payload.to_vec(),
    )
    .expect("bounded synthetic ciphertext");
    encode_v1(&envelope)
        .expect("canonical secure-wire envelope")
        .into_bytes()
}

fn submission(payload: &[u8]) -> SealedSubmission {
    let ciphertext =
        ExactCiphertext::from_canonical_bytes(&canonical_bytes(payload)).expect("canonical bytes");
    SealedSubmission::new(
        DurableOperationId::from_opaque_bytes(OPERATION).expect("nonzero operation"),
        OpaqueRouteHandle::from_opaque_bytes(ROUTE).expect("nonzero route"),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(EXPIRY).expect("nonzero expiry"),
        ciphertext,
    )
    .expect("visible fields match the canonical envelope")
}

#[test]
fn carrier_ingress_rejects_noncanonical_or_trailing_bytes() {
    assert!(ExactCiphertext::from_canonical_bytes(b"plaintext is not an envelope").is_err());

    let mut trailing = canonical_bytes(b"synthetic sealed path payload");
    trailing.push(0);
    assert!(ExactCiphertext::from_canonical_bytes(&trailing).is_err());
}

#[test]
fn carrier_submission_rejects_visible_field_mismatch() {
    let ciphertext = ExactCiphertext::from_canonical_bytes(&canonical_bytes(b"sealed"))
        .expect("canonical bytes");
    let result = SealedSubmission::new(
        DurableOperationId::from_opaque_bytes(OPERATION).expect("nonzero operation"),
        OpaqueRouteHandle::from_opaque_bytes([0x99; 32]).expect("different nonzero route"),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(EXPIRY).expect("nonzero expiry"),
        ciphertext,
    );

    assert!(matches!(
        result,
        Err(wobbegong_carrier_api::CarrierError::EnvelopeFieldMismatch)
    ));
}

#[test]
fn authenticated_file_bundle_round_trip_preserves_exact_canonical_bytes() {
    let submission = submission(b"opaque synthetic ciphertext");
    let expected = submission.ciphertext().as_bytes().to_vec();
    let key = BundleAuthenticationKey::from_secret_bytes([0xa5; 32]).expect("nonzero key");

    let encoded =
        encode_bundle(std::slice::from_ref(&submission), &key, 1).expect("authenticated bundle");
    let decoded = decode_bundle(&encoded, &key, 1).expect("authenticated canonical bundle");

    assert_eq!(decoded.submissions().len(), 1);
    assert_eq!(decoded.submissions()[0].ciphertext().as_bytes(), expected);
    assert_eq!(decoded.submissions()[0], submission);
}

#[test]
fn carrier_debug_output_redacts_all_opaque_values_and_ciphertext() {
    let submission = submission(b"unique-ciphertext-canary-7f0c");
    let rendered = format!("{submission:?}");

    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("unique-ciphertext-canary-7f0c"));
    assert!(!rendered.contains("82, 82, 82"));
    assert!(!rendered.contains("79, 79, 79"));
}

#[test]
fn every_public_production_gate_remains_closed() {
    assert!(matches!(
        wobbegong_secure_identity::create_identity(),
        Err(wobbegong_secure_identity::IdentityError::ProductionGateClosed)
    ));

    let mut endpoint = wobbegong_secure_endpoint::SecureEndpoint::locked();
    assert!(matches!(
        wobbegong_secure_endpoint::receive(&mut endpoint, &canonical_bytes(b"sealed")),
        Err(wobbegong_secure_endpoint::EndpointError::ProductionGateClosed)
    ));
    assert!(matches!(
        wobbegong_secure_group::create_group(),
        Err(wobbegong_secure_group::GroupError::ProductionGateClosed)
    ));

    assert!(!std::hint::black_box(
        wobbegong_secure_repository::SQLCIPHER4_BACKEND_AVAILABLE
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository::SECRET_SERVICE_BACKEND_AVAILABLE
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository::AUTHENTICATED_STORE_ANCHOR_AVAILABLE
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository::LOCAL_DURABILITY_AVAILABLE
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository::PRODUCTION_REMOTE_SEND_ENABLED
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository_linux::PRODUCTION_UNLOCK_ENABLED
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository_linux::LOCAL_DURABILITY_REPORTING_ENABLED
    ));
    assert!(!std::hint::black_box(
        wobbegong_secure_repository_linux::PRODUCTION_REMOTE_SEND_ENABLED
    ));
    assert!(!std::hint::black_box(
        wobbegong_carrier_host::PRODUCTION_REMOTE_SEND_ENABLED
    ));
    assert!(!std::hint::black_box(
        wobbegong_carrier_host::QUIC_ADAPTER_IMPLEMENTED
    ));
    assert!(!std::hint::black_box(
        wobbegong_carrier_quic::CARRIER_ADAPTER_IMPLEMENTED
    ));
    assert!(!std::hint::black_box(
        wobbegong_carrier_quic::NETWORK_IO_AVAILABLE
    ));
    assert!(!std::hint::black_box(
        wobbegong_carrier_quic::CREDENTIAL_INSTALLATION_AVAILABLE
    ));
    assert!(!std::hint::black_box(
        wobbegong_carrier_quic::PRODUCTION_REMOTE_SEND_ENABLED
    ));
}

#[test]
fn maximum_registered_recovery_chunk_fits_current_path_and_carrier_bounds() {
    let authorization = SigningKey::from_bytes(&[0x11; 32]);
    let olm_signing = SigningKey::from_bytes(&[0x12; 32]);
    let mls_signing = SigningKey::from_bytes(&[0x13; 32]);
    let device_id = DeviceId::from_bytes([0x14; 32]);
    let keys = DevicePublicKeys::from_bytes(
        authorization.verifying_key().to_bytes(),
        [0x15; 32],
        olm_signing.verifying_key().to_bytes(),
        mls_signing.verifying_key().to_bytes(),
        [0x16; 32],
    )
    .expect("distinct valid role keys");
    let mut credential_statement = Vec::new();
    credential_statement.extend_from_slice(b"wobbegong.secure-v1.device-credential\0");
    credential_statement.extend_from_slice(&device_id.to_bytes());
    credential_statement.extend_from_slice(&keys.authorization_ed25519());
    credential_statement.extend_from_slice(&keys.olm_curve25519());
    credential_statement.extend_from_slice(&keys.olm_ed25519());
    credential_statement.extend_from_slice(&keys.mls_ed25519());
    credential_statement.extend_from_slice(&keys.route_prekey_x25519());
    let credential = DeviceCredential::from_signed_parts(
        device_id,
        keys,
        authorization.sign(&credential_statement).to_bytes(),
    )
    .expect("valid pending credential");
    let recipient = [0x21; 32];
    let challenge = [0x22; 32];
    let store = [0x23; 32];
    let statement = recovery_offer_authorization_statement_v1(
        &credential,
        recipient,
        challenge,
        store,
        u64::MAX,
    )
    .expect("bounded offer statement");
    let offer = RecoveryOfferV1::from_signed_parts(
        credential,
        recipient,
        challenge,
        store,
        u64::MAX,
        authorization.sign(&statement).to_bytes(),
    )
    .expect("authenticated offer");
    let canonical_offer = encode_recovery_offer_v1(&offer).expect("canonical offer");
    let header = RecoveryTransferChunkHeaderV1::new(&canonical_offer, 0, 2, 65_536, [0x24; 32])
        .expect("maximum first chunk in a multi-chunk payload");
    let chunk = RecoveryTransferChunkV1::new(
        header,
        [0x25; 32],
        vec![0x26; MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1],
    )
    .expect("maximum ciphertext field");
    let canonical = encode_recovery_transfer_chunk_v1(&canonical_offer, &chunk)
        .expect("maximum canonical schema-21 chunk");

    // The current deterministic schema-21 encoding has eight bytes of room
    // beneath its registered route-inner ceiling. Neither this assertion nor
    // the endpoint helper freezes the evidence-local path payload format.
    assert_eq!(canonical.as_bytes().len(), 65_415);
    assert_eq!(MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1, 65_423);
    let wrapped =
        wobbegong_secure_endpoint::integration_evidence::prepare_path_envelope_for_bounds_evidence(
            canonical.as_bytes(),
        )
        .expect("maximum canonical recovery chunk fits");
    assert_eq!(wrapped.len(), 65_536);

    let registered_ceiling = vec![0x27; MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1];
    let full =
        wobbegong_secure_endpoint::integration_evidence::prepare_path_envelope_for_bounds_evidence(
            &registered_ceiling,
        )
        .expect("registered route-inner ceiling fits exactly");
    assert_eq!(full.len(), 65_536);
    let one_over = vec![0x28; MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1 + 1];
    assert!(
        wobbegong_secure_endpoint::integration_evidence::prepare_path_envelope_for_bounds_evidence(
            &one_over,
        )
        .is_err()
    );
}
