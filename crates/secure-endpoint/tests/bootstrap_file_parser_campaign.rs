#![cfg(feature = "integration-evidence")]
//! Public shape fixtures, not signature, file-MAC, or ciphertext authentication.
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use wobbegong_secure_endpoint::ExpiryBucket;
use wobbegong_secure_endpoint::integration_evidence::{
    MAX_CONTACT_INVITE_BYTES_V1, MAX_FILE_ENVELOPES_V1, MAX_FILE_PACKAGE_BYTES_V1,
    MAX_OLM_ONE_TIME_PREKEY_BYTES_V1, OlmOneTimePrekeyBundleV1, decode_canonical_contact_invite_v1,
    decode_canonical_encrypted_file_package_v1, decode_canonical_olm_one_time_prekey_v1,
    decode_canonical_physical_file_bundle_v1, encode_canonical_contact_invite_v1,
    encode_canonical_olm_one_time_prekey_v1, encode_canonical_physical_file_bundle_v1,
    encode_encrypted_file_package_v1,
};
use wobbegong_secure_identity::{
    DeviceId, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, ManifestHash,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, Lane, WireProfileId, encode_v1};
#[path = "../../../testing/crypto_interop/parser_campaign.rs"]
mod driver;

fn fixtures() -> Vec<(u16, String, Vec<u8>)> {
    let root =
        IdentityRoot::from_bytes(SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes())
            .unwrap();
    let mut seeds = Vec::new();
    for (label, direction) in [
        ("invite-offer", InviteDirectionV1::Offer),
        ("invite-response", InviteDirectionV1::Response),
    ] {
        let invite =
            ExpiringContactInviteV1::from_signed_parts(root, [7; 32], 99, direction, [8; 64])
                .unwrap();
        seeds.push((
            6,
            label.to_owned(),
            encode_canonical_contact_invite_v1(&invite)
                .as_bytes()
                .to_vec(),
        ));
    }
    let bundle = OlmOneTimePrekeyBundleV1::from_signed_parts(
        root,
        DeviceId::from_bytes([9; 32]),
        3,
        ManifestHash::from_bytes([10; 32]),
        [11; 32],
        [12; 32],
        ExpiryBucket::new(99).unwrap(),
        [13; 64],
    )
    .unwrap();
    seeds.push((
        29,
        "prekey".to_owned(),
        encode_canonical_olm_one_time_prekey_v1(&bundle)
            .unwrap()
            .as_bytes()
            .to_vec(),
    ));
    let envelope = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            42,
            [0x11; 32],
            vec![0xaa; 3],
        )
        .unwrap(),
    )
    .unwrap();
    for count in [1, 2] {
        seeds.push((
            14,
            format!("physical-{count}"),
            encode_canonical_physical_file_bundle_v1(
                [0x22; 16],
                42,
                &vec![envelope.as_bytes(); count],
                [0x33; 32],
                [0x44; 32],
            )
            .unwrap()
            .as_bytes()
            .to_vec(),
        ));
    }
    for length in [17, 4096] {
        seeds.push((
            30,
            format!("encrypted-{length}"),
            encode_encrypted_file_package_v1([0x22; 16], 42, [0x33; 32], &vec![0x44; length])
                .unwrap()
                .as_bytes()
                .to_vec(),
        ));
    }
    seeds
}
fn canonical(schema: u16, input: &[u8]) -> Option<Vec<u8>> {
    match schema {
        6 => {
            let d = decode_canonical_contact_invite_v1(input, MAX_CONTACT_INVITE_BYTES_V1).ok()?;
            Some(
                encode_canonical_contact_invite_v1(&d.to_invite())
                    .as_bytes()
                    .to_vec(),
            )
        }
        29 => {
            let d =
                decode_canonical_olm_one_time_prekey_v1(input, MAX_OLM_ONE_TIME_PREKEY_BYTES_V1)
                    .ok()?;
            Some(
                encode_canonical_olm_one_time_prekey_v1(&d.to_bundle())
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            )
        }
        14 => {
            let d = decode_canonical_physical_file_bundle_v1(
                input,
                MAX_FILE_PACKAGE_BYTES_V1,
                MAX_FILE_ENVELOPES_V1,
            )
            .ok()?;
            Some(
                encode_canonical_physical_file_bundle_v1(
                    d.bundle_handle(),
                    d.expiry_bucket(),
                    d.envelopes(),
                    d.manifest_digest(),
                    d.manifest_authenticator(),
                )
                .unwrap()
                .as_bytes()
                .to_vec(),
            )
        }
        30 => {
            let d = decode_canonical_encrypted_file_package_v1(input, MAX_FILE_PACKAGE_BYTES_V1)
                .ok()?;
            Some(
                encode_encrypted_file_package_v1(
                    d.bundle_handle(),
                    d.expiry_bucket(),
                    d.encapsulated_key(),
                    d.ciphertext(),
                )
                .unwrap()
                .as_bytes()
                .to_vec(),
            )
        }
        _ => unreachable!(),
    }
}
#[test]
fn bounded_bootstrap_and_file_schemas() {
    let seeds = fixtures();
    assert_eq!(seeds.len(), 7);
    for (schema, label, seed) in seeds {
        println!(
            "bootstrap-file-seed-v1:{label}:{schema}:{}:{:x}",
            seed.len(),
            Sha256::digest(&seed)
        );
        driver::campaign(&label, &seed, |input| canonical(schema, input));
    }
}
