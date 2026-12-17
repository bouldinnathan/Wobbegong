//! Private wire parser campaigns, without expanding any production API.
use super::{file_wire as file, route_bundle_wire as route};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::{DeviceId, IdentityRoot, ManifestHash};
use wobbegong_secure_wire::{CarrierEnvelopeV1, Lane, WireProfileId, encode_v1};
#[path = "../../../../testing/crypto_interop/parser_campaign.rs"]
mod driver;
fn announce(schema: u16, label: &str, seed: &[u8]) {
    println!(
        "private-seed-v1:{label}:{schema}:{}:{:x}",
        seed.len(),
        Sha256::digest(seed)
    );
}
#[test]
fn file_payload_campaign() {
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
        let bundle = file::encode_canonical_physical_file_bundle_v1(
            [0x22; 16],
            42,
            &vec![envelope.as_bytes(); count],
            [0x33; 32],
            [0x44; 32],
        )
        .unwrap();
        let operations: Vec<_> = (1..=count)
            .map(|n| [u8::try_from(n).unwrap(); 32])
            .collect();
        let seed = file::encode_payload(bundle.as_bytes(), &operations).unwrap();
        let label = format!("file-payload-{count}");
        announce(31, &label, &seed);
        driver::campaign(&label, &seed, |input| {
            let d = file::decode_payload(input).ok()?;
            Some(
                file::encode_payload(d.bundle.as_bytes(), &d.operations)
                    .unwrap()
                    .to_vec(),
            )
        });
    }
}
#[test]
fn route_outer_campaign() {
    let header = route::Header {
        recipient_key: [0x11; 32],
        epoch: 1,
        direction: crate::RouteDirection::Outbound,
        expiry: crate::ExpiryBucket::new(42).unwrap(),
    };
    for length in [49, 8192] {
        let seed = route::encode_outer(&header, &vec![0x22; length]);
        let label = format!("route-outer-{length}");
        announce(9, &label, &seed);
        driver::campaign(&label, &seed, |input| {
            let d = route::decode_outer(input, route::MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1).ok()?;
            Some(route::encode_outer(&d.header, d.combined))
        });
    }
}
#[test]
fn route_payload_campaign() {
    let root =
        IdentityRoot::from_bytes(SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes())
            .unwrap();
    let issuer = route::Binding {
        root,
        device: DeviceId::from_bytes([7; 32]),
        generation: 1,
        manifest: ManifestHash::from_bytes([8; 32]),
    };
    let recipient = route::Binding {
        root,
        device: DeviceId::from_bytes([9; 32]),
        generation: 2,
        manifest: ManifestHash::from_bytes([10; 32]),
    };
    let prekey = super::OlmOneTimePrekeyBundleV1::from_signed_parts(
        root,
        DeviceId::from_bytes([9; 32]),
        2,
        ManifestHash::from_bytes([10; 32]),
        [11; 32],
        [12; 32],
        crate::ExpiryBucket::new(99).unwrap(),
        [13; 64],
    )
    .unwrap();
    let prekey = super::encode_canonical_olm_one_time_prekey_v1(&prekey).unwrap();
    for (label, bytes) in [
        ("route-payload-empty", &[][..]),
        ("route-payload-prekey", prekey.as_bytes()),
    ] {
        let fields = route::payload_fields(
            issuer,
            recipient,
            crate::OpaqueRouteHandle::from_bytes([0x33; 32]),
            bytes,
        );
        let seed = route::encode_payload(&fields, [0x44; 64]);
        announce(32, label, &seed);
        driver::campaign(label, &seed, |input| {
            let d = route::decode_payload(input).ok()?;
            let fields = route::payload_fields(d.issuer, d.recipient, d.handle, d.prekey);
            Some(route::encode_payload(&fields, d.signature).to_vec())
        });
    }
}
