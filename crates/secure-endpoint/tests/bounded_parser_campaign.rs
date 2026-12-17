#![cfg(feature = "integration-evidence")]
//! Fixed public endpoint shape campaigns; no cryptographic acceptance inference.
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use wobbegong_secure_endpoint::integration_evidence::{
    DmTextDecodeLimits, MAX_DELETE_OWNED_EVENT_BYTES_V1, MAX_DEVICE_ACK_EVENT_BYTES_V1,
    MAX_OLM_MESSAGE_FRAME_BYTES_V1, MAX_OLM_NATIVE_BYTES_V1, MAX_PATH_HPKE_FRAME_BYTES_V1,
    MAX_PATH_INNER_BYTES_V1, decode_canonical_delete_owned_v1, decode_canonical_device_ack_v1,
    decode_canonical_dm_text_v1, decode_canonical_olm_message_frame_v1,
    decode_canonical_path_hpke_frame_v1, encode_canonical_delete_owned_v1,
    encode_canonical_device_ack_v1, encode_canonical_dm_text_v1, encode_olm_message_frame_v1,
    encode_path_hpke_frame_v1,
};
use wobbegong_secure_endpoint::{
    ConversationId, DeleteOwnedEventV1, DeviceAckEventV1, DmTextEventV1, EventId,
};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
#[path = "../../../testing/crypto_interop/parser_campaign.rs"]
mod driver;

fn fixtures() -> Vec<(u16, String, Vec<u8>)> {
    let identity =
        IdentityRoot::from_bytes(SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes())
            .unwrap();
    let device = DeviceId::from_bytes([7; 32]);
    let mut seeds = Vec::new();
    for (label, body) in [
        ("dm-small", "hi".to_owned()),
        ("dm-ascii-max", "a".repeat(8192)),
        ("dm-utf8-max", "é".repeat(4096)),
    ] {
        let event = DmTextEventV1::from_signed_parts(
            ConversationId::from_bytes([9; 32]),
            EventId::from_bytes([12; 32]),
            identity,
            device,
            1,
            body,
            [0x55; 64],
        )
        .unwrap();
        seeds.push((
            10,
            label.to_owned(),
            encode_canonical_dm_text_v1(&event).as_bytes().to_vec(),
        ));
    }
    let ack = DeviceAckEventV1::from_signed_parts(
        EventId::from_bytes([12; 32]),
        EventId::from_bytes([22; 32]),
        identity,
        device,
        1,
        [0x55; 64],
    )
    .unwrap();
    seeds.push((
        11,
        "ack".to_owned(),
        encode_canonical_device_ack_v1(&ack).as_bytes().to_vec(),
    ));
    let delete = DeleteOwnedEventV1::from_signed_parts(
        EventId::from_bytes([12; 32]),
        EventId::from_bytes([22; 32]),
        identity,
        device,
        1,
        [0x33; 32],
        [0x55; 64],
    )
    .unwrap();
    seeds.push((
        12,
        "delete".to_owned(),
        encode_canonical_delete_owned_v1(&delete)
            .as_bytes()
            .to_vec(),
    ));
    for (label, length) in [("path-min", 17), ("path-max", MAX_PATH_INNER_BYTES_V1 + 16)] {
        seeds.push((
            23,
            label.to_owned(),
            encode_path_hpke_frame_v1([0x11; 32], &vec![0x22; length])
                .unwrap()
                .as_bytes()
                .to_vec(),
        ));
    }
    for (label, kind, length) in [
        ("olm-prekey-min", 0, 1),
        ("olm-normal-max", 1, MAX_OLM_NATIVE_BYTES_V1),
    ] {
        seeds.push((
            24,
            label.to_owned(),
            encode_olm_message_frame_v1(kind, &vec![0x44; length])
                .unwrap()
                .as_bytes()
                .to_vec(),
        ));
    }
    seeds
}

fn canonical(schema: u16, input: &[u8]) -> Option<Vec<u8>> {
    match schema {
        10 => {
            let decoded = decode_canonical_dm_text_v1(input, DmTextDecodeLimits::default()).ok()?;
            Some(
                encode_canonical_dm_text_v1(&decoded.to_event())
                    .as_bytes()
                    .to_vec(),
            )
        }
        11 => {
            let decoded =
                decode_canonical_device_ack_v1(input, MAX_DEVICE_ACK_EVENT_BYTES_V1).ok()?;
            Some(
                encode_canonical_device_ack_v1(&decoded.to_event())
                    .as_bytes()
                    .to_vec(),
            )
        }
        12 => {
            let decoded =
                decode_canonical_delete_owned_v1(input, MAX_DELETE_OWNED_EVENT_BYTES_V1).ok()?;
            Some(
                encode_canonical_delete_owned_v1(&decoded.to_event())
                    .as_bytes()
                    .to_vec(),
            )
        }
        23 => {
            let decoded =
                decode_canonical_path_hpke_frame_v1(input, MAX_PATH_HPKE_FRAME_BYTES_V1).ok()?;
            Some(
                encode_path_hpke_frame_v1(decoded.encapsulated_key(), decoded.ciphertext())
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            )
        }
        24 => {
            let decoded =
                decode_canonical_olm_message_frame_v1(input, MAX_OLM_MESSAGE_FRAME_BYTES_V1)
                    .ok()?;
            Some(
                encode_olm_message_frame_v1(decoded.message_type(), decoded.native_bytes())
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            )
        }
        _ => unreachable!(),
    }
}

#[test]
fn bounded_endpoint_schemas_and_field_limits() {
    let seeds = fixtures();
    assert_eq!(seeds.len(), 9);
    for (schema, label, seed) in seeds {
        println!(
            "endpoint-seed-v1:{label}:{schema}:{}:{:x}",
            seed.len(),
            Sha256::digest(&seed)
        );
        driver::campaign(&label, &seed, |input| canonical(schema, input));
    }
}
