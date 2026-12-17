//! Legacy recovery parser coverage, not permission for fallback to legacy crypto.
use sha2::{Digest, Sha256};
use wobbegong_secure_recovery_wire::{
    DecodeLimits, decode_canonical_recovery_offer_v1, decode_canonical_recovery_payload_v1,
    decode_canonical_recovery_transfer_chunk_v1,
};
#[path = "../../../testing/crypto_interop/parser_campaign.rs"]
mod driver;
fn vector(name: &str) -> Vec<u8> {
    let source = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    let marker = format!("vector={name}\n");
    let tail = source.split_once(&marker).unwrap().1;
    let line = tail
        .lines()
        .find(|line| line.starts_with("segments="))
        .unwrap();
    let expression = line
        .strip_prefix("segments=")
        .unwrap()
        .strip_suffix(')')
        .unwrap();
    assert!(expression.len() < 131_072);
    let mut result = Vec::new();
    for segment in expression.split("),") {
        if let Some(hex) = segment.strip_prefix("HEX(") {
            assert!(hex.len().is_multiple_of(2));
            result.extend(
                hex.as_bytes().as_chunks::<2>().0.iter().map(|pair| {
                    u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap()
                }),
            );
        } else if let Some(repeat) = segment.strip_prefix("REPEAT(") {
            let (byte, count) = repeat.split_once(',').unwrap();
            assert_eq!(byte.len(), 2);
            let byte = u8::from_str_radix(byte, 16).unwrap();
            let count: usize = count.parse().unwrap();
            assert!(count <= 65_536);
            assert!(result.len() + count <= 65_536);
            result.extend(std::iter::repeat_n(byte, count));
        } else {
            panic!("unsupported fixed vector segment");
        }
        assert!(result.len() <= 65_536);
    }
    result
}
#[test]
fn legacy_recovery_payload_and_chunk_campaigns() {
    let offer = decode_canonical_recovery_offer_v1(
        &vector("RECOVERY-OFFER-POSITIVE-001"),
        DecodeLimits::default(),
    )
    .unwrap();
    for (schema, label, name) in [
        (22, "legacy-payload", "RECOVERY-PAYLOAD-POSITIVE-001"),
        (21, "legacy-chunk", "RECOVERY-TRANSFER-CHUNK-POSITIVE-001"),
    ] {
        let seed = vector(name);
        println!(
            "legacy-seed-v1:{label}:{schema}:{}:{:x}",
            seed.len(),
            Sha256::digest(&seed)
        );
        driver::campaign(label, &seed, |input| {
            if schema == 22 {
                decode_canonical_recovery_payload_v1(input, &offer, DecodeLimits::default())
                    .ok()
                    .map(|v| v.as_bytes().to_vec())
            } else {
                decode_canonical_recovery_transfer_chunk_v1(input, &offer, DecodeLimits::default())
                    .ok()
                    .map(|v| v.as_bytes().to_vec())
            }
        });
    }
}
