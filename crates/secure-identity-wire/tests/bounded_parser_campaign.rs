//! Published public identity seeds; mutations must retain exact canonical form.
use wobbegong_secure_identity::DeviceBoundManifestV1;
use wobbegong_secure_identity_wire::device_bound::{
    DeviceBoundDecodeLimits, decode_canonical_device_transition_v3,
    decode_canonical_identity_history_v2,
};
use wobbegong_secure_identity_wire::{
    DecodeLimits, decode_canonical_device_role_credential_v1,
    decode_canonical_device_transition_v2, decode_canonical_identity_genesis_v1,
    decode_canonical_identity_history_v1,
};
#[path = "../../../testing/crypto_interop/parser_campaign.rs"]
mod driver;

fn records(text: &str) -> Vec<(&str, Vec<u8>)> {
    let mut schema = "";
    let mut result = Vec::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("schema=") {
            schema = value;
        }
        if !matches!(
            schema,
            "device-role-credential-v1"
                | "identity-genesis-v1"
                | "device-transition-v2"
                | "identity-history-v1"
                | "device-transition-v3"
                | "identity-history-v2"
        ) {
            continue;
        }
        if let Some(hex) = line
            .strip_prefix("segments=HEX(")
            .and_then(|s| s.strip_suffix(')'))
        {
            assert!(hex.len() < 300_000 && hex.len() % 2 == 0);
            let bytes = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect();
            result.push((schema, bytes));
        }
    }
    result
}

#[test]
fn bounded_identity_generations_and_predecessors() {
    let old = records(include_str!(
        "../../../docs/schemas/secure-v1/vectors/positive-v1.txt"
    ));
    let strong = records(include_str!(
        "../../../docs/schemas/secure-v1/vectors/device-bound-positive-v1.txt"
    ));
    assert_eq!(old.len(), 4);
    assert_eq!(strong.len(), 5);
    let genesis = decode_canonical_identity_genesis_v1(&old[1].1, DecodeLimits::default()).unwrap();
    for (schema, seed) in &old {
        driver::campaign(schema, seed, |input| match *schema {
            "device-role-credential-v1" => {
                decode_canonical_device_role_credential_v1(input, DecodeLimits::default())
                    .ok()
                    .map(|v| v.as_bytes().to_vec())
            }
            "identity-genesis-v1" => {
                decode_canonical_identity_genesis_v1(input, DecodeLimits::default())
                    .ok()
                    .map(|v| v.as_bytes().to_vec())
            }
            "device-transition-v2" => decode_canonical_device_transition_v2(
                input,
                genesis.manifest(),
                DecodeLimits::default(),
            )
            .ok()
            .map(|v| v.as_bytes().to_vec()),
            "identity-history-v1" => {
                decode_canonical_identity_history_v1(input, DecodeLimits::default())
                    .ok()
                    .map(|v| v.as_bytes().to_vec())
            }
            _ => unreachable!(),
        });
    }
    let mut predecessor = DeviceBoundManifestV1::from_genesis(genesis.manifest()).unwrap();
    for (schema, seed) in &strong {
        driver::campaign(schema, seed, |input| match *schema {
            "identity-history-v2" => {
                decode_canonical_identity_history_v2(input, DeviceBoundDecodeLimits::default())
                    .ok()
                    .map(|v| v.as_bytes().to_vec())
            }
            "device-transition-v3" => decode_canonical_device_transition_v3(
                input,
                &predecessor,
                DeviceBoundDecodeLimits::default(),
            )
            .ok()
            .map(|v| v.as_bytes().to_vec()),
            _ => unreachable!(),
        });
        if *schema == "device-transition-v3" {
            predecessor = decode_canonical_device_transition_v3(
                seed,
                &predecessor,
                DeviceBoundDecodeLimits::default(),
            )
            .unwrap()
            .successor_manifest()
            .clone();
        }
    }
}
