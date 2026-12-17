//! Bounded carrier mutation campaign across all four registered padding classes.
use wobbegong_secure_wire::{
    CarrierEnvelopeV1, DecodeLimits, Lane, WireProfileId, decode_canonical_v1, encode_v1,
};
#[path = "../../../testing/crypto_interop/parser_campaign.rs"]
mod driver;

#[test]
fn bounded_carrier_padding_classes() {
    for (length, class) in [(3, 1024), (1024, 4096), (4096, 16384), (16384, 65536)] {
        let envelope = CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            42,
            [0x11; 32],
            vec![0xaa; length],
        )
        .unwrap();
        let encoded = encode_v1(&envelope).unwrap();
        assert_eq!(encoded.as_bytes().len(), class);
        driver::campaign(&format!("carrier-{class}"), encoded.as_bytes(), |input| {
            let decoded = decode_canonical_v1(input, DecodeLimits::default()).ok()?;
            Some(encode_v1(decoded.envelope()).unwrap().into_bytes())
        });
    }
}
