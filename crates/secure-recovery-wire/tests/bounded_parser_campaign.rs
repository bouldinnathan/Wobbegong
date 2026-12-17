//! Reproducible bounded mutation campaigns, not coverage-guided fuzz exhaustion.
//! Public fixture ciphertext is structural; this does not prove HPKE acceptance.

use wobbegong_secure_recovery_wire::device_bound::{
    decode_canonical_recovery_payload_v2, decode_canonical_recovery_transfer_chunk_v2,
};
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, DecodeLimits, decode_canonical_recovery_offer_v1,
    decode_canonical_recovery_selection_v1,
};

fn seeds() -> Vec<Vec<u8>> {
    include_str!("../../../docs/schemas/secure-v1/vectors/device-bound-recovery-positive-v1.txt")
        .lines()
        .filter_map(|line| line.strip_prefix("segments=HEX(")?.strip_suffix(')'))
        .map(|hex| {
            assert!(hex.len() < 131_072);
            assert_eq!(hex.len() % 2, 0);
            hex.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        })
        .collect()
}

fn accepts(kind: usize, bytes: &[u8], offer: &CanonicalRecoveryOfferV1) -> bool {
    let limits = DecodeLimits::default();
    let canonical = match kind {
        0 => decode_canonical_recovery_offer_v1(bytes, limits).map(|v| v.as_bytes().to_vec()),
        1 => decode_canonical_recovery_selection_v1(bytes, limits).map(|v| v.as_bytes().to_vec()),
        2 => decode_canonical_recovery_payload_v2(bytes, offer, limits)
            .map(|v| v.as_bytes().to_vec()),
        3 => decode_canonical_recovery_transfer_chunk_v2(bytes, offer, limits)
            .map(|v| v.as_bytes().to_vec()),
        _ => unreachable!(),
    };
    match canonical {
        Ok(encoded) => {
            // These decoders internally re-encode and enforce canonical equality.
            assert_eq!(encoded, bytes, "accepted representation changed");
            true
        }
        Err(_) => false,
    }
}

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn bounded_recovery_mutations_preserve_canonical_acceptance() {
    let fixtures = seeds();
    assert_eq!(fixtures.len(), 4);
    let offer = decode_canonical_recovery_offer_v1(&fixtures[0], DecodeLimits::default()).unwrap();
    let mut state = 0x5742_4752_4543_5632;
    for (kind, seed) in fixtures.iter().enumerate() {
        assert!(accepts(kind, seed, &offer));
        let mut accepted = 0;
        let mut rejected = 0;
        for case in 0..512 {
            let mut input = seed.clone();
            let position = usize::try_from(next(&mut state) % input.len() as u64).unwrap();
            let byte = next(&mut state).to_le_bytes()[0];
            match case % 4 {
                0 => input[position] ^= 1 << (byte % 8),
                1 => {
                    input.remove(position);
                }
                2 => input.insert(position, byte),
                _ => input[position] = byte,
            }
            if accepts(kind, &input, &offer) {
                accepted += 1;
            } else {
                rejected += 1;
            }
        }
        assert!(rejected > 0);
        println!("recovery-mutation-v1:{kind}:512:{accepted}:{rejected}");
    }
}

#[test]
fn bounded_recovery_truncation_trailing_and_hostile_lengths() {
    let fixtures = seeds();
    assert_eq!(fixtures.len(), 4);
    let offer = decode_canonical_recovery_offer_v1(&fixtures[0], DecodeLimits::default()).unwrap();
    for (kind, seed) in fixtures.iter().enumerate() {
        for end in 0..seed.len() {
            assert!(!accepts(kind, &seed[..end], &offer));
        }
        for suffix in [vec![0], vec![0xff], seed.clone()] {
            let mut input = seed.clone();
            input.extend(suffix);
            assert!(!accepts(kind, &input, &offer));
        }
        // Huge declared lengths must be refused without allocating that length.
        for major in [0x5b, 0x7b, 0x9b, 0xbb] {
            let mut input = vec![major];
            input.extend([0xff; 8]);
            assert!(!accepts(kind, &input, &offer));
        }
        println!("recovery-refusal-v1:{kind}:{}", seed.len() + 7);
    }
}
