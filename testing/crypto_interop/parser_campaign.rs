//! Shared bounded test driver; not an independent codec or coverage-guided fuzzer.

pub fn campaign(label: &str, seed: &[u8], mut decode: impl FnMut(&[u8]) -> Option<Vec<u8>>) {
    assert_eq!(decode(seed).as_deref(), Some(seed));
    let mut state = 0x5742_4750_4152_5345_u64;
    let mut random = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut accepted = 0;
    let mut rejected = 0;
    for case in 0..512 {
        let mut input = seed.to_vec();
        let position = usize::try_from(random() % input.len() as u64).unwrap();
        let byte = random().to_le_bytes()[0];
        match case % 4 {
            0 => input[position] ^= 1 << (byte % 8),
            1 => {
                input.remove(position);
            }
            2 => input.insert(position, byte),
            _ => input[position] = byte,
        }
        match decode(&input) {
            Some(encoded) => {
                assert_eq!(encoded, input);
                accepted += 1;
            }
            None => rejected += 1,
        }
    }
    assert!(rejected > 0);
    for end in 0..seed.len() {
        assert!(decode(&seed[..end]).is_none());
    }
    for suffix in [vec![0], vec![0xff], seed.to_vec()] {
        let mut input = seed.to_vec();
        input.extend(suffix);
        assert!(decode(&input).is_none());
    }
    for major in [0x5b, 0x7b, 0x9b, 0xbb] {
        let mut input = vec![major];
        input.extend([0xff; 8]);
        assert!(decode(&input).is_none());
    }
    println!(
        "parser-campaign-v1:{label}:512:{accepted}:{rejected}:{}",
        seed.len() + 7
    );
}
