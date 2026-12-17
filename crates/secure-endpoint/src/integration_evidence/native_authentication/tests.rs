use super::*;
fn setup() -> (Binding, Request) {
    let mut b = Binding {
        attempt: [1; 16],
        challenge: [2; 32],
        digest: [0; 32],
        start: 1,
        deadline: 1_000_000,
        time_namespace: (9, 10),
    };
    let r = Request {
        scope: [3; 32],
        module: [4; 32],
        helper: [5; 32],
        username: "fixture".to_owned(),
    };
    b.digest = r.digest(&b);
    (b, r)
}
#[test]
fn request_is_exact_bounded_and_secret_is_not_part_of_context_digest() {
    let (b, r) = setup();
    let bytes = r.encode(b"public-fixture-password").unwrap();
    let (parsed, password) = parse_request(&bytes, &b).unwrap();
    assert_eq!(password.as_slice(), b"public-fixture-password");
    assert_eq!(parsed.digest(&b), b.digest);
    let other = r.encode(&[0xff; 511]).unwrap();
    assert_eq!(parse_request(&other, &b).unwrap().0.digest(&b), b.digest);
    for end in 0..bytes.len() {
        assert!(parse_request(&bytes[..end], &b).is_err());
    }
    let mut extra = bytes.to_vec();
    extra.push(0);
    assert!(parse_request(&extra, &b).is_err());
    assert!(parse_request(&vec![0; MAX_REQUEST + 1], &b).is_err());
    for password in [vec![], vec![0], vec![1; 512], b"a\0b".to_vec()] {
        assert!(r.encode(&password).is_err());
    }
}
#[test]
fn immutable_request_identity_policy_scope_clock_and_challenge_are_bound() {
    let (b, r) = setup();
    let bytes = r.encode(b"public").unwrap();
    for field in 0..9 {
        let mut changed = b;
        match field {
            0 => changed.attempt[0] ^= 1,
            1 => changed.challenge[0] ^= 1,
            2 => changed.digest[0] ^= 1,
            3 => changed.start += 1,
            4 => changed.deadline += 1,
            5 => changed.time_namespace.0 += 1,
            6 => changed.time_namespace.1 += 1,
            7 | 8 => {
                let mut changed_bytes = bytes.to_vec();
                changed_bytes[REQUEST.len() + if field == 7 { 32 } else { 64 }] ^= 1;
                assert!(parse_request(&changed_bytes, &b).is_err());
                continue;
            }
            _ => unreachable!(),
        }
        assert!(parse_request(&bytes, &changed).is_err());
    }
    for name in ["", "1user", "user/name", "user.name", "u\nv", "üser"] {
        let r = Request {
            username: name.to_owned(),
            ..setup().1
        };
        assert!(!r.valid());
    }
}
#[test]
fn bootstrap_domains_roles_context_and_lengths_cannot_be_substituted() {
    let (b, _) = setup();
    let identity = channel::LocalTlsIdentityV1::authentication_broker().unwrap();
    let bytes = bootstrap::packet(1, &b, identity.public_identity()).unwrap();
    assert!(bootstrap::parse(&bytes, 1).unwrap().0 == b);
    for role in [0, 2, 3, 255] {
        assert!(bootstrap::parse(&bytes, role).is_err());
    }
    for end in 0..bytes.len() {
        assert!(bootstrap::parse(&bytes[..end], 1).is_err());
    }
    let mut extra = bytes;
    extra.push(0);
    assert!(bootstrap::parse(&extra, 1).is_err());
    for field in 0..5 {
        let mut invalid = b;
        match field {
            0 => invalid.attempt = [0; 16],
            1 => invalid.challenge = [0; 32],
            2 => invalid.digest = [0; 32],
            3 => invalid.deadline = invalid.start,
            _ => invalid.deadline = invalid.start + clock::CEREMONY + 1,
        }
        assert!(!invalid.valid());
        assert!(bootstrap::packet(1, &invalid, identity.public_identity()).is_err());
    }
}
#[test]
fn clock_uses_earlier_deadline_and_refuses_foreign_or_future_namespace_context() {
    use std::time::{Duration, Instant};
    assert!(
        clock::Clock::new(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()).is_err()
    );
    let mut clock = clock::Clock::new(Instant::now() + Duration::from_secs(10)).unwrap();
    let mut b = clock.binding();
    let original = b.deadline;
    b.attempt = [1; 16];
    b.challenge = [2; 32];
    b.digest = [3; 32];
    clock.bind(&b).unwrap();
    clock.ready().unwrap();
    assert_eq!(clock.binding().deadline, original);
    let mut foreign = b;
    foreign.time_namespace.1 += 1;
    assert!(clock.bind(&foreign).is_err());
    let mut future = b;
    future.start = b.deadline - 1;
    assert!(clock.bind(&future).is_err());
    clock.retiring().unwrap();
    assert!(clock.binding().deadline < original);
    clock.bind(&b).unwrap();
    assert!(clock.binding().deadline < original);
}
