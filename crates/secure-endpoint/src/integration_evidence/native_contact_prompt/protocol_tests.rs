use super::*;
use crate::integration_evidence::native_contact_prompt::{bootstrap, channel::LocalTlsIdentityV1};

fn configuration() -> Configuration {
    let root = IdentityRoot::from_bytes(
        ed25519_dalek::SigningKey::from_bytes(&[2; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap();
    Configuration {
        scope: [3; 32],
        local: ed25519_dalek::SigningKey::from_bytes(&[1; 32])
            .verifying_key()
            .to_bytes(),
        root: root.to_bytes(),
        code: root.safety_code().to_bytes(),
        invite: [4; 32],
        history: [5; 32],
        previous: Some([6; 32]),
        direction: 0,
    }
}
fn bound(c: &Configuration) -> Binding {
    let mut b = Binding {
        attempt: [7; 16],
        challenge: [8; 32],
        digest: [0; 32],
        start: 1,
        deadline: 90_000_000_000,
        time_namespace: (9, 10),
    };
    b.digest = c.digest(&b).unwrap();
    b
}

#[test]
fn exact_configuration_round_trips_both_directions_and_prior_presence() {
    for direction in [0, 1] {
        for previous in [None, Some([6; 32])] {
            let mut c = configuration();
            c.direction = direction;
            c.previous = previous;
            let b = bound(&c);
            let bytes = c.encode().unwrap();
            assert!(bytes.len() <= CONFIGURE_LIMIT);
            let parsed = Configuration::parse(&bytes, &b).unwrap();
            assert!(parsed == c);
            assert_eq!(parsed.view().safety_code(), &c.code);
            assert_eq!(parsed.view().is_history_update(), previous.is_some());
            assert_eq!(
                format!("{:?}", parsed.view()),
                "NativeContactPromptViewV1([redacted])"
            );
        }
    }
}

#[test]
fn every_configuration_byte_truncation_extension_and_alternate_encoding_refuses() {
    let c = configuration();
    let b = bound(&c);
    let bytes = c.encode().unwrap();
    for i in 0..bytes.len() {
        let mut changed = bytes.to_vec();
        changed[i] ^= 1;
        assert!(Configuration::parse(&changed, &b).is_err());
        assert!(Configuration::parse(&bytes[..i], &b).is_err());
    }
    let mut extended = bytes.to_vec();
    extended.push(0);
    assert!(Configuration::parse(&extended, &b).is_err());
    let mut nonminimal = vec![0x98, 9];
    nonminimal.extend_from_slice(&bytes[1..]);
    assert!(Configuration::parse(&nonminimal, &b).is_err());
    assert!(Configuration::parse(&vec![0; CONFIGURE_LIMIT + 1], &b).is_err());
    let mut indefinite = bytes.to_vec();
    indefinite[0] = 0x9f;
    indefinite.push(0xff);
    assert!(Configuration::parse(&indefinite, &b).is_err());
}

#[test]
fn configuration_binds_every_original_clock_namespace_nonce_and_scope_field() {
    let c = configuration();
    let b = bound(&c);
    let bytes = c.encode().unwrap();
    for field in 0..7 {
        let mut changed = b;
        match field {
            0 => changed.attempt[0] ^= 1,
            1 => changed.challenge[0] ^= 1,
            2 => changed.digest[0] ^= 1,
            3 => changed.start += 1,
            4 => changed.deadline -= 1,
            5 => changed.time_namespace.0 += 1,
            _ => changed.time_namespace.1 += 1,
        }
        assert!(Configuration::parse(&bytes, &changed).is_err());
    }
}

#[test]
fn even_rebound_invalid_self_code_direction_and_zero_scope_refuse() {
    for field in 0..7 {
        let mut c = configuration();
        match field {
            0 => c.local = c.root,
            1 => c.code[0] ^= 1,
            2 => c.scope = [0; 32],
            3 => c.invite = [0; 32],
            4 => c.history = [0; 32],
            5 => c.previous = Some([0; 32]),
            _ => c.direction = 2,
        }
        assert!(c.encode().is_err());
    }
}

#[test]
fn controls_are_canonical_context_bound_and_never_reflect_as_another_phase() {
    let c = configuration();
    let binding = bound(&c);
    for kind in [READY, MATCHED, RETIRE] {
        let bytes = control(kind, &binding).unwrap();
        assert!(bytes.len() <= 160);
        check_control(&bytes, kind, &binding).unwrap();
        for i in 0..bytes.len() {
            let mut changed = bytes.to_vec();
            changed[i] ^= 1;
            assert!(check_control(&changed, kind, &binding).is_err());
            assert!(check_control(&bytes[..i], kind, &binding).is_err());
        }
        for other in [READY, MATCHED, RETIRE] {
            if other != kind {
                assert!(check_control(&bytes, other, &binding).is_err());
            }
        }
        let mut other = binding;
        other.challenge[0] ^= 1;
        assert!(check_control(&bytes, kind, &other).is_err());
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(check_control(&trailing, kind, &binding).is_err());
    }
    assert!(control(0, &binding).is_err());
    assert!(control(4, &binding).is_err());
}

#[test]
fn public_bootstrap_has_exact_roles_canonical_shape_and_bounded_certificates() {
    let c = configuration();
    let binding = bound(&c);
    let identity = LocalTlsIdentityV1::contact_confirmation_core().unwrap();
    for role in [1, 2] {
        let bytes = bootstrap::packet(role, &binding, identity.public_identity()).unwrap();
        let (parsed, certs) = bootstrap::parse(&bytes, role).unwrap();
        assert!(parsed == binding);
        assert_eq!(certs.root_der(), identity.public_identity().root_der());
        assert_eq!(certs.leaf_der(), identity.public_identity().leaf_der());
        assert!(bootstrap::parse(&bytes, 3 - role).is_err());
        for cut in 0..bytes.len() {
            assert!(bootstrap::parse(&bytes[..cut], role).is_err());
        }
        let mut nonminimal = vec![0x98, 5];
        nonminimal.extend_from_slice(&bytes[1..]);
        assert!(bootstrap::parse(&nonminimal, role).is_err());
        let mut extended = bytes;
        extended.push(0);
        assert!(bootstrap::parse(&extended, role).is_err());
    }
    assert!(bootstrap::packet(0, &binding, identity.public_identity()).is_err());
    assert!(bootstrap::parse(&vec![0; 9 * 1024 + 1], 1).is_err());
}

#[test]
fn binding_refuses_empty_context_reversed_or_oversized_clocks_and_namespace_loss() {
    let c = configuration();
    let b = bound(&c);
    for field in 0..6 {
        let mut value = b;
        match field {
            0 => value.attempt = [0; 16],
            1 => value.challenge = [0; 32],
            2 => value.digest = [0; 32],
            3 => value.deadline = value.start,
            4 => value.deadline = value.start + super::super::clock::CEREMONY + 1,
            _ => value.time_namespace.1 = 0,
        }
        assert!(!value.valid());
        let mut bytes = Vec::new();
        value.encode(&mut bytes);
        assert!(Binding::parse(&mut Decoder::new(&bytes)).is_err());
    }
}
