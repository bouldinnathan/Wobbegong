use ed25519_dalek::{Signer, SigningKey};
use std::fmt::Write;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys,
    DeviceTransition, DeviceTransitionV3, IdentityRoot, RecoveryAuthority, TransitionAction,
    apply_device_transition_v3, device_transition_author_signing_bytes_v3,
    device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::*;
use wobbegong_secure_identity_wire::{
    DecodeLimits, IdentityWireErrorCode, MAX_IDENTITY_HISTORY_BYTES_V1,
    decode_canonical_device_transition_v2, decode_canonical_identity_history_v1,
    encode_device_transition_v2, encode_identity_history_v1,
};

// This deliberately small CBOR editor reads only our bounded valid fixtures.
// It is independent of the production decoder and lets each hostile mutation
// preserve all unrelated fields, including the original cryptographic proofs.
#[derive(Clone)]
enum Value {
    Unsigned(u64),
    Bytes(Vec<u8>),
    Array(Vec<Self>),
    Map(Vec<(u64, Self)>),
}

impl Value {
    fn fixture(bytes: &[u8]) -> Self {
        let mut remaining = bytes;
        let value = Self::read_fixture(&mut remaining, 1);
        assert_eq!(remaining.len(), 0);
        assert_eq!(value.encoded(), bytes);
        value
    }

    fn read_fixture(input: &mut &[u8], depth: usize) -> Self {
        assert!(depth <= 6, "only small known fixtures may be edited");
        let first = input[0];
        *input = &input[1..];
        let length = match first & 31 {
            value @ 0..=23 => u64::from(value),
            width @ 24..=27 => {
                let width = 1 << (width - 24);
                let (bytes, rest) = input.split_at(width);
                *input = rest;
                bytes
                    .iter()
                    .fold(0, |value, byte| (value << 8) | u64::from(*byte))
            }
            _ => panic!("fixture must use definite canonical values"),
        };
        match first >> 5 {
            0 => Self::Unsigned(length),
            2 => {
                let (bytes, rest) = input.split_at(usize::try_from(length).unwrap());
                *input = rest;
                Self::Bytes(bytes.to_vec())
            }
            4 => {
                assert!(length <= 4);
                Self::Array(
                    (0..length)
                        .map(|_| Self::read_fixture(input, depth + 1))
                        .collect(),
                )
            }
            5 => {
                assert!(length <= 10);
                Self::Map(
                    (0..length)
                        .map(|_| {
                            let Self::Unsigned(key) = Self::read_fixture(input, depth + 1) else {
                                panic!("fixture map keys must be unsigned");
                            };
                            (key, Self::read_fixture(input, depth + 1))
                        })
                        .collect(),
                )
            }
            _ => panic!("unsupported fixture major type"),
        }
    }

    fn at(&mut self, path: &[usize]) -> &mut Self {
        let Some((&first, rest)) = path.split_first() else {
            return self;
        };
        match self {
            Self::Map(entries) => entries
                .iter_mut()
                .find(|(key, _)| *key == u64::try_from(first).unwrap())
                .unwrap()
                .1
                .at(rest),
            Self::Array(entries) => entries[first].at(rest),
            _ => panic!("fixture path must name a map or array"),
        }
    }

    fn encoded(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.append(&mut bytes);
        bytes
    }

    fn append(&self, output: &mut Vec<u8>) {
        fn head(output: &mut Vec<u8>, major: u8, value: u64) {
            let bytes = value.to_be_bytes();
            match value {
                0..=23 => output.push((major << 5) | u8::try_from(value).unwrap()),
                24..=255 => output.extend_from_slice(&[(major << 5) | 0x18, bytes[7]]),
                256..=65_535 => {
                    output.push((major << 5) | 0x19);
                    output.extend_from_slice(&bytes[6..]);
                }
                65_536..=4_294_967_295 => {
                    output.push((major << 5) | 0x1a);
                    output.extend_from_slice(&bytes[4..]);
                }
                _ => {
                    output.push((major << 5) | 0x1b);
                    output.extend_from_slice(&bytes);
                }
            }
        }
        match self {
            Self::Unsigned(value) => head(output, 0, *value),
            Self::Bytes(bytes) => {
                head(output, 2, bytes.len().try_into().unwrap());
                output.extend_from_slice(bytes);
            }
            Self::Array(entries) => {
                head(output, 4, entries.len().try_into().unwrap());
                for entry in entries {
                    entry.append(output);
                }
            }
            Self::Map(entries) => {
                head(output, 5, entries.len().try_into().unwrap());
                for (key, value) in entries {
                    head(output, 0, *key);
                    value.append(output);
                }
            }
        }
    }

    fn item_count(&self) -> usize {
        1 + match self {
            Self::Unsigned(_) | Self::Bytes(_) => 0,
            Self::Array(entries) => entries.iter().map(Self::item_count).sum(),
            Self::Map(entries) => entries
                .iter()
                .map(|(_, value)| 1 + value.item_count())
                .sum(),
        }
    }
}

struct Fixture {
    genesis: DeviceBoundManifestV1,
    transitions: Vec<DeviceTransitionV3>,
    history: Value,
    enrollment: Value,
}

impl Fixture {
    fn new() -> Self {
        let (genesis, recovery) = genesis();
        let first = signing(20);
        let author_id = DeviceId::from_bytes([7; 32]);
        let enroll = transition(
            &genesis,
            TransitionAction::Enroll(Box::new(credential(8, 30))),
            author_id,
            &first,
            &recovery,
        );
        let enrolled = apply_device_transition_v3(&genesis, &enroll).unwrap();
        let grant = transition(
            &enrolled,
            TransitionAction::SetRecoveryCapable {
                device_id: DeviceId::from_bytes([8; 32]),
                capable: true,
            },
            author_id,
            &first,
            &recovery,
        );
        let granted = apply_device_transition_v3(&enrolled, &grant).unwrap();
        let revoke = transition(
            &granted,
            TransitionAction::Revoke(author_id),
            DeviceId::from_bytes([8; 32]),
            &signing(30),
            &recovery,
        );
        let transitions = vec![enroll, grant, revoke];
        let history = Value::fixture(
            encode_identity_history_v2(&genesis, &transitions)
                .unwrap()
                .as_bytes(),
        );
        let enrollment = Value::fixture(
            encode_device_transition_v3(&genesis, &transitions[0])
                .unwrap()
                .as_bytes(),
        );
        Self {
            genesis,
            transitions,
            history,
            enrollment,
        }
    }
}

fn history_refused(
    value: &Value,
    limits: DeviceBoundDecodeLimits,
    expected: IdentityWireErrorCode,
) {
    assert_eq!(
        decode_canonical_identity_history_v2(&value.encoded(), limits)
            .unwrap_err()
            .code(),
        expected
    );
}

fn transition_refused(
    value: &Value,
    predecessor: &DeviceBoundManifestV1,
    expected: IdentityWireErrorCode,
) {
    let before = predecessor.clone();
    assert_eq!(
        decode_canonical_device_transition_v3(
            &value.encoded(),
            predecessor,
            DeviceBoundDecodeLimits::default()
        )
        .unwrap_err()
        .code(),
        expected
    );
    assert_eq!(predecessor, &before);
}

fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn credential(device: u8, seed: u8) -> DeviceCredential {
    let id = DeviceId::from_bytes([device; 32]);
    let keys = DevicePublicKeys::from_bytes(
        signing(seed).verifying_key().to_bytes(),
        [seed + 1; 32],
        signing(seed + 2).verifying_key().to_bytes(),
        signing(seed + 3).verifying_key().to_bytes(),
        [seed + 4; 32],
    )
    .unwrap();
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&id.to_bytes());
    for key in [
        keys.authorization_ed25519(),
        keys.olm_curve25519(),
        keys.olm_ed25519(),
        keys.mls_ed25519(),
        keys.route_prekey_x25519(),
    ] {
        statement.extend_from_slice(&key);
    }
    DeviceCredential::from_signed_parts(id, keys, signing(seed).sign(&statement).to_bytes())
        .unwrap()
}
fn genesis() -> (DeviceBoundManifestV1, SigningKey) {
    let root = signing(1);
    let recovery = signing(2);
    let first = credential(7, 20);
    let mut statement = b"wobbegong.secure-v1.identity-genesis\0".to_vec();
    statement.extend_from_slice(&recovery.verifying_key().to_bytes());
    statement.extend_from_slice(&first.device_id().to_bytes());
    for key in [
        first.keys().authorization_ed25519(),
        first.keys().olm_curve25519(),
        first.keys().olm_ed25519(),
        first.keys().mls_ed25519(),
        first.keys().route_prekey_x25519(),
    ] {
        statement.extend_from_slice(&key);
    }
    statement.extend_from_slice(&first.proof_of_possession());
    statement.push(1);
    let manifest = DeviceManifest::from_genesis_parts(
        IdentityRoot::from_bytes(root.verifying_key().to_bytes()).unwrap(),
        RecoveryAuthority::from_bytes(recovery.verifying_key().to_bytes()).unwrap(),
        first,
        root.sign(&statement).to_bytes(),
    )
    .unwrap();
    (
        DeviceBoundManifestV1::from_genesis(&manifest).unwrap(),
        recovery,
    )
}
fn transition(
    predecessor: &DeviceBoundManifestV1,
    action: TransitionAction,
    author_id: DeviceId,
    author: &SigningKey,
    recovery: &SigningKey,
) -> DeviceTransitionV3 {
    let bare = predecessor.manifest();
    let draft = DeviceTransitionV3::from_signed_parts(
        bare.identity_root(),
        bare.generation() + 1,
        bare.manifest_hash(),
        author_id,
        action,
        [0; 64],
        [0; 64],
    );
    let recovery_sig = recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&draft))
        .to_bytes();
    let signed = DeviceTransitionV3::from_signed_parts(
        draft.identity_root(),
        draft.generation(),
        draft.predecessor(),
        draft.authorizing_device(),
        draft.action().clone(),
        recovery_sig,
        [0; 64],
    );
    let author_sig = author
        .sign(&device_transition_author_signing_bytes_v3(&signed))
        .to_bytes();
    DeviceTransitionV3::from_signed_parts(
        signed.identity_root(),
        signed.generation(),
        signed.predecessor(),
        signed.authorizing_device(),
        signed.action().clone(),
        recovery_sig,
        author_sig,
    )
}

#[test]
fn signed_enroll_grant_revoke_history_roundtrips() {
    let (genesis, recovery) = genesis();
    let first = signing(20);
    let second = signing(30);
    let enroll = transition(
        &genesis,
        TransitionAction::Enroll(Box::new(credential(8, 30))),
        DeviceId::from_bytes([7; 32]),
        &first,
        &recovery,
    );
    let after_enroll = apply_device_transition_v3(&genesis, &enroll).unwrap();
    let grant = transition(
        &after_enroll,
        TransitionAction::SetRecoveryCapable {
            device_id: DeviceId::from_bytes([8; 32]),
            capable: true,
        },
        DeviceId::from_bytes([7; 32]),
        &first,
        &recovery,
    );
    let after_grant = apply_device_transition_v3(&after_enroll, &grant).unwrap();
    let revoke = transition(
        &after_grant,
        TransitionAction::Revoke(DeviceId::from_bytes([7; 32])),
        DeviceId::from_bytes([8; 32]),
        &second,
        &recovery,
    );
    let history = encode_identity_history_v2(&genesis, &[enroll, grant, revoke]).unwrap();
    let decoded = decode_canonical_identity_history_v2(
        history.as_bytes(),
        DeviceBoundDecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(decoded.as_bytes(), history.as_bytes());
    assert_eq!(decoded.current_manifest().manifest().generation(), 4);
}
#[test]
fn transition_truncation_and_proof_corruption_refuse() {
    let (genesis, recovery) = genesis();
    let t = transition(
        &genesis,
        TransitionAction::Enroll(Box::new(credential(8, 30))),
        DeviceId::from_bytes([7; 32]),
        &signing(20),
        &recovery,
    );
    let encoded = encode_device_transition_v3(&genesis, &t).unwrap();
    for end in 0..encoded.as_bytes().len() {
        assert!(
            decode_canonical_device_transition_v3(
                &encoded.as_bytes()[..end],
                &genesis,
                DeviceBoundDecodeLimits::default()
            )
            .is_err()
        );
    }
    let mut changed = encoded.as_bytes().to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert!(
        decode_canonical_device_transition_v3(
            &changed,
            &genesis,
            DeviceBoundDecodeLimits::default()
        )
        .is_err()
    );
}
#[test]
fn bounds_are_separate_and_genesis_is_required() {
    assert_eq!(
        DeviceBoundDecodeLimits::new(0, 5, 16_384, 255)
            .unwrap_err()
            .code(),
        IdentityWireErrorCode::InvalidLimits
    );
    assert!(DeviceBoundDecodeLimits::new(MAX_IDENTITY_HISTORY_BYTES_V2, 5, 16_384, 255).is_ok());
    let (genesis, recovery) = genesis();
    let t = transition(
        &genesis,
        TransitionAction::Enroll(Box::new(credential(8, 30))),
        DeviceId::from_bytes([7; 32]),
        &signing(20),
        &recovery,
    );
    assert!(encode_identity_history_v2(&genesis, &[t]).is_ok());
}

#[test]
fn every_history_prefix_is_rejected_without_partial_acceptance() {
    let fixture = Fixture::new();
    for bytes in [
        encode_identity_history_v2(&fixture.genesis, &[])
            .unwrap()
            .into_bytes(),
        fixture.history.encoded(),
    ] {
        assert!(
            decode_canonical_identity_history_v2(&bytes, DeviceBoundDecodeLimits::default())
                .is_ok()
        );
        for end in 0..bytes.len() {
            let error = decode_canonical_identity_history_v2(
                &bytes[..end],
                DeviceBoundDecodeLimits::default(),
            )
            .unwrap_err()
            .code();
            assert_eq!(
                error,
                if end == 0 {
                    IdentityWireErrorCode::ObjectLimit
                } else {
                    IdentityWireErrorCode::Truncated
                },
                "history prefix {end}"
            );
        }
    }
}

#[test]
fn top_and_nested_schema_and_profile_are_not_interchangeable() {
    let fixture = Fixture::new();
    for path in [vec![], vec![2], vec![2, 5], vec![3, 0], vec![3, 0, 7, 1]] {
        for (key, value, expected) in [
            (0, 24, IdentityWireErrorCode::UnsupportedSchema),
            (1, 5, IdentityWireErrorCode::UnsupportedProfile),
        ] {
            let mut changed = fixture.history.clone();
            *changed.at(&path).at(&[key]) = Value::Unsigned(value);
            history_refused(&changed, DeviceBoundDecodeLimits::default(), expected);
        }
    }
    for path in [vec![], vec![7, 1]] {
        for (key, value, expected) in [
            (0, 24, IdentityWireErrorCode::UnsupportedSchema),
            (1, 5, IdentityWireErrorCode::UnsupportedProfile),
        ] {
            let mut changed = fixture.enrollment.clone();
            *changed.at(&path).at(&[key]) = Value::Unsigned(value);
            transition_refused(&changed, &fixture.genesis, expected);
        }
    }
    // Neither profile 4 in a strong object nor profile 6 in its explicitly
    // legacy-profile genesis/credential can silently select another decoder.
    for (path, profile) in [
        (vec![], 4),
        (vec![3, 0], 4),
        (vec![2], 6),
        (vec![2, 5], 6),
        (vec![3, 0, 7, 1], 6),
    ] {
        let mut changed = fixture.history.clone();
        *changed.at(&path).at(&[1]) = Value::Unsigned(profile);
        history_refused(
            &changed,
            DeviceBoundDecodeLimits::default(),
            IdentityWireErrorCode::UnsupportedProfile,
        );
    }
}

fn corrupt_map(value: &mut Value, mutation: usize) -> IdentityWireErrorCode {
    let Value::Map(entries) = value else {
        panic!("expected map fixture");
    };
    match mutation {
        0 => {
            entries[1].0 = entries[0].0;
            IdentityWireErrorCode::UnexpectedKey
        }
        1 => {
            entries.pop().unwrap();
            IdentityWireErrorCode::InvalidMap
        }
        2 => {
            entries.push((entries.last().unwrap().0 + 1, Value::Unsigned(0)));
            IdentityWireErrorCode::InvalidMap
        }
        3 => {
            entries.swap(0, 1);
            IdentityWireErrorCode::UnexpectedKey
        }
        4 => {
            entries.last_mut().unwrap().0 += 1;
            IdentityWireErrorCode::UnexpectedKey
        }
        _ => panic!("unknown mutation"),
    }
}

#[test]
fn every_history_map_rejects_duplicate_missing_extra_reordered_and_unknown_keys() {
    let fixture = Fixture::new();
    for path in [
        vec![],
        vec![2],
        vec![2, 5],
        vec![3, 0],
        vec![3, 0, 7],
        vec![3, 0, 7, 1],
    ] {
        for mutation in 0..5 {
            let mut changed = fixture.history.clone();
            let expected = corrupt_map(changed.at(&path), mutation);
            history_refused(&changed, DeviceBoundDecodeLimits::default(), expected);
        }
    }
}

#[test]
fn standalone_transition_maps_reject_key_shape_ambiguity() {
    let fixture = Fixture::new();
    for path in [vec![], vec![7], vec![7, 1]] {
        for mutation in 0..5 {
            let mut changed = fixture.enrollment.clone();
            let expected = corrupt_map(changed.at(&path), mutation);
            transition_refused(&changed, &fixture.genesis, expected);
        }
    }
}

#[test]
fn alternate_map_headers_and_trailing_bytes_are_rejected() {
    let fixture = Fixture::new();
    for (history, value) in [(true, &fixture.history), (false, &fixture.enrollment)] {
        let original = value.encoded();
        for (prefix, expected) in [
            (
                vec![0xb8, original[0] & 31],
                IdentityWireErrorCode::NonCanonical,
            ),
            (vec![0xbf], IdentityWireErrorCode::NonCanonical),
        ] {
            let mut changed = prefix;
            changed.extend_from_slice(&original[1..]);
            let error = if history {
                decode_canonical_identity_history_v2(&changed, DeviceBoundDecodeLimits::default())
                    .unwrap_err()
                    .code()
            } else {
                decode_canonical_device_transition_v3(
                    &changed,
                    &fixture.genesis,
                    DeviceBoundDecodeLimits::default(),
                )
                .unwrap_err()
                .code()
            };
            assert_eq!(error, expected);
        }
        let mut changed = original;
        changed.push(0);
        let error = if history {
            decode_canonical_identity_history_v2(&changed, DeviceBoundDecodeLimits::default())
                .unwrap_err()
                .code()
        } else {
            decode_canonical_device_transition_v3(
                &changed,
                &fixture.genesis,
                DeviceBoundDecodeLimits::default(),
            )
            .unwrap_err()
            .code()
        };
        assert_eq!(error, IdentityWireErrorCode::TrailingBytes);
    }
}

#[test]
fn fixed_byte_lengths_are_exact_at_every_cryptographic_layer() {
    let fixture = Fixture::new();
    for (path, length) in [
        (vec![5], 32),
        (vec![2, 2], 32),
        (vec![2, 3], 32),
        (vec![2, 6], 64),
        (vec![2, 5, 2], 32),
        (vec![2, 5, 3], 32),
        (vec![2, 5, 8], 64),
        (vec![3, 0, 2], 32),
        (vec![3, 0, 4], 32),
        (vec![3, 0, 6], 32),
        (vec![3, 0, 8], 64),
        (vec![3, 0, 9], 64),
        (vec![3, 0, 7, 1, 2], 32),
        (vec![3, 0, 7, 1, 8], 64),
    ] {
        for (size, expected) in [
            (length - 1, IdentityWireErrorCode::NonCanonical),
            (length + 1, IdentityWireErrorCode::FieldLimit),
        ] {
            let mut changed = fixture.history.clone();
            *changed.at(&path) = Value::Bytes(vec![0x61; size]);
            history_refused(&changed, DeviceBoundDecodeLimits::default(), expected);
        }
    }
    for key in [2, 4, 6, 8, 9] {
        let length = if key >= 8 { 64 } else { 32 };
        for (size, expected) in [
            (length - 1, IdentityWireErrorCode::NonCanonical),
            (length + 1, IdentityWireErrorCode::FieldLimit),
        ] {
            let mut changed = fixture.enrollment.clone();
            *changed.at(&[key]) = Value::Bytes(vec![0x61; size]);
            transition_refused(&changed, &fixture.genesis, expected);
        }
    }
}

#[test]
fn invalid_limits_cannot_raise_either_generation_of_hard_bounds() {
    assert_eq!(MAX_IDENTITY_HISTORY_BYTES_V1, 131_072);
    assert_eq!(MAX_IDENTITY_HISTORY_BYTES_V2, 147_456);
    assert_eq!(MAX_DEVICE_TRANSITION_BYTES_V3, 552);
    assert_eq!(MAX_IDENTITY_HISTORY_TRANSITIONS_V2, 255);
    for (bytes, depth, items, transitions) in [
        (0, 5, 16_384, 255),
        (147_457, 5, 16_384, 255),
        (147_456, 0, 16_384, 255),
        (147_456, 6, 16_384, 255),
        (147_456, 5, 0, 255),
        (147_456, 5, 16_385, 255),
        (147_456, 5, 16_384, 256),
    ] {
        assert_eq!(
            DeviceBoundDecodeLimits::new(bytes, depth, items, transitions)
                .unwrap_err()
                .code(),
            IdentityWireErrorCode::InvalidLimits
        );
    }
    assert_eq!(
        DeviceBoundDecodeLimits::new(147_456, 5, 16_384, 255).unwrap(),
        DeviceBoundDecodeLimits::default()
    );
    for bytes in [131_073, 147_456] {
        assert_eq!(
            DecodeLimits::new(bytes, 5, 16_384, 255).unwrap_err().code(),
            IdentityWireErrorCode::InvalidLimits
        );
    }
    let (genesis, _) = genesis();
    let legacy = encode_identity_history_v1(genesis.manifest(), &[]).unwrap();
    assert!(
        decode_canonical_identity_history_v1(legacy.as_bytes(), DecodeLimits::default()).is_ok()
    );
    assert_eq!(
        decode_canonical_identity_history_v1(&vec![0; 131_073], DecodeLimits::default())
            .unwrap_err()
            .code(),
        IdentityWireErrorCode::ObjectLimit
    );
    assert_eq!(
        decode_canonical_identity_history_v2(&vec![0; 147_457], DeviceBoundDecodeLimits::default())
            .unwrap_err()
            .code(),
        IdentityWireErrorCode::ObjectLimit
    );
    assert_eq!(
        decode_canonical_device_transition_v3(
            &vec![0; 553],
            &genesis,
            DeviceBoundDecodeLimits::default()
        )
        .unwrap_err()
        .code(),
        IdentityWireErrorCode::ObjectLimit
    );
}

#[test]
fn exact_caller_bytes_depth_items_and_transition_counts_are_enforced() {
    let fixture = Fixture::new();
    let bytes = fixture.history.encoded();
    let items = fixture.history.item_count();
    let exact = DeviceBoundDecodeLimits::new(bytes.len(), 5, items, 3).unwrap();
    assert!(decode_canonical_identity_history_v2(&bytes, exact).is_ok());
    for (limits, expected) in [
        (
            DeviceBoundDecodeLimits::new(bytes.len() - 1, 5, items, 3).unwrap(),
            IdentityWireErrorCode::ObjectLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(bytes.len(), 4, items, 3).unwrap(),
            IdentityWireErrorCode::DepthLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(bytes.len(), 5, items - 1, 3).unwrap(),
            IdentityWireErrorCode::ItemLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(bytes.len(), 5, items, 2).unwrap(),
            IdentityWireErrorCode::TransitionLimit,
        ),
    ] {
        history_refused(&fixture.history, limits, expected);
    }
    let bytes = fixture.enrollment.encoded();
    let items = fixture.enrollment.item_count();
    assert!(
        decode_canonical_device_transition_v3(
            &bytes,
            &fixture.genesis,
            DeviceBoundDecodeLimits::new(bytes.len(), 3, items, 0).unwrap()
        )
        .is_ok()
    );
    for (limits, expected) in [
        (
            DeviceBoundDecodeLimits::new(bytes.len() - 1, 3, items, 0).unwrap(),
            IdentityWireErrorCode::ObjectLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(bytes.len(), 2, items, 0).unwrap(),
            IdentityWireErrorCode::DepthLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(bytes.len(), 3, items - 1, 0).unwrap(),
            IdentityWireErrorCode::ItemLimit,
        ),
    ] {
        assert_eq!(
            decode_canonical_device_transition_v3(&bytes, &fixture.genesis, limits)
                .unwrap_err()
                .code(),
            expected
        );
    }
    let genesis_only = encode_identity_history_v2(&fixture.genesis, &[]).unwrap();
    assert!(
        decode_canonical_identity_history_v2(
            genesis_only.as_bytes(),
            DeviceBoundDecodeLimits::new(147_456, 5, 16_384, 0).unwrap()
        )
        .is_ok()
    );
    history_refused(
        &fixture.history,
        DeviceBoundDecodeLimits::new(147_456, 5, 16_384, 0).unwrap(),
        IdentityWireErrorCode::TransitionLimit,
    );
}

#[test]
fn structural_limits_precede_even_a_corrupted_genesis_proof() {
    let fixture = Fixture::new();
    let mut corrupt = fixture.history.clone();
    *corrupt.at(&[2, 6]) = Value::Bytes(vec![0x61; 64]);
    history_refused(
        &corrupt,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::IdentityRejected,
    );
    for (limits, expected) in [
        (
            DeviceBoundDecodeLimits::new(corrupt.encoded().len() - 1, 5, 16_384, 255).unwrap(),
            IdentityWireErrorCode::ObjectLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(147_456, 4, 16_384, 255).unwrap(),
            IdentityWireErrorCode::DepthLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(147_456, 5, corrupt.item_count() - 1, 255).unwrap(),
            IdentityWireErrorCode::ItemLimit,
        ),
        (
            DeviceBoundDecodeLimits::new(147_456, 5, 16_384, 2).unwrap(),
            IdentityWireErrorCode::TransitionLimit,
        ),
    ] {
        history_refused(&corrupt, limits, expected);
    }
    let mut too_many = corrupt.clone();
    *too_many.at(&[3]) = Value::Array(vec![Value::Unsigned(0); 256]);
    history_refused(
        &too_many,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::TransitionLimit,
    );
    let mut too_deep = corrupt.clone();
    *too_deep.at(&[5]) = (0..5).fold(Value::Unsigned(0), |value, _| Value::Array(vec![value]));
    history_refused(
        &too_deep,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::DepthLimit,
    );
    let mut too_many_items = corrupt;
    *too_many_items.at(&[5]) = Value::Array(vec![Value::Unsigned(0); 16_384]);
    history_refused(
        &too_many_items,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::ItemLimit,
    );
    assert_eq!(
        encode_identity_history_v2(&fixture.genesis, &vec![fixture.transitions[0].clone(); 256])
            .unwrap_err()
            .code(),
        IdentityWireErrorCode::TransitionLimit
    );
}

#[test]
fn new_history_byte_band_and_255_count_reach_proof_verification_without_widening_legacy() {
    let fixture = Fixture::new();
    let mut large = fixture.history.clone();
    *large.at(&[2, 6]) = Value::Bytes(vec![0x61; 64]);
    *large.at(&[3]) = Value::Array(vec![fixture.enrollment.clone(); 255]);
    let bytes = large.encoded();
    assert!(bytes.len() > 131_072 && bytes.len() <= 147_456);
    assert!(large.item_count() <= 16_384);
    // The repeated enrollment chain is deliberately not a valid history.
    // Exact IdentityRejected establishes that structural admission reached the
    // earlier corrupt genesis proof; this is not successful chain acceptance.
    history_refused(
        &large,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::IdentityRejected,
    );
    assert_eq!(
        decode_canonical_identity_history_v1(&bytes, DecodeLimits::default())
            .unwrap_err()
            .code(),
        IdentityWireErrorCode::ObjectLimit
    );
    history_refused(
        &large,
        DeviceBoundDecodeLimits::new(131_072, 5, 16_384, 255).unwrap(),
        IdentityWireErrorCode::ObjectLimit,
    );
    history_refused(
        &large,
        DeviceBoundDecodeLimits::new(147_456, 5, 16_384, 254).unwrap(),
        IdentityWireErrorCode::TransitionLimit,
    );
    *large.at(&[3]) = Value::Array(vec![fixture.enrollment.clone(); 256]);
    assert!(large.encoded().len() <= 147_456);
    history_refused(
        &large,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::TransitionLimit,
    );
}

#[test]
fn strong_non_genesis_states_cannot_be_encoded_as_history_starts() {
    let fixture = Fixture::new();
    let successor = apply_device_transition_v3(&fixture.genesis, &fixture.transitions[0]).unwrap();
    let before = successor.clone();
    for transitions in [&[][..], &fixture.transitions[1..]] {
        assert_eq!(
            encode_identity_history_v2(&successor, transitions)
                .unwrap_err()
                .code(),
            IdentityWireErrorCode::IdentityRejected
        );
        assert_eq!(successor, before);
    }
    assert!(encode_identity_history_v2(&fixture.genesis, &fixture.transitions).is_ok());
}

#[test]
fn stale_reordered_and_forked_transition_contexts_do_not_replay() {
    let fixture = Fixture::new();
    let enrolled = apply_device_transition_v3(&fixture.genesis, &fixture.transitions[0]).unwrap();
    transition_refused(
        &fixture.enrollment,
        &enrolled,
        IdentityWireErrorCode::GenerationMismatch,
    );
    for (key, value, expected) in [
        (
            3,
            Value::Unsigned(0),
            IdentityWireErrorCode::GenerationMismatch,
        ),
        (
            3,
            Value::Unsigned(2),
            IdentityWireErrorCode::GenerationMismatch,
        ),
        (
            5,
            Value::Unsigned(1),
            IdentityWireErrorCode::IdentityRejected,
        ),
        (
            5,
            Value::Unsigned(3),
            IdentityWireErrorCode::IdentityRejected,
        ),
        (
            4,
            Value::Bytes(vec![0x61; 32]),
            IdentityWireErrorCode::IdentityRejected,
        ),
    ] {
        let mut changed = fixture.enrollment.clone();
        *changed.at(&[key]) = value;
        transition_refused(&changed, &fixture.genesis, expected);
    }
    let (_, recovery) = genesis();
    let fork = transition(
        &fixture.genesis,
        TransitionAction::Enroll(Box::new(credential(9, 40))),
        DeviceId::from_bytes([7; 32]),
        &signing(20),
        &recovery,
    );
    let forked = apply_device_transition_v3(&fixture.genesis, &fork).unwrap();
    let grant = encode_device_transition_v3(&enrolled, &fixture.transitions[1]).unwrap();
    transition_refused(
        &Value::fixture(grant.as_bytes()),
        &forked,
        IdentityWireErrorCode::IdentityRejected,
    );
    for mutation in 0..3 {
        let mut changed = fixture.history.clone();
        let Value::Array(transitions) = changed.at(&[3]) else {
            panic!("transition array");
        };
        match mutation {
            0 => transitions.swap(0, 1),
            1 => transitions[1] = transitions[0].clone(),
            2 => {
                transitions[0] = Value::fixture(
                    encode_device_transition_v3(&fixture.genesis, &fork)
                        .unwrap()
                        .as_bytes(),
                );
            }
            _ => unreachable!(),
        }
        history_refused(
            &changed,
            DeviceBoundDecodeLimits::default(),
            if mutation == 2 {
                IdentityWireErrorCode::IdentityRejected
            } else {
                IdentityWireErrorCode::GenerationMismatch
            },
        );
    }
}

#[test]
fn either_proof_corruption_swapping_and_cross_action_substitution_are_rejected() {
    let fixture = Fixture::new();
    let mut original = fixture.enrollment.clone();
    let recovery = original.at(&[8]).clone();
    let author = original.at(&[9]).clone();
    let mut history = fixture.history.clone();
    let other_recovery = history.at(&[3, 1, 8]).clone();
    let other_author = history.at(&[3, 1, 9]).clone();
    for (key, replacement) in [
        (8, Value::Bytes(vec![0; 64])),
        (9, Value::Bytes(vec![0; 64])),
        (8, author.clone()),
        (9, recovery.clone()),
        (8, other_recovery),
        (9, other_author),
    ] {
        let mut changed = fixture.enrollment.clone();
        *changed.at(&[key]) = replacement.clone();
        transition_refused(
            &changed,
            &fixture.genesis,
            IdentityWireErrorCode::IdentityRejected,
        );
        let mut changed = fixture.history.clone();
        *changed.at(&[3, 0, key]) = replacement;
        history_refused(
            &changed,
            DeviceBoundDecodeLimits::default(),
            IdentityWireErrorCode::IdentityRejected,
        );
    }
    let mut swapped = fixture.enrollment.clone();
    *swapped.at(&[8]) = author;
    *swapped.at(&[9]) = recovery;
    transition_refused(
        &swapped,
        &fixture.genesis,
        IdentityWireErrorCode::IdentityRejected,
    );
}

#[test]
fn declared_tip_generation_and_hash_must_equal_complete_replay() {
    let fixture = Fixture::new();
    for (key, replacement, expected) in [
        (
            4,
            Value::Unsigned(1),
            IdentityWireErrorCode::HistoryMismatch,
        ),
        (
            4,
            Value::Unsigned(5),
            IdentityWireErrorCode::HistoryMismatch,
        ),
        (
            5,
            Value::Bytes(vec![0x61; 32]),
            IdentityWireErrorCode::HistoryMismatch,
        ),
        (
            5,
            Value::Bytes(vec![0; 32]),
            IdentityWireErrorCode::ZeroValue,
        ),
    ] {
        let mut changed = fixture.history.clone();
        *changed.at(&[key]) = replacement;
        history_refused(&changed, DeviceBoundDecodeLimits::default(), expected);
    }
}

#[test]
fn authentic_legacy_schema_17_cannot_be_imported_or_mixed_into_strong_history() {
    let fixture = Fixture::new();
    let original = &fixture.transitions[0];
    let new_statement = device_transition_recovery_signing_bytes_v3(original);
    let mut old_statement = b"wobbegong.secure-v1.device-transition\0".to_vec();
    old_statement.extend_from_slice(
        &new_statement[b"wobbegong.secure-v1.device-transition-v3.recovery\0".len() + 4..],
    );
    let legacy = DeviceTransition::from_signed_parts(
        original.identity_root(),
        original.generation(),
        original.predecessor(),
        original.authorizing_device(),
        original.action().clone(),
        signing(2).sign(&old_statement).to_bytes(),
    );
    let encoded = encode_device_transition_v2(fixture.genesis.manifest(), &legacy).unwrap();
    // This is genuinely authenticated legacy input, not merely relabeled or
    // signature-corrupted new bytes whose refusal could hide an import path.
    assert!(
        decode_canonical_device_transition_v2(
            encoded.as_bytes(),
            fixture.genesis.manifest(),
            DecodeLimits::default()
        )
        .is_ok()
    );
    let legacy_history = encode_identity_history_v1(fixture.genesis.manifest(), &[legacy]).unwrap();
    assert!(
        decode_canonical_identity_history_v1(legacy_history.as_bytes(), DecodeLimits::default())
            .is_ok()
    );
    assert_eq!(
        decode_canonical_identity_history_v2(
            legacy_history.as_bytes(),
            DeviceBoundDecodeLimits::default()
        )
        .unwrap_err()
        .code(),
        IdentityWireErrorCode::UnsupportedSchema
    );
    let legacy_value = Value::fixture(encoded.as_bytes());
    transition_refused(
        &legacy_value,
        &fixture.genesis,
        IdentityWireErrorCode::InvalidMap,
    );
    let mut mixed = fixture.history.clone();
    *mixed.at(&[3, 0]) = legacy_value;
    history_refused(
        &mixed,
        DeviceBoundDecodeLimits::default(),
        IdentityWireErrorCode::InvalidMap,
    );
    assert_eq!(
        decode_canonical_identity_history_v1(&fixture.history.encoded(), DecodeLimits::default())
            .unwrap_err()
            .code(),
        IdentityWireErrorCode::UnsupportedSchema
    );
}

fn published_hex(text: &str, name: &str, field: &str) -> Vec<u8> {
    let record_line = format!("vector={name}");
    let records: Vec<_> = text
        .split("\n\n")
        .filter(|record| record.lines().any(|line| line == record_line))
        .collect();
    assert_eq!(records.len(), 1, "fixed vector name must be unique: {name}");
    let prefix = format!("{field}=");
    let values: Vec<_> = records[0]
        .lines()
        .filter_map(|line| line.strip_prefix(&prefix))
        .collect();
    assert_eq!(
        values.len(),
        1,
        "fixed vector field must be unique: {name}/{field}"
    );
    let hex = values[0]
        .strip_prefix("HEX(")
        .unwrap()
        .strip_suffix(')')
        .unwrap();
    assert!(!hex.is_empty() && hex.len().is_multiple_of(2));
    assert!(
        hex.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn published_vectors_are_exact_authenticated_objects_and_signing_preimages() {
    let text = include_str!("../../../docs/schemas/secure-v1/vectors/device-bound-positive-v1.txt");
    let fixture = Fixture::new();
    let genesis_bytes = published_hex(text, "DB-HISTORY-GENESIS-001", "segments");
    let full_bytes = published_hex(text, "DB-HISTORY-FULL-001", "segments");
    assert_eq!(
        genesis_bytes,
        encode_identity_history_v2(&fixture.genesis, &[])
            .unwrap()
            .as_bytes()
    );
    assert_eq!(full_bytes, fixture.history.encoded());
    for bytes in [&genesis_bytes, &full_bytes] {
        assert_eq!(
            decode_canonical_identity_history_v2(bytes, DeviceBoundDecodeLimits::default())
                .unwrap()
                .as_bytes(),
            bytes
        );
    }
    let mut current = fixture.genesis.clone();
    for (name, transition) in ["DB-ENROLL-001", "DB-GRANT-001", "DB-REVOKE-001"]
        .into_iter()
        .zip(&fixture.transitions)
    {
        let bytes = published_hex(text, name, "segments");
        assert_eq!(
            bytes,
            encode_device_transition_v3(&current, transition)
                .unwrap()
                .as_bytes()
        );
        let decoded = decode_canonical_device_transition_v3(
            &bytes,
            &current,
            DeviceBoundDecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(decoded.transition(), transition);
        current = decoded.successor_manifest().clone();
    }
    assert_eq!(
        published_hex(text, "DB-ENROLL-001", "recovery_preimage"),
        device_transition_recovery_signing_bytes_v3(&fixture.transitions[0])
    );
    assert_eq!(
        published_hex(text, "DB-ENROLL-001", "author_preimage"),
        device_transition_author_signing_bytes_v3(&fixture.transitions[0])
    );
}

fn hexadecimal(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

#[test]
#[ignore = "explicit public vector emission"]
fn emit_device_bound_vectors() {
    let (genesis, recovery) = genesis();
    let first = signing(20);
    let second = signing(30);
    let enroll = transition(
        &genesis,
        TransitionAction::Enroll(Box::new(credential(8, 30))),
        DeviceId::from_bytes([7; 32]),
        &first,
        &recovery,
    );
    let after_enroll = apply_device_transition_v3(&genesis, &enroll).unwrap();
    let grant = transition(
        &after_enroll,
        TransitionAction::SetRecoveryCapable {
            device_id: DeviceId::from_bytes([8; 32]),
            capable: true,
        },
        DeviceId::from_bytes([7; 32]),
        &first,
        &recovery,
    );
    let after_grant = apply_device_transition_v3(&after_enroll, &grant).unwrap();
    let revoke = transition(
        &after_grant,
        TransitionAction::Revoke(DeviceId::from_bytes([7; 32])),
        DeviceId::from_bytes([8; 32]),
        &second,
        &recovery,
    );
    for (name, bytes) in [
        (
            "enrollment-recovery-preimage",
            device_transition_recovery_signing_bytes_v3(&enroll),
        ),
        (
            "enrollment-author-preimage",
            device_transition_author_signing_bytes_v3(&enroll),
        ),
    ] {
        println!("{name}={}", hexadecimal(&bytes));
    }
    for (name, bytes) in [
        (
            "history-genesis",
            encode_identity_history_v2(&genesis, &[])
                .unwrap()
                .into_bytes(),
        ),
        (
            "transition-enroll",
            encode_device_transition_v3(&genesis, &enroll)
                .unwrap()
                .into_bytes(),
        ),
        (
            "transition-grant",
            encode_device_transition_v3(&after_enroll, &grant)
                .unwrap()
                .into_bytes(),
        ),
        (
            "transition-revoke",
            encode_device_transition_v3(&after_grant, &revoke)
                .unwrap()
                .into_bytes(),
        ),
        (
            "history-full",
            encode_identity_history_v2(&genesis, &[enroll, grant, revoke])
                .unwrap()
                .into_bytes(),
        ),
    ] {
        println!("{name}={}", hexadecimal(&bytes));
    }
}
