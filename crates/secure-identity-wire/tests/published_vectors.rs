use ed25519_dalek::{Signer, SigningKey};
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys, DeviceTransition, IdentityRoot,
    RecoveryAuthority, TransitionAction, apply_transition,
};
use wobbegong_secure_identity_wire::{
    DecodeLimits, IdentityWireError, IdentityWireErrorCode,
    decode_canonical_device_role_credential_v1, decode_canonical_device_transition_v2,
    decode_canonical_identity_genesis_v1, decode_canonical_identity_history_v1,
    encode_device_role_credential_v1, encode_device_transition_v2, encode_identity_genesis_v1,
    encode_identity_history_v1,
};

const CREDENTIAL_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-credential\0";
const GENESIS_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-genesis\0";
const TRANSITION_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-transition\0";
const MANIFEST_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-manifest\0";

fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    signing(seed).verifying_key().to_bytes()
}

fn append_keys(bytes: &mut Vec<u8>, keys: &DevicePublicKeys) {
    bytes.extend_from_slice(&keys.authorization_ed25519());
    bytes.extend_from_slice(&keys.olm_curve25519());
    bytes.extend_from_slice(&keys.olm_ed25519());
    bytes.extend_from_slice(&keys.mls_ed25519());
    bytes.extend_from_slice(&keys.route_prekey_x25519());
}

fn credential_fields(credential: &DeviceCredential) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&credential.device_id().to_bytes());
    append_keys(&mut bytes, credential.keys());
    bytes
}

fn append_credential_record(bytes: &mut Vec<u8>, credential: &DeviceCredential) {
    bytes.extend_from_slice(&credential_fields(credential));
    bytes.extend_from_slice(&credential.proof_of_possession());
}

fn credential_statement(device_id: DeviceId, keys: &DevicePublicKeys) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(CREDENTIAL_DOMAIN);
    bytes.extend_from_slice(&device_id.to_bytes());
    append_keys(&mut bytes, keys);
    bytes
}

fn credential(device: u8, authorization_seed: u8) -> DeviceCredential {
    let device_id = DeviceId::from_bytes([device; 32]);
    let keys = DevicePublicKeys::from_bytes(
        public(authorization_seed),
        [authorization_seed.wrapping_add(1); 32],
        public(authorization_seed.wrapping_add(2)),
        public(authorization_seed.wrapping_add(3)),
        [authorization_seed.wrapping_add(4); 32],
    )
    .expect("fixture role keys");
    let proof = signing(authorization_seed)
        .sign(&credential_statement(device_id, &keys))
        .to_bytes();
    DeviceCredential::from_signed_parts(device_id, keys, proof).expect("fixture proof")
}

fn genesis_statement(recovery: RecoveryAuthority, first: &DeviceCredential) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(GENESIS_DOMAIN);
    bytes.extend_from_slice(&recovery.to_bytes());
    append_credential_record(&mut bytes, first);
    bytes.push(1);
    bytes
}

fn genesis() -> DeviceManifest {
    let root_signing = signing(1);
    let recovery_signing = signing(2);
    let first = credential(7, 20);
    let root = IdentityRoot::from_bytes(root_signing.verifying_key().to_bytes()).expect("root");
    let recovery = RecoveryAuthority::from_bytes(recovery_signing.verifying_key().to_bytes())
        .expect("recovery");
    let signature = root_signing
        .sign(&genesis_statement(recovery, &first))
        .to_bytes();
    DeviceManifest::from_genesis_parts(root, recovery, first, signature).expect("genesis")
}

fn append_action(bytes: &mut Vec<u8>, action: &TransitionAction) {
    match action {
        TransitionAction::Enroll(credential) => {
            bytes.push(1);
            append_credential_record(bytes, credential);
        }
        TransitionAction::Revoke(device_id) => {
            bytes.push(2);
            bytes.extend_from_slice(&device_id.to_bytes());
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            bytes.push(3);
            bytes.extend_from_slice(&device_id.to_bytes());
            bytes.push(u8::from(*capable));
        }
    }
}

fn transition_statement(transition: &DeviceTransition) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(TRANSITION_DOMAIN);
    bytes.extend_from_slice(&transition.identity_root().to_bytes());
    bytes.extend_from_slice(&transition.generation().to_be_bytes());
    bytes.extend_from_slice(&transition.predecessor().to_bytes());
    bytes.extend_from_slice(&transition.authorizing_device().to_bytes());
    append_action(&mut bytes, transition.action());
    bytes
}

fn transition(manifest: &DeviceManifest, action: TransitionAction) -> DeviceTransition {
    let generation = manifest.generation().checked_add(1).expect("generation");
    let predecessor = manifest.manifest_hash();
    let authorizer = DeviceId::from_bytes([7; 32]);
    let unsigned = DeviceTransition::from_signed_parts(
        manifest.identity_root(),
        generation,
        predecessor,
        authorizer,
        action,
        [0; 64],
    );
    let signature = signing(2).sign(&transition_statement(&unsigned)).to_bytes();
    DeviceTransition::from_signed_parts(
        manifest.identity_root(),
        generation,
        predecessor,
        authorizer,
        unsigned.action().clone(),
        signature,
    )
}

fn manifest_statement(manifest: &DeviceManifest) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MANIFEST_DOMAIN);
    bytes.extend_from_slice(&manifest.generation().to_be_bytes());
    match manifest.predecessor() {
        Some(predecessor) => {
            bytes.push(1);
            bytes.extend_from_slice(&predecessor.to_bytes());
        }
        None => bytes.push(0),
    }
    bytes.extend_from_slice(&manifest.identity_root().to_bytes());
    bytes.extend_from_slice(&manifest.recovery_authority().to_bytes());
    bytes.extend_from_slice(&manifest.genesis_device().to_bytes());
    bytes.extend_from_slice(&manifest.genesis_signature());
    bytes.extend_from_slice(
        &u32::try_from(manifest.devices().len())
            .expect("fixture device count")
            .to_be_bytes(),
    );
    for (device_id, record) in manifest.devices() {
        bytes.extend_from_slice(&device_id.to_bytes());
        append_credential_record(&mut bytes, record.credential());
        bytes.push(u8::from(record.is_recovery_capable()));
        bytes.push(u8::from(record.is_revoked()));
    }
    bytes
}

fn record_field<'a>(source: &'a str, vector: &str, field: &str) -> &'a str {
    let marker = format!("vector={vector}");
    let prefix = format!("{field}=");
    let mut found = false;
    for line in source.lines() {
        if line == marker {
            found = true;
            continue;
        }
        if found {
            if line.is_empty() {
                break;
            }
            if let Some(value) = line.strip_prefix(&prefix) {
                return value;
            }
        }
    }
    panic!("missing published vector field {vector}/{field}");
}

fn decode_hex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0, "hex must contain complete octets");
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let high = hex_nibble(pair[0]);
            let low = hex_nibble(pair[1]);
            (high << 4) | low
        })
        .collect()
}

fn hex_nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => panic!("published vectors use lowercase hexadecimal"),
    }
}

fn split_segments(value: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut depth = 0_u8;
    let mut start = 0;
    for (index, character) in value.char_indices() {
        match character {
            '(' => depth = depth.checked_add(1).expect("bounded segment depth"),
            ')' => depth = depth.checked_sub(1).expect("balanced segment syntax"),
            ',' if depth == 0 => {
                result.push(value[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    assert_eq!(depth, 0, "balanced segment syntax");
    result.push(value[start..].trim());
    result
}

fn expand_segments(value: &str) -> Vec<u8> {
    let mut result = Vec::new();
    for segment in split_segments(value) {
        if let Some(hex) = segment
            .strip_prefix("HEX(")
            .and_then(|value| value.strip_suffix(')'))
        {
            result.extend_from_slice(&decode_hex(hex));
        } else if let Some(repeat) = segment
            .strip_prefix("REPEAT(")
            .and_then(|value| value.strip_suffix(')'))
        {
            let (octet, count) = repeat.split_once(',').expect("repeat shape");
            let octet = decode_hex(octet);
            assert_eq!(octet.len(), 1, "repeat requires one octet");
            let count: usize = count.parse().expect("decimal repeat count");
            assert!(count <= 131_072, "bounded vector expansion");
            result.extend(std::iter::repeat_n(octet[0], count));
        } else {
            panic!("unsupported identity vector segment");
        }
        assert!(result.len() <= 131_072, "bounded vector expansion");
    }
    result
}

fn hex_field(source: &str, vector: &str, field: &str) -> Vec<u8> {
    let value = record_field(source, vector, field);
    let hex = value
        .strip_prefix("HEX(")
        .and_then(|value| value.strip_suffix(')'))
        .expect("published field uses HEX");
    decode_hex(hex)
}

#[allow(clippy::needless_pass_by_value)]
fn error_code<T>(result: Result<T, IdentityWireError>) -> IdentityWireErrorCode {
    match result {
        Ok(_) => panic!("expected bounded identity-wire rejection"),
        Err(error) => error.code(),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn published_identity_vectors_are_exact_and_authenticated() {
    let positive = include_str!("../../../docs/schemas/secure-v1/vectors/positive-v1.txt");
    let negative = include_str!("../../../docs/schemas/secure-v1/vectors/negative-v1.txt");
    let genesis = genesis();
    let first = genesis
        .device(DeviceId::from_bytes([7; 32]))
        .expect("first record")
        .credential()
        .clone();
    let second = credential(8, 30);
    let enroll = transition(&genesis, TransitionAction::Enroll(Box::new(second.clone())));
    let generation_two = apply_transition(&genesis, &enroll).expect("enroll");
    let grant = transition(
        &generation_two,
        TransitionAction::SetRecoveryCapable {
            device_id: second.device_id(),
            capable: true,
        },
    );
    let generation_three = apply_transition(&generation_two, &grant).expect("grant");
    let revoke = transition(
        &generation_three,
        TransitionAction::Revoke(DeviceId::from_bytes([7; 32])),
    );
    let current = apply_transition(&generation_three, &revoke).expect("revoke");
    let transitions = [enroll.clone(), grant, revoke];

    let credential_wire = encode_device_role_credential_v1(&first).expect("credential wire");
    let published_credential = expand_segments(record_field(
        positive,
        "DEVICE-ROLE-CREDENTIAL-POSITIVE-001",
        "segments",
    ));
    assert_eq!(credential_wire.as_bytes(), published_credential);
    assert_eq!(
        credential_statement(first.device_id(), first.keys()),
        hex_field(
            positive,
            "DEVICE-ROLE-CREDENTIAL-POSITIVE-001",
            "signature_preimage",
        )
    );
    let decoded_credential =
        decode_canonical_device_role_credential_v1(&published_credential, DecodeLimits::default())
            .expect("published credential authenticates");
    assert_eq!(decoded_credential.credential(), &first);

    let genesis_wire = encode_identity_genesis_v1(&genesis).expect("genesis wire");
    let published_genesis = expand_segments(record_field(
        positive,
        "IDENTITY-GENESIS-POSITIVE-001",
        "segments",
    ));
    assert_eq!(genesis_wire.as_bytes(), published_genesis);
    assert_eq!(
        genesis_statement(genesis.recovery_authority(), &first),
        hex_field(
            positive,
            "IDENTITY-GENESIS-POSITIVE-001",
            "signature_preimage",
        )
    );
    decode_canonical_identity_genesis_v1(&published_genesis, DecodeLimits::default())
        .expect("published genesis authenticates");

    let transition_wire = encode_device_transition_v2(&genesis, &enroll).expect("transition wire");
    let published_transition = expand_segments(record_field(
        positive,
        "DEVICE-TRANSITION-V2-POSITIVE-001",
        "segments",
    ));
    assert_eq!(transition_wire.as_bytes(), published_transition);
    assert_eq!(
        transition_statement(&enroll),
        hex_field(
            positive,
            "DEVICE-TRANSITION-V2-POSITIVE-001",
            "signature_preimage",
        )
    );
    decode_canonical_device_transition_v2(&published_transition, &genesis, DecodeLimits::default())
        .expect("published transition authenticates and applies");

    let history_wire = encode_identity_history_v1(&genesis, &transitions).expect("history wire");
    let published_history = expand_segments(record_field(
        positive,
        "IDENTITY-HISTORY-POSITIVE-001",
        "segments",
    ));
    assert_eq!(history_wire.as_bytes(), published_history);
    assert_eq!(
        manifest_statement(&current),
        hex_field(
            positive,
            "IDENTITY-HISTORY-POSITIVE-001",
            "manifest_preimage",
        )
    );
    assert_eq!(
        current.manifest_hash().to_bytes().as_slice(),
        hex_field(
            positive,
            "IDENTITY-HISTORY-POSITIVE-001",
            "current_manifest_hash",
        )
    );
    assert_eq!(
        record_field(
            positive,
            "IDENTITY-HISTORY-POSITIVE-001",
            "transition_count",
        ),
        "3"
    );
    assert_eq!(
        record_field(
            positive,
            "IDENTITY-HISTORY-POSITIVE-001",
            "current_generation",
        ),
        "4"
    );
    let decoded_history =
        decode_canonical_identity_history_v1(&published_history, DecodeLimits::default())
            .expect("published history authenticates and replays");
    assert_eq!(decoded_history.current_manifest(), &current);

    let withdrawn_credential = expand_segments(record_field(
        negative,
        "DEVICE-CREDENTIAL-WITHDRAWN-001",
        "segments",
    ));
    assert_eq!(
        error_code(decode_canonical_device_role_credential_v1(
            &withdrawn_credential,
            DecodeLimits::default(),
        )),
        IdentityWireErrorCode::WithdrawnSchema
    );
    let withdrawn_transition = expand_segments(record_field(
        negative,
        "DEVICE-TRANSITION-WITHDRAWN-001",
        "segments",
    ));
    assert_eq!(
        error_code(decode_canonical_device_transition_v2(
            &withdrawn_transition,
            &genesis,
            DecodeLimits::default(),
        )),
        IdentityWireErrorCode::WithdrawnSchema
    );
}
