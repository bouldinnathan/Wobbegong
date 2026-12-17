//! Public synthetic-key checks of the explicit device-bound history boundary.
//! These fixtures are not a production signing or authorization interface.

use ed25519_dalek::{Signer, SigningKey};
use std::collections::BTreeSet;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys,
    DeviceTransition, DeviceTransitionV3, IdentityError, IdentityRoot, ManifestHash,
    RecoveryAuthority, TransitionAction, apply_device_transition_v3, apply_transition,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
};

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn device(value: u8) -> DeviceId {
    DeviceId::from_bytes([value; 32])
}

fn credential(value: u8, seed: u8) -> DeviceCredential {
    let keys = DevicePublicKeys::from_bytes(
        public(seed),
        [seed + 1; 32],
        public(seed + 2),
        public(seed + 3),
        [seed + 4; 32],
    )
    .unwrap();
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&device(value).to_bytes());
    append_keys(&mut statement, &keys);
    let proof = key(seed).sign(&statement).to_bytes();
    DeviceCredential::from_signed_parts(device(value), keys, proof).unwrap()
}

fn capacity_credential(value: u8) -> DeviceCredential {
    // Independent device/role seed coordinates avoid exhausting the small
    // repeated-octet fixture's overlapping seed windows at 64 devices.
    let seed = |role| {
        let mut bytes = [0x6d; 32];
        bytes[0] = value;
        bytes[1] = role;
        bytes
    };
    let authorization = SigningKey::from_bytes(&seed(0));
    let keys = DevicePublicKeys::from_bytes(
        authorization.verifying_key().to_bytes(),
        seed(1),
        SigningKey::from_bytes(&seed(2)).verifying_key().to_bytes(),
        SigningKey::from_bytes(&seed(3)).verifying_key().to_bytes(),
        seed(4),
    )
    .unwrap();
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&device(value).to_bytes());
    append_keys(&mut statement, &keys);
    DeviceCredential::from_signed_parts(
        device(value),
        keys,
        authorization.sign(&statement).to_bytes(),
    )
    .unwrap()
}

fn append_keys(bytes: &mut Vec<u8>, keys: &DevicePublicKeys) {
    bytes.extend_from_slice(&keys.authorization_ed25519());
    bytes.extend_from_slice(&keys.olm_curve25519());
    bytes.extend_from_slice(&keys.olm_ed25519());
    bytes.extend_from_slice(&keys.mls_ed25519());
    bytes.extend_from_slice(&keys.route_prekey_x25519());
}

fn append_credential(bytes: &mut Vec<u8>, credential: &DeviceCredential) {
    bytes.extend_from_slice(&credential.device_id().to_bytes());
    append_keys(bytes, credential.keys());
    bytes.extend_from_slice(&credential.proof_of_possession());
}

fn append_action(bytes: &mut Vec<u8>, action: &TransitionAction) {
    match action {
        TransitionAction::Enroll(credential) => {
            bytes.push(1);
            append_credential(bytes, credential);
        }
        TransitionAction::Revoke(target) => {
            bytes.push(2);
            bytes.extend_from_slice(&target.to_bytes());
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            bytes.push(3);
            bytes.extend_from_slice(&device_id.to_bytes());
            bytes.push(u8::from(*capable));
        }
    }
}

fn genesis(value: u8) -> DeviceManifest {
    let first = credential(value, 20);
    let recovery = RecoveryAuthority::from_bytes(public(2)).unwrap();
    let mut statement = b"wobbegong.secure-v1.identity-genesis\0".to_vec();
    statement.extend_from_slice(&recovery.to_bytes());
    append_credential(&mut statement, &first);
    statement.push(1);
    DeviceManifest::from_genesis_parts(
        IdentityRoot::from_bytes(public(1)).unwrap(),
        recovery,
        first,
        key(1).sign(&statement).to_bytes(),
    )
    .unwrap()
}

fn initial() -> DeviceBoundManifestV1 {
    DeviceBoundManifestV1::from_genesis(&genesis(7)).unwrap()
}

#[derive(Clone)]
struct Parts {
    root: IdentityRoot,
    generation: u64,
    predecessor: ManifestHash,
    author: DeviceId,
    action: TransitionAction,
    recovery_signature: [u8; 64],
    author_signature: [u8; 64],
}

impl Parts {
    fn next(current: &DeviceBoundManifestV1, author: u8, action: TransitionAction) -> Self {
        Self {
            root: current.manifest().identity_root(),
            generation: current.manifest().generation() + 1,
            predecessor: current.manifest().manifest_hash(),
            author: device(author),
            action,
            recovery_signature: [0; 64],
            author_signature: [0; 64],
        }
    }

    fn transition(&self) -> DeviceTransitionV3 {
        DeviceTransitionV3::from_signed_parts(
            self.root,
            self.generation,
            self.predecessor,
            self.author,
            self.action.clone(),
            self.recovery_signature,
            self.author_signature,
        )
    }

    fn sign(mut self, recovery_seed: u8, author_seed: u8) -> Self {
        self.recovery_signature = key(recovery_seed)
            .sign(&device_transition_recovery_signing_bytes_v3(
                &self.transition(),
            ))
            .to_bytes();
        self.author_signature = key(author_seed)
            .sign(&device_transition_author_signing_bytes_v3(
                &self.transition(),
            ))
            .to_bytes();
        self
    }
}

fn capable(target: u8, value: bool) -> TransitionAction {
    TransitionAction::SetRecoveryCapable {
        device_id: device(target),
        capable: value,
    }
}

fn enroll(target: u8, seed: u8) -> TransitionAction {
    TransitionAction::Enroll(Box::new(credential(target, seed)))
}

fn advance(
    current: &DeviceBoundManifestV1,
    author: u8,
    action: TransitionAction,
    author_seed: u8,
) -> DeviceBoundManifestV1 {
    let before = current.manifest().clone();
    let transition = Parts::next(current, author, action)
        .sign(2, author_seed)
        .transition();
    let next = apply_device_transition_v3(current, &transition).unwrap();
    assert_eq!(current.manifest(), &before);
    assert_eq!(next.manifest().generation(), before.generation() + 1);
    assert_eq!(next.manifest().predecessor(), Some(before.manifest_hash()));
    next
}

fn two_holders() -> DeviceBoundManifestV1 {
    let enrolled = advance(&initial(), 7, enroll(8, 30), 20);
    assert!(
        !enrolled
            .manifest()
            .device(device(8))
            .unwrap()
            .is_recovery_capable()
    );
    advance(&enrolled, 7, capable(8, true), 20)
}

fn refused(current: &DeviceBoundManifestV1, parts: &Parts, expected: IdentityError) {
    let before = current.manifest().clone();
    assert_eq!(
        apply_device_transition_v3(current, &parts.transition()).unwrap_err(),
        expected
    );
    assert_eq!(current.manifest(), &before);
}

#[test]
fn genesis_and_legitimate_enroll_grant_demote_revoke_preserve_exact_predecessors() {
    let current = initial();
    assert_eq!(current.manifest(), &genesis(7));
    let current = advance(&current, 7, enroll(8, 30), 20);
    let current = advance(&current, 7, capable(8, true), 20);
    let current = advance(&current, 8, capable(7, false), 30);
    assert!(
        !current
            .manifest()
            .device(device(7))
            .unwrap()
            .is_recovery_capable()
    );
    let current = advance(&current, 8, TransitionAction::Revoke(device(7)), 30);
    assert!(current.manifest().device(device(7)).unwrap().is_revoked());
    let current = advance(&current, 8, enroll(9, 40), 30);
    assert_eq!(current.manifest().generation(), 6);
    assert!(
        current
            .manifest()
            .device(device(8))
            .unwrap()
            .is_recovery_capable()
    );
    assert!(current.manifest().device(device(9)).is_some());
}

#[test]
fn demoted_and_revoked_former_holders_cannot_claim_the_surviving_author() {
    for revoke in [false, true] {
        let action = if revoke {
            TransitionAction::Revoke(device(7))
        } else {
            capable(7, false)
        };
        let current = advance(&two_holders(), 8, action, 30);
        let proposal = if revoke {
            enroll(9, 40)
        } else {
            capable(7, true)
        };
        refused(
            &current,
            &Parts::next(&current, 7, proposal.clone()).sign(2, 20),
            IdentityError::UnauthorizedRecoveryDevice,
        );
        refused(
            &current,
            &Parts::next(&current, 8, proposal.clone()).sign(2, 20),
            IdentityError::InvalidDeviceAuthorizationSignature,
        );
        refused(
            &current,
            &Parts::next(&current, 8, proposal.clone()).sign(99, 30),
            IdentityError::InvalidRecoverySignature,
        );
        // Identical context/action is accepted with both actual fixture authorities.
        advance(&current, 8, proposal, 30);
    }
}

#[test]
fn pending_unknown_and_last_recovery_devices_are_not_signing_permits() {
    let current = advance(&initial(), 7, enroll(8, 30), 20);
    for (author, seed) in [(8, 30), (9, 40)] {
        refused(
            &current,
            &Parts::next(&current, author, capable(8, true)).sign(2, seed),
            IdentityError::UnauthorizedRecoveryDevice,
        );
    }
    for action in [capable(7, false), TransitionAction::Revoke(device(7))] {
        refused(
            &current,
            &Parts::next(&current, 7, action).sign(2, 20),
            IdentityError::RecoveryContinuityRequired,
        );
    }
}

#[test]
fn replay_fork_wrong_identity_and_generation_contexts_fail_closed() {
    let current = initial();
    let valid = Parts::next(&current, 7, enroll(8, 30)).sign(2, 20);
    let next = apply_device_transition_v3(&current, &valid.transition()).unwrap();
    refused(&next, &valid, IdentityError::RollbackDetected);
    let mut wrong = valid.clone();
    wrong.root = IdentityRoot::from_bytes(public(90)).unwrap();
    refused(
        &current,
        &wrong.sign(2, 20),
        IdentityError::IdentityMismatch,
    );
    for generation in [0, 1] {
        let mut wrong = valid.clone();
        wrong.generation = generation;
        refused(
            &current,
            &wrong.sign(2, 20),
            IdentityError::RollbackDetected,
        );
    }
    let mut wrong = valid.clone();
    wrong.generation = 3;
    refused(
        &current,
        &wrong.sign(2, 20),
        IdentityError::UnknownGeneration,
    );
    let mut wrong = valid;
    wrong.predecessor = ManifestHash::from_bytes([91; 32]);
    refused(&current, &wrong.sign(2, 20), IdentityError::ForkDetected);
}

#[test]
fn all_transition_fields_and_both_signatures_are_bound() {
    let current = two_holders();
    let valid = Parts::next(&current, 7, enroll(9, 40)).sign(2, 20);
    let mut mutations = Vec::new();
    let mut changed = valid.clone();
    changed.root = IdentityRoot::from_bytes(public(90)).unwrap();
    mutations.push(changed);
    let mut changed = valid.clone();
    changed.generation += 1;
    mutations.push(changed);
    let mut changed = valid.clone();
    changed.predecessor = ManifestHash::from_bytes([91; 32]);
    mutations.push(changed);
    let mut changed = valid.clone();
    changed.author = device(8);
    mutations.push(changed);
    for action in [
        enroll(10, 50),
        capable(8, false),
        TransitionAction::Revoke(device(8)),
    ] {
        let mut changed = valid.clone();
        changed.action = action;
        mutations.push(changed);
    }
    for changed in mutations {
        assert!(apply_device_transition_v3(&current, &changed.transition()).is_err());
        assert_ne!(
            device_transition_recovery_signing_bytes_v3(&valid.transition()),
            device_transition_recovery_signing_bytes_v3(&changed.transition())
        );
        assert_ne!(
            device_transition_author_signing_bytes_v3(&valid.transition()),
            device_transition_author_signing_bytes_v3(&changed.transition())
        );
    }
    for index in 0..64 {
        let mut changed = valid.clone();
        changed.recovery_signature[index] ^= 1;
        refused(&current, &changed, IdentityError::InvalidRecoverySignature);
        let mut changed = valid.clone();
        changed.author_signature[index] ^= 1;
        refused(
            &current,
            &changed,
            IdentityError::InvalidDeviceAuthorizationSignature,
        );
    }
    apply_device_transition_v3(&current, &valid.transition()).unwrap();
}

#[test]
fn author_statement_binds_recovery_signature_without_circular_signature_inputs() {
    let current = initial();
    let valid = Parts::next(&current, 7, enroll(8, 30)).sign(2, 20);
    let recovery = device_transition_recovery_signing_bytes_v3(&valid.transition());
    let author = device_transition_author_signing_bytes_v3(&valid.transition());
    assert_ne!(recovery, author);
    let mut changed = valid.clone();
    changed.recovery_signature[0] ^= 1;
    assert_eq!(
        recovery,
        device_transition_recovery_signing_bytes_v3(&changed.transition())
    );
    assert_ne!(
        author,
        device_transition_author_signing_bytes_v3(&changed.transition())
    );
    changed = valid.clone();
    changed.author_signature[0] ^= 1;
    assert_eq!(
        recovery,
        device_transition_recovery_signing_bytes_v3(&changed.transition())
    );
    assert_eq!(
        author,
        device_transition_author_signing_bytes_v3(&changed.transition())
    );
    // Signing the recovery projection with the device key is the wrong domain.
    changed = valid.clone();
    changed.author_signature = key(20).sign(&recovery).to_bytes();
    refused(
        &current,
        &changed,
        IdentityError::InvalidDeviceAuthorizationSignature,
    );
    // Signing before the recovery signature is attached is not interchangeable.
    changed = valid.clone();
    changed.recovery_signature = [0; 64];
    let premature = key(20).sign(&device_transition_author_signing_bytes_v3(
        &changed.transition(),
    ));
    changed.recovery_signature = valid.recovery_signature;
    changed.author_signature = premature.to_bytes();
    refused(
        &current,
        &changed,
        IdentityError::InvalidDeviceAuthorizationSignature,
    );
}

#[test]
fn all_action_statements_match_the_fixed_domains_schema_profile_and_byte_layout() {
    let current = two_holders();
    for action in [
        enroll(9, 40),
        TransitionAction::Revoke(device(7)),
        capable(7, false),
        capable(7, true),
    ] {
        let parts = Parts::next(&current, 8, action).sign(2, 30);
        let mut common = Vec::new();
        common.extend_from_slice(&25_u16.to_be_bytes());
        common.extend_from_slice(&6_u16.to_be_bytes());
        common.extend_from_slice(&parts.root.to_bytes());
        common.extend_from_slice(&parts.generation.to_be_bytes());
        common.extend_from_slice(&parts.predecessor.to_bytes());
        common.extend_from_slice(&parts.author.to_bytes());
        append_action(&mut common, &parts.action);
        let mut recovery = b"wobbegong.secure-v1.device-transition-v3.recovery\0".to_vec();
        recovery.extend_from_slice(&common);
        let mut author = b"wobbegong.secure-v1.device-transition-v3.author\0".to_vec();
        author.extend_from_slice(&common);
        author.extend_from_slice(&parts.recovery_signature);
        assert_eq!(
            recovery,
            device_transition_recovery_signing_bytes_v3(&parts.transition())
        );
        assert_eq!(
            author,
            device_transition_author_signing_bytes_v3(&parts.transition())
        );
        apply_device_transition_v3(&current, &parts.transition()).unwrap();
    }
}

fn legacy_signed(parts: &Parts) -> DeviceTransition {
    let mut bytes = b"wobbegong.secure-v1.device-transition\0".to_vec();
    bytes.extend_from_slice(&parts.root.to_bytes());
    bytes.extend_from_slice(&parts.generation.to_be_bytes());
    bytes.extend_from_slice(&parts.predecessor.to_bytes());
    bytes.extend_from_slice(&parts.author.to_bytes());
    append_action(&mut bytes, &parts.action);
    DeviceTransition::from_signed_parts(
        parts.root,
        parts.generation,
        parts.predecessor,
        parts.author,
        parts.action.clone(),
        key(2).sign(&bytes).to_bytes(),
    )
}

#[test]
fn legacy_signatures_and_non_genesis_manifests_are_never_promoted() {
    let current = initial();
    let valid = Parts::next(&current, 7, enroll(8, 30)).sign(2, 20);
    let legacy = legacy_signed(&valid);
    let legacy_next = apply_transition(current.manifest(), &legacy).unwrap();
    assert_eq!(legacy_next.generation(), 2);
    assert_eq!(
        DeviceBoundManifestV1::from_genesis(&legacy_next).unwrap_err(),
        IdentityError::InvalidManifest
    );
    let strong_next = apply_device_transition_v3(&current, &valid.transition()).unwrap();
    // Even an otherwise genuine derived manifest is not a history-bearing token.
    assert_eq!(
        DeviceBoundManifestV1::from_genesis(strong_next.manifest()).unwrap_err(),
        IdentityError::InvalidManifest
    );
    let mut crossed = valid;
    crossed.recovery_signature = legacy.signature();
    crossed.author_signature = key(20)
        .sign(&device_transition_author_signing_bytes_v3(
            &crossed.transition(),
        ))
        .to_bytes();
    refused(&current, &crossed, IdentityError::InvalidRecoverySignature);
}

#[test]
fn zero_device_genesis_is_not_admitted_as_a_strong_start() {
    let legacy = genesis(0);
    assert_eq!(legacy.generation(), 1);
    assert_eq!(legacy.genesis_device(), device(0));
    assert_eq!(
        DeviceBoundManifestV1::from_genesis(&legacy).unwrap_err(),
        IdentityError::InvalidManifest
    );
    assert!(DeviceBoundManifestV1::from_genesis(&genesis(7)).is_ok());
}

#[test]
fn zero_author_and_action_targets_are_refused_without_changing_state() {
    let current = initial();
    refused(
        &current,
        &Parts::next(&current, 0, enroll(8, 30)).sign(2, 20),
        IdentityError::InvalidManifest,
    );
    for action in [
        enroll(0, 30),
        TransitionAction::Revoke(device(0)),
        capable(0, true),
    ] {
        refused(
            &current,
            &Parts::next(&current, 7, action).sign(2, 20),
            IdentityError::InvalidManifest,
        );
    }
}

#[test]
fn zero_predecessor_is_refused_even_with_both_context_bound_proofs() {
    let current = initial();
    let mut parts = Parts::next(&current, 7, enroll(8, 30));
    parts.predecessor = ManifestHash::from_bytes([0; 32]);
    refused(&current, &parts.sign(2, 20), IdentityError::InvalidManifest);
    advance(&current, 7, enroll(8, 30), 20);
}

#[test]
fn missing_swapped_and_duplicated_proofs_cannot_replace_either_authority() {
    let current = initial();
    let valid = Parts::next(&current, 7, enroll(8, 30)).sign(2, 20);
    let mut missing_recovery = valid.clone();
    missing_recovery.recovery_signature = [0; 64];
    // Keep the author proof valid for the absent-recovery transcript so this
    // control specifically needs the independent recovery verification.
    missing_recovery.author_signature = key(20)
        .sign(&device_transition_author_signing_bytes_v3(
            &missing_recovery.transition(),
        ))
        .to_bytes();
    refused(
        &current,
        &missing_recovery,
        IdentityError::InvalidRecoverySignature,
    );
    let mut missing_author = valid.clone();
    missing_author.author_signature = [0; 64];
    refused(
        &current,
        &missing_author,
        IdentityError::InvalidDeviceAuthorizationSignature,
    );
    let mut missing_both = valid.clone();
    missing_both.recovery_signature = [0; 64];
    missing_both.author_signature = [0; 64];
    refused(
        &current,
        &missing_both,
        IdentityError::InvalidRecoverySignature,
    );
    let mut swapped = valid.clone();
    swapped.recovery_signature = valid.author_signature;
    swapped.author_signature = valid.recovery_signature;
    refused(&current, &swapped, IdentityError::InvalidRecoverySignature);
    let mut duplicated = valid.clone();
    duplicated.author_signature = valid.recovery_signature;
    refused(
        &current,
        &duplicated,
        IdentityError::InvalidDeviceAuthorizationSignature,
    );
    advance(&current, 7, enroll(8, 30), 20);
}

#[test]
fn strong_enrollment_rejects_duplicate_devices_and_live_or_revoked_role_reuse() {
    let current = advance(&initial(), 7, enroll(8, 30), 20);
    // Fresh role keys isolate the duplicate identifier from role-reuse checks.
    refused(
        &current,
        &Parts::next(&current, 7, enroll(8, 40)).sign(2, 20),
        IdentityError::DeviceAlreadyExists,
    );
    for reused_seed in [20, 30, 1, 2] {
        refused(
            &current,
            &Parts::next(&current, 7, enroll(9, reused_seed)).sign(2, 20),
            IdentityError::RoleKeyReuse,
        );
    }
    let current = advance(&current, 7, TransitionAction::Revoke(device(8)), 20);
    refused(
        &current,
        &Parts::next(&current, 7, enroll(9, 30)).sign(2, 20),
        IdentityError::RoleKeyReuse,
    );
    advance(&current, 7, enroll(9, 40), 20);
}

#[test]
fn strong_device_capacity_is_exact_and_revocation_does_not_reclaim_a_record() {
    let mut current = initial();
    let credentials: Vec<_> = (100_u8..=163).map(capacity_credential).collect();
    let mut roles = BTreeSet::from([
        current.manifest().identity_root().to_bytes(),
        current.manifest().recovery_authority().to_bytes(),
    ]);
    let first = current.manifest().device(device(7)).unwrap().credential();
    for credential in std::iter::once(first).chain(&credentials) {
        let keys = credential.keys();
        for role in [
            keys.authorization_ed25519(),
            keys.olm_curve25519(),
            keys.olm_ed25519(),
            keys.mls_ed25519(),
            keys.route_prekey_x25519(),
        ] {
            assert!(
                roles.insert(role),
                "capacity fixture role keys must be unique"
            );
        }
    }
    for credential in &credentials[..63] {
        current = advance(
            &current,
            7,
            TransitionAction::Enroll(Box::new(credential.clone())),
            20,
        );
    }
    assert_eq!(current.manifest().devices().len(), 64);
    assert_eq!(current.manifest().generation(), 64);
    let overflow = TransitionAction::Enroll(Box::new(credentials[63].clone()));
    // The overflow credential is otherwise eligible when a slot is available.
    advance(&initial(), 7, overflow.clone(), 20);
    for _ in 0..2 {
        refused(
            &current,
            &Parts::next(&current, 7, overflow.clone()).sign(2, 20),
            IdentityError::DeviceLimit,
        );
    }
    current = advance(&current, 7, TransitionAction::Revoke(device(100)), 20);
    assert!(current.manifest().device(device(100)).unwrap().is_revoked());
    assert_eq!(current.manifest().devices().len(), 64);
    refused(
        &current,
        &Parts::next(&current, 7, overflow).sign(2, 20),
        IdentityError::DeviceLimit,
    );
}

#[test]
fn public_transition_getters_are_exact_and_debug_is_bounded_and_redacted() {
    let current = initial();
    let parts = Parts::next(&current, 7, enroll(8, 30)).sign(2, 20);
    let transition = parts.transition();
    assert_eq!(transition.identity_root(), parts.root);
    assert_eq!(transition.generation(), parts.generation);
    assert_eq!(transition.predecessor(), parts.predecessor);
    assert_eq!(transition.authorizing_device(), parts.author);
    assert_eq!(transition.action(), &parts.action);
    assert_eq!(transition.recovery_signature(), parts.recovery_signature);
    assert_eq!(transition.author_signature(), parts.author_signature);
    for debug in [format!("{current:?}"), format!("{transition:?}")] {
        assert!(debug.len() <= 512);
        assert!(debug.contains("redacted"));
        assert!(!debug.contains("DeviceManifest {"));
        assert!(!debug.contains("DeviceCredential {"));
        for bytes in [
            parts.root.to_bytes().as_slice(),
            parts.author.to_bytes().as_slice(),
            parts.recovery_signature.as_slice(),
            parts.author_signature.as_slice(),
        ] {
            assert!(!debug.contains(&format!("{bytes:?}")));
        }
    }
}
