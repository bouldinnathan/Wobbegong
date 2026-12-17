#![cfg(feature = "integration-evidence")]

//! Public model-only strong-history persistence and verified-contact pin checks.
//! No native service, production constructor, migration or durability claim.

use ed25519_dalek::{Signer, SigningKey};
use wobbegong_secure_endpoint::integration_evidence::{
    EvidenceStorageKeys, FirstDeviceError, FirstDeviceUnlockStateV1, FirstDeviceUnlockV1,
    initialize_first_device_v1, read_pinned_contact_history_v2, retain_pinned_contact_history_v2,
};
use wobbegong_secure_identity::{
    ContactInvite, DeviceBoundManifestV1, DeviceCredential, DeviceId, DeviceManifest,
    DevicePublicKeys, DeviceTransitionV3, IdentityRoot, RecoveryAuthority, SafetyCode,
    TransitionAction, VerifiedContact, apply_device_transition_v3,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
    verify_contact,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, DeviceBoundDecodeLimits, decode_canonical_identity_history_v2,
    encode_identity_history_v2,
};
use wobbegong_secure_repository::{
    AuthenticatedStoreTip, OpaqueStateHandle, RepositoryContractModel, RepositoryProfile,
    StoreAnchor, StoreGeneration, WriterEpoch, decode_snapshot_v1, encode_snapshot_v1,
};

fn signing(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn credential(id: u8, seed: u8) -> DeviceCredential {
    let device = DeviceId::from_bytes([id; 32]);
    let keys = DevicePublicKeys::from_bytes(
        signing(seed).verifying_key().to_bytes(),
        [seed + 1; 32],
        signing(seed + 2).verifying_key().to_bytes(),
        signing(seed + 3).verifying_key().to_bytes(),
        [seed + 4; 32],
    )
    .unwrap();
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&device.to_bytes());
    append_keys(&mut statement, &keys);
    DeviceCredential::from_signed_parts(device, keys, signing(seed).sign(&statement).to_bytes())
        .unwrap()
}

fn append_keys(bytes: &mut Vec<u8>, keys: &DevicePublicKeys) {
    for public in [
        keys.authorization_ed25519(),
        keys.olm_curve25519(),
        keys.olm_ed25519(),
        keys.mls_ed25519(),
        keys.route_prekey_x25519(),
    ] {
        bytes.extend_from_slice(&public);
    }
}

struct ContactFixture {
    root: SigningKey,
    recovery: SigningKey,
    author: SigningKey,
    genesis: DeviceBoundManifestV1,
}

impl ContactFixture {
    fn new(seed: u8) -> Self {
        let root = signing(seed);
        let recovery = signing(seed + 1);
        let author = signing(seed + 10);
        let first = credential(7, seed + 10);
        let mut statement = b"wobbegong.secure-v1.identity-genesis\0".to_vec();
        statement.extend_from_slice(&recovery.verifying_key().to_bytes());
        statement.extend_from_slice(&first.device_id().to_bytes());
        append_keys(&mut statement, first.keys());
        statement.extend_from_slice(&first.proof_of_possession());
        statement.push(1);
        let manifest = DeviceManifest::from_genesis_parts(
            IdentityRoot::from_bytes(root.verifying_key().to_bytes()).unwrap(),
            RecoveryAuthority::from_bytes(recovery.verifying_key().to_bytes()).unwrap(),
            first,
            root.sign(&statement).to_bytes(),
        )
        .unwrap();
        Self {
            root,
            recovery,
            author,
            genesis: DeviceBoundManifestV1::from_genesis(&manifest).unwrap(),
        }
    }

    fn invite(&self, signer: &SigningKey) -> ContactInvite {
        let root = self.genesis.manifest().identity_root();
        let material = vec![0x71; 16];
        let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
        statement.extend_from_slice(&root.to_bytes());
        statement.extend_from_slice(&16_u16.to_be_bytes());
        statement.extend_from_slice(&material);
        ContactInvite::from_signed_parts(root, material, signer.sign(&statement).to_bytes())
            .unwrap()
    }

    fn verified(&self) -> VerifiedContact {
        let root = self.genesis.manifest().identity_root();
        verify_contact(root, root.safety_code(), &self.invite(&self.root)).unwrap()
    }

    fn history(&self, actions: &[TransitionAction]) -> CanonicalIdentityHistoryV2 {
        let mut current = self.genesis.clone();
        let mut transitions = Vec::new();
        for action in actions {
            let root = current.manifest().identity_root();
            let generation = current.manifest().generation() + 1;
            let predecessor = current.manifest().manifest_hash();
            let author = self.genesis.manifest().genesis_device();
            let unsigned = DeviceTransitionV3::from_signed_parts(
                root,
                generation,
                predecessor,
                author,
                action.clone(),
                [0; 64],
                [0; 64],
            );
            let recovery = self
                .recovery
                .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
                .to_bytes();
            let recovery_signed = DeviceTransitionV3::from_signed_parts(
                root,
                generation,
                predecessor,
                author,
                action.clone(),
                recovery,
                [0; 64],
            );
            let author_signature = self
                .author
                .sign(&device_transition_author_signing_bytes_v3(&recovery_signed))
                .to_bytes();
            let transition = DeviceTransitionV3::from_signed_parts(
                root,
                generation,
                predecessor,
                author,
                action.clone(),
                recovery,
                author_signature,
            );
            current = apply_device_transition_v3(&current, &transition).unwrap();
            transitions.push(transition);
        }
        let history = encode_identity_history_v2(&self.genesis, &transitions).unwrap();
        assert_eq!(history.current_manifest(), &current);
        history
    }
}

fn enroll(id: u8, seed: u8) -> TransitionAction {
    TransitionAction::Enroll(Box::new(credential(id, seed)))
}

fn grant(id: u8, capable: bool) -> TransitionAction {
    TransitionAction::SetRecoveryCapable {
        device_id: DeviceId::from_bytes([id; 32]),
        capable,
    }
}

fn model() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([0x31; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([0x32; 32]).unwrap(),
    )
}

fn keys() -> EvidenceStorageKeys<'static> {
    EvidenceStorageKeys::new(&[0x41; 32], &[0x42; 32], &[0x43; 32]).unwrap()
}

fn initialized() -> RepositoryContractModel {
    let mut repository = model();
    let anchor = repository.anchor();
    let receipt = initialize_first_device_v1(&mut repository, anchor, &keys()).unwrap();
    assert_eq!(receipt.anchor(), repository.anchor());
    assert!(!receipt.may_report_local_durable());
    repository
}

fn opened(repository: &RepositoryContractModel) -> FirstDeviceUnlockV1 {
    let mut owner = FirstDeviceUnlockV1::locked();
    owner
        .unlock(repository, repository.anchor(), Some(&keys()))
        .unwrap();
    owner
}

fn assert_cleared(owner: &FirstDeviceUnlockV1) {
    assert!(owner.identity_history().is_none());
    assert!(owner.manifest().is_none());
    assert!(owner.local_device().is_none());
    assert!(owner.deletion_commitment().is_none());
}

fn pin(
    repository: &mut RepositoryContractModel,
    verified: VerifiedContact,
    history: &CanonicalIdentityHistoryV2,
    expected: Option<OpaqueStateHandle>,
) {
    let anchor = repository.anchor();
    let committed =
        retain_pinned_contact_history_v2(repository, anchor, verified, history, expected, &keys())
            .unwrap();
    assert_eq!(committed.anchor(), repository.anchor());
    assert_ne!(anchor, repository.anchor());
    assert_eq!(
        read_pinned_contact_history_v2(repository, repository.anchor(), verified, &keys()).unwrap(),
        *history
    );
}

fn only_digest(repository: &RepositoryContractModel) -> OpaqueStateHandle {
    let records = repository.pinned_contact_histories().collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    records[0].history_digest()
}

fn refuse_pin(
    repository: &mut RepositoryContractModel,
    anchor: StoreAnchor,
    verified: VerifiedContact,
    history: &CanonicalIdentityHistoryV2,
    expected: Option<OpaqueStateHandle>,
) {
    let before = encode_snapshot_v1(repository).unwrap();
    let current = repository.anchor();
    assert!(
        retain_pinned_contact_history_v2(repository, anchor, verified, history, expected, &keys())
            .is_err()
    );
    assert_eq!(repository.anchor(), current);
    assert_eq!(encode_snapshot_v1(repository).unwrap(), before);
}

#[test]
fn fresh_identity_history_survives_snapshot_and_restart_as_exact_schema26() {
    let repository = initialized();
    let owner = opened(&repository);
    let history = owner.identity_history().unwrap();
    assert_eq!(history.transitions().len(), 0);
    assert_eq!(history.current_manifest().manifest().generation(), 1);
    assert_eq!(
        owner.manifest().unwrap(),
        history.current_manifest().manifest()
    );
    assert_eq!(
        decode_canonical_identity_history_v2(
            history.as_bytes(),
            DeviceBoundDecodeLimits::default()
        )
        .unwrap(),
        *history
    );
    let before = encode_snapshot_v1(&repository).unwrap();
    let restarted = decode_snapshot_v1(before.as_bytes(), repository.profile()).unwrap();
    let second = opened(&restarted);
    assert_eq!(
        second.identity_history().unwrap().as_bytes(),
        history.as_bytes()
    );
    assert_eq!(second.local_device(), owner.local_device());
    assert_eq!(second.deletion_commitment(), owner.deletion_commitment());
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    assert_eq!(encode_snapshot_v1(&restarted).unwrap(), before);
}

#[test]
fn history_projection_is_cleared_on_lock_unavailable_and_sticky_fence() {
    let repository = initialized();
    let mut owner = opened(&repository);
    let history = owner.identity_history().unwrap().clone();
    owner.lock();
    assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);
    assert_cleared(&owner);
    owner
        .unlock(&repository, repository.anchor(), Some(&keys()))
        .unwrap();
    assert_eq!(owner.identity_history(), Some(&history));
    assert_eq!(
        owner.unlock(&repository, repository.anchor(), None),
        Err(FirstDeviceError::Unavailable)
    );
    assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert_cleared(&owner);
    owner
        .unlock(&repository, repository.anchor(), Some(&keys()))
        .unwrap();
    let before = encode_snapshot_v1(&repository).unwrap();
    let wrong = EvidenceStorageKeys::new(&[0x41; 32], &[0x52; 32], &[0x43; 32]).unwrap();
    assert_eq!(
        owner.unlock(&repository, repository.anchor(), Some(&wrong)),
        Err(FirstDeviceError::Fenced)
    );
    assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_cleared(&owner);
    owner.lock();
    assert_eq!(
        owner.unlock(&repository, repository.anchor(), Some(&keys())),
        Err(FirstDeviceError::Fenced)
    );
    assert_cleared(&owner);
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
}

#[test]
fn verified_contact_requires_both_the_signed_invite_and_compared_safety_code() {
    let contact = ContactFixture::new(1);
    let root = contact.genesis.manifest().identity_root();
    assert_eq!(contact.verified().identity_root(), root);
    let invite = contact.invite(&contact.root);
    assert!(verify_contact(root, SafetyCode::from_bytes([0x55; 32]), &invite).is_err());
    assert!(verify_contact(root, root.safety_code(), &contact.invite(&signing(90))).is_err());
    let other = ContactFixture::new(80);
    assert!(
        verify_contact(
            other.genesis.manifest().identity_root(),
            root.safety_code(),
            &invite
        )
        .is_err()
    );
    assert_eq!(contact.verified().identity_root(), root);
}

#[test]
fn pin_read_and_strict_prefix_extension_survive_snapshot_restart() {
    let mut repository = initialized();
    let contact = ContactFixture::new(1);
    let verified = contact.verified();
    assert_ne!(
        opened(&repository).manifest().unwrap().identity_root(),
        verified.identity_root()
    );
    let first = contact.history(&[enroll(8, 40)]);
    pin(&mut repository, verified, &first, None);
    let digest = only_digest(&repository);
    let snapshot = encode_snapshot_v1(&repository).unwrap();
    let mut restarted = decode_snapshot_v1(snapshot.as_bytes(), repository.profile()).unwrap();
    assert_eq!(
        read_pinned_contact_history_v2(&restarted, restarted.anchor(), verified, &keys()).unwrap(),
        first
    );
    assert_eq!(encode_snapshot_v1(&restarted).unwrap(), snapshot);
    let extended = contact.history(&[enroll(8, 40), grant(8, true)]);
    assert_eq!(extended.transitions().get(..1), Some(first.transitions()));
    pin(&mut restarted, verified, &extended, Some(digest));
    assert_ne!(only_digest(&restarted), digest);
    assert_eq!(
        read_pinned_contact_history_v2(&repository, repository.anchor(), verified, &keys())
            .unwrap(),
        first
    );
}

#[test]
fn wrong_verified_root_missing_contact_and_foreign_local_history_are_refused() {
    let mut repository = initialized();
    let contact = ContactFixture::new(1);
    let other = ContactFixture::new(80);
    let remote = contact.history(&[]);
    let local = opened(&repository).identity_history().unwrap().clone();
    let anchor = repository.anchor();
    refuse_pin(&mut repository, anchor, other.verified(), &remote, None);
    // This is explicitly a verified-root mismatch, not a genuine self-contact
    // test: public fresh creation exposes no local root signing capability.
    refuse_pin(&mut repository, anchor, contact.verified(), &local, None);
    let before = encode_snapshot_v1(&repository).unwrap();
    assert!(
        read_pinned_contact_history_v2(&repository, anchor, contact.verified(), &keys()).is_err()
    );
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    pin(&mut repository, contact.verified(), &remote, None);
    let before = encode_snapshot_v1(&repository).unwrap();
    assert!(
        read_pinned_contact_history_v2(&repository, repository.anchor(), other.verified(), &keys())
            .is_err()
    );
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
}

#[test]
fn pin_requires_current_anchor_and_exact_prior_digest_without_side_effects() {
    let mut repository = initialized();
    let contact = ContactFixture::new(1);
    let verified = contact.verified();
    let initial = contact.history(&[]);
    let next = contact.history(&[enroll(8, 40)]);
    let stale_anchor = repository.anchor();
    let bogus = OpaqueStateHandle::from_opaque_bytes([0x61; 32]).unwrap();
    refuse_pin(
        &mut repository,
        stale_anchor,
        verified,
        &initial,
        Some(bogus),
    );
    pin(&mut repository, verified, &initial, None);
    let digest = only_digest(&repository);
    assert_ne!(digest, bogus);
    refuse_pin(&mut repository, stale_anchor, verified, &next, Some(digest));
    let anchor = repository.anchor();
    for expected in [None, Some(bogus)] {
        refuse_pin(&mut repository, anchor, verified, &next, expected);
    }
    pin(&mut repository, verified, &next, Some(digest));
    let third = contact.history(&[enroll(8, 40), grant(8, true)]);
    let anchor = repository.anchor();
    refuse_pin(&mut repository, anchor, verified, &third, Some(digest));
    let current_digest = only_digest(&repository);
    pin(&mut repository, verified, &third, Some(current_digest));
}

#[test]
fn equal_rollback_fork_and_longer_nonprefix_histories_preserve_the_exact_pin() {
    let mut repository = initialized();
    let contact = ContactFixture::new(1);
    let verified = contact.verified();
    let current = contact.history(&[enroll(8, 40), grant(8, true)]);
    pin(&mut repository, verified, &current, None);
    let digest = only_digest(&repository);
    let anchor = repository.anchor();
    let refused = [
        current.clone(),
        contact.history(&[]),
        contact.history(&[enroll(8, 40)]),
        contact.history(&[enroll(8, 40), grant(8, false)]),
        contact.history(&[enroll(9, 50), grant(9, true), grant(9, false)]),
    ];
    for candidate in refused {
        refuse_pin(&mut repository, anchor, verified, &candidate, Some(digest));
        assert_eq!(
            read_pinned_contact_history_v2(&repository, anchor, verified, &keys()).unwrap(),
            current
        );
    }
    let valid_extension = contact.history(&[enroll(8, 40), grant(8, true), grant(8, false)]);
    pin(&mut repository, verified, &valid_extension, Some(digest));
}

#[test]
fn reads_with_stale_anchor_wrong_key_or_no_strong_local_state_are_read_only_refusals() {
    let contact = ContactFixture::new(1);
    let history = contact.history(&[]);
    let verified = contact.verified();
    let mut empty = model();
    let anchor = empty.anchor();
    refuse_pin(&mut empty, anchor, verified, &history, None);
    assert!(read_pinned_contact_history_v2(&empty, anchor, verified, &keys()).is_err());
    let mut repository = initialized();
    let stale = repository.anchor();
    pin(&mut repository, verified, &history, None);
    let before = encode_snapshot_v1(&repository).unwrap();
    assert!(read_pinned_contact_history_v2(&repository, stale, verified, &keys()).is_err());
    let wrong = EvidenceStorageKeys::new(&[0x41; 32], &[0x52; 32], &[0x43; 32]).unwrap();
    assert!(
        read_pinned_contact_history_v2(&repository, repository.anchor(), verified, &wrong).is_err()
    );
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    assert_eq!(
        read_pinned_contact_history_v2(&repository, repository.anchor(), verified, &keys())
            .unwrap(),
        history
    );
}
