//! Private synthetic storage-boundary tests, not authority or durability grants.

use super::super::recovery_delete::{
    open_identity_history_record_v1, seal_identity_history_record_v1,
};
use super::super::tests::{IdentityFixture, identity_fixture, signing};
use super::*;
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    ContactInvite, DeviceBoundManifestV1, DeviceTransitionV3, TransitionAction,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
    verify_contact,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_identity_wire::{
    DecodeLimits, decode_canonical_identity_history_v1, encode_identity_history_v1,
};
use wobbegong_secure_repository::{
    AuthenticatedStoreTip, IdentityStateRecord, RepositoryProfile, StoreGeneration, WriterEpoch,
    decode_snapshot_v1, encode_snapshot_v1,
};

fn keys() -> EvidenceStorageKeys<'static> {
    EvidenceStorageKeys::new(&[0x71; 32], &[0x72; 32], &[0x73; 32]).unwrap()
}

fn model() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([0x31; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([0x32; 32]).unwrap(),
    )
}

fn handle(value: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([value; 32]).unwrap()
}

fn nonce(value: u8) -> StateAeadNonce {
    StateAeadNonce::from_opaque_bytes([value; 12]).unwrap()
}

fn fixture(seed: u8) -> IdentityFixture {
    identity_fixture(seed, seed + 1, seed + 2, seed + 10, [seed + 20; 32])
}

fn history(fixture: &IdentityFixture) -> CanonicalIdentityHistoryV2 {
    let genesis = DeviceBoundManifestV1::from_genesis(&fixture.manifest).unwrap();
    encode_identity_history_v2(&genesis, &[]).unwrap()
}

fn verified(fixture: &IdentityFixture, root_seed: u8) -> VerifiedContact {
    let root = fixture.manifest.identity_root();
    let material = vec![0x91; 16];
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&material);
    let invite = ContactInvite::from_signed_parts(
        root,
        material,
        signing(root_seed).sign(&statement).to_bytes(),
    )
    .unwrap();
    let verified = verify_contact(root, root.safety_code(), &invite).unwrap();
    assert_eq!(verified.identity_root(), root);
    verified
}

fn extended_history(fixture: &IdentityFixture) -> CanonicalIdentityHistoryV2 {
    let genesis = DeviceBoundManifestV1::from_genesis(&fixture.manifest).unwrap();
    let added = self::fixture(91);
    let credential = added
        .manifest
        .device(added.device_id)
        .unwrap()
        .credential()
        .clone();
    let unsigned = DeviceTransitionV3::from_signed_parts(
        fixture.manifest.identity_root(),
        2,
        fixture.manifest.manifest_hash(),
        fixture.device_id,
        TransitionAction::Enroll(Box::new(credential)),
        [0; 64],
        [0; 64],
    );
    let recovery = fixture
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
        .to_bytes();
    let recovery_signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let author = fixture
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&recovery_signed))
        .to_bytes();
    let signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        author,
    );
    encode_identity_history_v2(&genesis, &[signed]).unwrap()
}

fn claim(repository: &mut RepositoryContractModel, nonces: &[StateAeadNonce]) {
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        repository.anchor(),
        nonces
            .iter()
            .copied()
            .map(RepositoryMutation::ClaimStateAeadNonce)
            .collect(),
    )
    .unwrap();
    repository.transact(transaction).unwrap();
}

fn identity_record(
    metadata: HistoryMetadata,
    sealed: SealedState,
    nonce: StateAeadNonce,
) -> IdentityHistoryStateRecord {
    IdentityHistoryStateRecord::new(
        metadata.identity,
        metadata.generation,
        metadata.manifest_digest,
        metadata.history_digest,
        sealed,
        nonce,
    )
    .unwrap()
}

fn contact_record(
    metadata: HistoryMetadata,
    sealed: SealedState,
    nonce: StateAeadNonce,
) -> PinnedContactHistoryRecord {
    PinnedContactHistoryRecord::new(
        metadata.identity,
        metadata.generation,
        metadata.manifest_digest,
        metadata.history_digest,
        sealed,
        nonce,
    )
    .unwrap()
}

fn installed(record: IdentityHistoryStateRecord) -> RepositoryContractModel {
    // Only the history opener is under test. These two opaque placeholders are
    // record-coupling fixtures, not valid private-role/manifest unlock material.
    let manifest_nonce = nonce(1);
    let private_nonce = nonce(2);
    assert_ne!(record.history_nonce(), manifest_nonce);
    assert_ne!(record.history_nonce(), private_nonce);
    let identity = IdentityStateRecord::new(
        record.identity_commitment(),
        handle(80),
        record.current_generation(),
        record.current_manifest_digest(),
        (record.current_generation() > 1).then(|| handle(81)),
        sealed_state(&[0x51]).unwrap(),
        sealed_state(&[0x52]).unwrap(),
        manifest_nonce,
        private_nonce,
    )
    .unwrap();
    let mut repository = model();
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        repository.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
            RepositoryMutation::ClaimStateAeadNonce(private_nonce),
            RepositoryMutation::ClaimStateAeadNonce(record.history_nonce()),
            RepositoryMutation::InitializeIdentityWithHistory {
                identity,
                history: record,
            },
        ],
    )
    .unwrap();
    repository.transact(transaction).unwrap();
    repository
}

fn install_pin(repository: &mut RepositoryContractModel, record: PinnedContactHistoryRecord) {
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        repository.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(record.history_nonce()),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest: None,
                record,
            },
        ],
    )
    .unwrap();
    repository.transact(transaction).unwrap();
}

fn open_record(
    purpose: HistoryPurpose,
    metadata: HistoryMetadata,
    sealed: SealedState,
    nonce: StateAeadNonce,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalIdentityHistoryV2, EndpointError> {
    match purpose {
        HistoryPurpose::Identity => {
            let repository = installed(identity_record(metadata, sealed, nonce));
            let before = encode_snapshot_v1(&repository).unwrap();
            let result = open_identity_history_record_v2(&repository, keys);
            assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
            result
        }
        HistoryPurpose::Contact => {
            let mut repository = model();
            claim(&mut repository, &[nonce]);
            let record = contact_record(metadata, sealed, nonce);
            let before = encode_snapshot_v1(&repository).unwrap();
            let result = open_pinned_history_record_v2(&repository, &record, keys);
            assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
            result
        }
    }
}

fn authenticated_sealed(bytes: &[u8], aad: &[u8], nonce: StateAeadNonce) -> SealedState {
    let sealed =
        sealed_state(&aead_seal(keys().ratchet, nonce.as_bytes(), bytes, aad).unwrap()).unwrap();
    assert_eq!(
        aead_open(keys().ratchet, sealed.as_bytes(), aad).unwrap(),
        bytes
    );
    sealed
}

fn old_aad(metadata: HistoryMetadata, purpose: HistoryPurpose) -> Vec<u8> {
    let domain: &[u8] = match purpose {
        HistoryPurpose::Identity => b"wobbegong.secure-v1.recovery-identity-history\0",
        HistoryPurpose::Contact => b"wobbegong.secure-v1.recovery-contact-history\0",
    };
    let mut aad = domain.to_vec();
    aad.extend_from_slice(&metadata.identity.as_bytes());
    aad.extend_from_slice(&metadata.generation.to_be_bytes());
    aad.extend_from_slice(&metadata.manifest_digest.as_bytes());
    aad.extend_from_slice(&metadata.history_digest.as_bytes());
    aad
}

#[test]
fn device_bound_history_own_and_contact_sealing_survive_exact_snapshot_restart() {
    let own = fixture(1);
    let own_history = history(&own);
    let record = seal_identity_history_record_v2(&own_history, &keys()).unwrap();
    assert_eq!(
        sealed_value_nonce(record.sealed_history()).unwrap(),
        record.history_nonce()
    );
    let mut repository = installed(record);
    assert_eq!(
        open_identity_history_record_v2(&repository, &keys()).unwrap(),
        own_history
    );
    let remote = fixture(31);
    let remote_history = history(&remote);
    let remote_verified = verified(&remote, 31);
    let anchor = repository.anchor();
    retain_pinned_contact_history_v2(
        &mut repository,
        anchor,
        remote_verified,
        &remote_history,
        None,
        &keys(),
    )
    .unwrap();
    let snapshot = encode_snapshot_v1(&repository).unwrap();
    let restarted = decode_snapshot_v1(snapshot.as_bytes(), repository.profile()).unwrap();
    assert_eq!(encode_snapshot_v1(&restarted).unwrap(), snapshot);
    assert_eq!(
        open_identity_history_record_v2(&restarted, &keys()).unwrap(),
        own_history
    );
    assert_eq!(
        read_pinned_contact_history_v2(&restarted, restarted.anchor(), remote_verified, &keys())
            .unwrap(),
        remote_history
    );
    let pin = restarted
        .pinned_contact_history(identity_commitment(remote.manifest.identity_root()).unwrap())
        .unwrap();
    assert_eq!(
        sealed_value_nonce(pin.sealed_history()).unwrap(),
        pin.history_nonce()
    );
    assert!(restarted.has_state_aead_nonce(pin.history_nonce()));
    assert_eq!(encode_snapshot_v1(&restarted).unwrap(), snapshot);
}

#[test]
fn device_bound_history_aad_layout_binds_fixed_schema_profile_and_every_field() {
    let canonical = history(&fixture(1));
    let metadata = HistoryMetadata::from_history(&canonical).unwrap();
    for (purpose, domain) in [
        (
            HistoryPurpose::Identity,
            b"wobbegong.secure-v1.device-bound-identity-history\0".as_slice(),
        ),
        (
            HistoryPurpose::Contact,
            b"wobbegong.secure-v1.device-bound-contact-history\0".as_slice(),
        ),
    ] {
        let mut expected = domain.to_vec();
        expected.extend_from_slice(&[0, 26, 0, 6]);
        expected.extend_from_slice(&metadata.identity.as_bytes());
        expected.extend_from_slice(&1_u64.to_be_bytes());
        expected.extend_from_slice(
            &canonical
                .current_manifest()
                .manifest()
                .manifest_hash()
                .to_bytes(),
        );
        expected.extend_from_slice(&Sha256::digest(canonical.as_bytes()));
        assert_eq!(metadata.aad(purpose), expected);
    }
    assert_ne!(
        metadata.aad(HistoryPurpose::Identity),
        metadata.aad(HistoryPurpose::Contact)
    );
}

#[test]
fn device_bound_history_every_metadata_field_is_aead_bound_and_rederived() {
    let canonical = history(&fixture(1));
    let metadata = HistoryMetadata::from_history(&canonical).unwrap();
    for purpose in [HistoryPurpose::Identity, HistoryPurpose::Contact] {
        let (sealed, nonce) = seal_history(&canonical, metadata, purpose, &keys()).unwrap();
        assert_eq!(
            open_record(purpose, metadata, sealed.clone(), nonce, &keys()).unwrap(),
            canonical
        );
        for field in 0..4 {
            let mut changed = metadata;
            match field {
                0 => changed.identity = handle(121),
                1 => changed.generation += 1,
                2 => changed.manifest_digest = handle(122),
                3 => changed.history_digest = handle(123),
                _ => unreachable!(),
            }
            assert!(changed != metadata);
            assert_eq!(
                open_record(purpose, changed, sealed.clone(), nonce, &keys()).unwrap_err(),
                EndpointError::InvalidSessionState
            );
            // Valid AEAD with false metadata must also fail after exact replay,
            // not merely because the original authentication tag was changed.
            let consistent_tag =
                authenticated_sealed(canonical.as_bytes(), &changed.aad(purpose), nonce);
            assert_eq!(
                open_record(purpose, changed, consistent_tag, nonce, &keys()).unwrap_err(),
                EndpointError::RecoveryTransferRejected
            );
        }
    }
}

#[test]
fn device_bound_history_ciphertext_nonce_version_and_storage_key_tampering_refuse() {
    let canonical = history(&fixture(1));
    let metadata = HistoryMetadata::from_history(&canonical).unwrap();
    for purpose in [HistoryPurpose::Identity, HistoryPurpose::Contact] {
        let (sealed, nonce) = seal_history(&canonical, metadata, purpose, &keys()).unwrap();
        assert_eq!(
            open_record(purpose, metadata, sealed.clone(), nonce, &keys()).unwrap(),
            canonical
        );
        for mutation in 0..4 {
            let mut bytes = sealed.as_bytes().to_vec();
            let expected = match mutation {
                0 => {
                    *bytes.last_mut().unwrap() ^= 1;
                    EndpointError::InvalidSessionState
                }
                1 => {
                    bytes[1] ^= 1;
                    EndpointError::RecoveryTransferRejected
                }
                2 => {
                    bytes[0] ^= 1;
                    EndpointError::InvalidSessionState
                }
                3 => {
                    bytes.pop().unwrap();
                    EndpointError::InvalidSessionState
                }
                _ => unreachable!(),
            };
            assert_eq!(
                open_record(
                    purpose,
                    metadata,
                    sealed_state(&bytes).unwrap(),
                    nonce,
                    &keys()
                )
                .unwrap_err(),
                expected
            );
        }
        let wrong = EvidenceStorageKeys::new(&[0x71; 32], &[0x74; 32], &[0x73; 32]).unwrap();
        assert_eq!(
            open_record(purpose, metadata, sealed, nonce, &wrong).unwrap_err(),
            EndpointError::InvalidSessionState
        );
    }
}

#[test]
fn device_bound_history_unclaimed_and_claimed_but_mismatched_nonces_refuse() {
    let canonical = history(&fixture(1));
    let metadata = HistoryMetadata::from_history(&canonical).unwrap();
    for purpose in [HistoryPurpose::Identity, HistoryPurpose::Contact] {
        let (sealed, actual) = seal_history(&canonical, metadata, purpose, &keys()).unwrap();
        let mut repository = model();
        let before = encode_snapshot_v1(&repository).unwrap();
        assert_eq!(
            open_history(&repository, metadata, &sealed, actual, purpose, &keys()).unwrap_err(),
            EndpointError::RecoveryTransferRejected
        );
        assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
        let other = nonce(3);
        assert_ne!(actual, other);
        claim(&mut repository, &[actual, other]);
        let before = encode_snapshot_v1(&repository).unwrap();
        assert_eq!(
            open_history(&repository, metadata, &sealed, other, purpose, &keys()).unwrap_err(),
            EndpointError::RecoveryTransferRejected
        );
        assert_eq!(
            open_history(&repository, metadata, &sealed, actual, purpose, &keys()).unwrap(),
            canonical
        );
        assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    }
}

#[test]
fn device_bound_history_other_purpose_and_wrong_schema_profile_aad_refuse() {
    let canonical = history(&fixture(1));
    let metadata = HistoryMetadata::from_history(&canonical).unwrap();
    for purpose in [HistoryPurpose::Identity, HistoryPurpose::Contact] {
        let domain_len = match purpose {
            HistoryPurpose::Identity => IDENTITY_AAD_DOMAIN.len(),
            HistoryPurpose::Contact => CONTACT_AAD_DOMAIN.len(),
        };
        let current_aad = metadata.aad(purpose);
        let actual_nonce = nonce(3);
        let valid = authenticated_sealed(canonical.as_bytes(), &current_aad, actual_nonce);
        assert_eq!(
            open_record(purpose, metadata, valid, actual_nonce, &keys()).unwrap(),
            canonical
        );
        let other = match purpose {
            HistoryPurpose::Identity => HistoryPurpose::Contact,
            HistoryPurpose::Contact => HistoryPurpose::Identity,
        };
        let mut wrong_schema = current_aad.clone();
        wrong_schema[domain_len..domain_len + 2].copy_from_slice(&18_u16.to_be_bytes());
        let mut wrong_profile = current_aad.clone();
        wrong_profile[domain_len + 2..domain_len + 4].copy_from_slice(&4_u16.to_be_bytes());
        let mut no_profile = current_aad;
        no_profile.drain(domain_len..domain_len + 4);
        for aad in [
            metadata.aad(other),
            old_aad(metadata, purpose),
            wrong_schema,
            wrong_profile,
            no_profile,
        ] {
            let sealed = authenticated_sealed(canonical.as_bytes(), &aad, actual_nonce);
            assert_eq!(
                open_record(purpose, metadata, sealed, actual_nonce, &keys()).unwrap_err(),
                EndpointError::InvalidSessionState
            );
        }
    }
}

#[test]
fn device_bound_history_sealed_byte_limit_is_exact_and_precedes_header_or_crypto() {
    assert_eq!(MAX_SEALED_HISTORY_BYTES, 147_456 + 29);
    let canonical = history(&fixture(1));
    let metadata = HistoryMetadata::from_history(&canonical).unwrap();
    for purpose in [HistoryPurpose::Identity, HistoryPurpose::Contact] {
        let actual_nonce = nonce(3);
        let valid =
            authenticated_sealed(canonical.as_bytes(), &metadata.aad(purpose), actual_nonce);
        assert_eq!(
            open_record(purpose, metadata, valid, actual_nonce, &keys()).unwrap(),
            canonical
        );
        let mut oversized_plaintext = canonical.as_bytes().to_vec();
        oversized_plaintext.resize(147_457, 0);
        let oversized =
            authenticated_sealed(&oversized_plaintext, &metadata.aad(purpose), actual_nonce);
        assert_eq!(oversized.as_bytes().len(), MAX_SEALED_HISTORY_BYTES + 1);
        assert_eq!(
            open_record(purpose, metadata, oversized, actual_nonce, &keys()).unwrap_err(),
            EndpointError::RecoveryTransferRejected
        );
        // Invalid headers isolate the exact length comparison: at the ceiling
        // header validation runs; one byte above it the byte preflight wins.
        for (length, expected) in [
            (MAX_SEALED_HISTORY_BYTES, EndpointError::InvalidSessionState),
            (
                MAX_SEALED_HISTORY_BYTES + 1,
                EndpointError::RecoveryTransferRejected,
            ),
        ] {
            let malformed = sealed_state(&vec![0; length]).unwrap();
            assert_eq!(
                open_record(purpose, metadata, malformed, actual_nonce, &keys()).unwrap_err(),
                expected
            );
        }
    }
}

#[test]
fn device_bound_history_authentic_legacy_genesis_is_never_upgraded_by_equal_manifest() {
    let fixture = fixture(1);
    let strong = history(&fixture);
    let legacy = encode_identity_history_v1(&fixture.manifest, &[]).unwrap();
    assert_eq!(
        decode_canonical_identity_history_v1(legacy.as_bytes(), DecodeLimits::default()).unwrap(),
        legacy
    );
    assert_eq!(
        legacy.current_manifest(),
        strong.current_manifest().manifest()
    );
    let old_record = seal_identity_history_record_v1(&legacy, &keys()).unwrap();
    let repository = installed(old_record);
    let before = encode_snapshot_v1(&repository).unwrap();
    assert_eq!(
        open_identity_history_record_v1(&repository, &keys()).unwrap(),
        legacy
    );
    assert_eq!(
        open_identity_history_record_v2(&repository, &keys()).unwrap_err(),
        EndpointError::InvalidSessionState
    );
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    let good = installed(seal_identity_history_record_v2(&strong, &keys()).unwrap());
    assert_eq!(
        open_identity_history_record_v2(&good, &keys()).unwrap(),
        strong
    );
}

#[test]
fn device_bound_history_legacy_payload_with_authentic_new_aad_still_refuses() {
    let fixture = fixture(1);
    let strong = history(&fixture);
    let legacy = encode_identity_history_v1(&fixture.manifest, &[]).unwrap();
    assert_eq!(
        decode_canonical_identity_history_v1(legacy.as_bytes(), DecodeLimits::default()).unwrap(),
        legacy
    );
    let mut metadata = HistoryMetadata::from_history(&strong).unwrap();
    metadata.history_digest =
        OpaqueStateHandle::from_opaque_bytes(Sha256::digest(legacy.as_bytes()).into()).unwrap();
    assert_ne!(
        metadata.history_digest,
        HistoryMetadata::from_history(&strong)
            .unwrap()
            .history_digest
    );
    for purpose in [HistoryPurpose::Identity, HistoryPurpose::Contact] {
        let actual_nonce = nonce(3);
        let sealed = authenticated_sealed(legacy.as_bytes(), &metadata.aad(purpose), actual_nonce);
        assert_eq!(
            open_record(purpose, metadata, sealed, actual_nonce, &keys()).unwrap_err(),
            EndpointError::RecoveryTransferRejected
        );
        let strong_metadata = HistoryMetadata::from_history(&strong).unwrap();
        let good = authenticated_sealed(
            strong.as_bytes(),
            &strong_metadata.aad(purpose),
            actual_nonce,
        );
        assert_eq!(
            open_record(purpose, strong_metadata, good, actual_nonce, &keys()).unwrap(),
            strong
        );
    }
}

#[test]
fn device_bound_history_authentic_legacy_contact_refuses_read_reset_and_exact_cas_upgrade() {
    let own = history(&fixture(1));
    let mut repository = installed(seal_identity_history_record_v2(&own, &keys()).unwrap());
    let contact = fixture(31);
    let verified = verified(&contact, 31);
    let strong = history(&contact);
    let next = extended_history(&contact);
    let legacy = encode_identity_history_v1(&contact.manifest, &[]).unwrap();
    assert_eq!(
        decode_canonical_identity_history_v1(legacy.as_bytes(), DecodeLimits::default()).unwrap(),
        legacy
    );
    assert_eq!(
        legacy.current_manifest().manifest_hash(),
        strong.current_manifest().manifest().manifest_hash()
    );
    let mut metadata = HistoryMetadata::from_history(&strong).unwrap();
    metadata.history_digest =
        OpaqueStateHandle::from_opaque_bytes(Sha256::digest(legacy.as_bytes()).into()).unwrap();
    let legacy_nonce = nonce(3);
    let sealed = authenticated_sealed(
        legacy.as_bytes(),
        &old_aad(metadata, HistoryPurpose::Contact),
        legacy_nonce,
    );
    install_pin(
        &mut repository,
        contact_record(metadata, sealed, legacy_nonce),
    );
    let before = encode_snapshot_v1(&repository).unwrap();
    let anchor = repository.anchor();
    assert_eq!(
        read_pinned_contact_history_v2(&repository, anchor, verified, &keys()).unwrap_err(),
        EndpointError::InvalidSessionState
    );
    for candidate in [&strong, &next] {
        for (expected_digest, expected_error) in [
            (None, EndpointError::AuthorizationRollback),
            (
                Some(metadata.history_digest),
                EndpointError::InvalidSessionState,
            ),
        ] {
            assert_eq!(
                retain_pinned_contact_history_v2(
                    &mut repository,
                    anchor,
                    verified,
                    candidate,
                    expected_digest,
                    &keys()
                )
                .unwrap_err(),
                expected_error
            );
            assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
        }
    }
    // The same contact, confirmation and histories genuinely pin and advance
    // when no legacy record exists; the refusals above are not bad fixtures.
    let mut control = installed(seal_identity_history_record_v2(&own, &keys()).unwrap());
    let anchor = control.anchor();
    retain_pinned_contact_history_v2(&mut control, anchor, verified, &strong, None, &keys())
        .unwrap();
    let digest = control
        .pinned_contact_history(metadata.identity)
        .unwrap()
        .history_digest();
    let anchor = control.anchor();
    retain_pinned_contact_history_v2(&mut control, anchor, verified, &next, Some(digest), &keys())
        .unwrap();
    assert_eq!(
        read_pinned_contact_history_v2(&control, control.anchor(), verified, &keys()).unwrap(),
        next
    );
}

#[test]
fn device_bound_history_true_verified_self_pin_refuses_without_nonce_or_snapshot_change() {
    let fixture = fixture(1);
    let own = history(&fixture);
    let mut repository = installed(seal_identity_history_record_v2(&own, &keys()).unwrap());
    let verified_self = verified(&fixture, 1);
    let anchor = repository.anchor();
    let before = encode_snapshot_v1(&repository).unwrap();
    assert_eq!(
        retain_pinned_contact_history_v2(
            &mut repository,
            anchor,
            verified_self,
            &own,
            None,
            &keys()
        )
        .unwrap_err(),
        EndpointError::RecoveryTransferRejected
    );
    assert_eq!(
        read_pinned_contact_history_v2(&repository, anchor, verified_self, &keys()).unwrap_err(),
        EndpointError::RecoveryTransferRejected
    );
    assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
    assert!(
        repository
            .pinned_contact_history(identity_commitment(fixture.manifest.identity_root()).unwrap())
            .is_none()
    );
}
