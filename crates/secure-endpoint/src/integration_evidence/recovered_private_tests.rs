//! Authenticated malformed ordinary-device private bundles in synthetic models.
//! Snapshot reconstruction below is test-only, not a native commit or migration.

use super::*;
use crate::integration_evidence::device_bound_history::seal_identity_history_record_v2;
use crate::integration_evidence::recovery_delete::{device_secrets_aad, seal_identity_manifest};
use crate::integration_evidence::{
    RecoveredDeviceError, RecoveredDeviceUnlockStateV1, RecoveredDeviceUnlockV1,
};
use wobbegong_secure_identity::{DeviceBoundManifestV1, TransitionAction};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, encode_identity_history_v2,
};
use wobbegong_secure_repository::{
    IdentityStateRecord, RecoveryImportHistoryResult, RepositoryError,
};

const PICKLE_LENGTH: usize = 72;
const PICKLE_START: usize = 76;

struct Fixture {
    source: Source,
    model: RepositoryContractModel,
    offer: CanonicalRecoveryOfferV1,
    history: CanonicalIdentityHistoryV2,
    plaintext: Zeroizing<Vec<u8>>,
}

impl Fixture {
    fn new() -> Self {
        let (source, model, offer, export) = recovered_fixture();
        let state = model.identity_state().unwrap();
        let plaintext = Zeroizing::new(
            aead_open(
                target_keys().ratchet,
                state.sealed_device_secrets().as_bytes(),
                &private_aad(state),
            )
            .unwrap(),
        );
        assert!(plaintext.starts_with(b"WBGKEY03"));
        let fixture = Self {
            source,
            model,
            offer,
            history: export.successor_history().clone(),
            plaintext,
        };
        fixture.assert_accepted(&fixture.model, &fixture.history);
        let resealed = fixture.with_plaintext(&fixture.plaintext);
        assert!(snapshot(&resealed).eq(&snapshot(&fixture.model)));
        fixture.assert_accepted(&resealed, &fixture.history);
        fixture
    }

    fn pickle_end(&self) -> usize {
        let length = u32::from_be_bytes(
            self.plaintext[PICKLE_LENGTH..PICKLE_START]
                .try_into()
                .unwrap(),
        );
        let end = PICKLE_START + usize::try_from(length).unwrap();
        assert_eq!(end + 192, self.plaintext.len());
        end
    }

    fn with_plaintext(&self, plaintext: &[u8]) -> RepositoryContractModel {
        let state = self.model.identity_state().unwrap();
        let sealed = aead_seal(
            target_keys().ratchet,
            state.device_secrets_nonce().as_bytes(),
            plaintext,
            &private_aad(state),
        )
        .unwrap();
        let opened =
            Zeroizing::new(aead_open(target_keys().ratchet, &sealed, &private_aad(state)).unwrap());
        assert!(opened.as_slice().eq(plaintext));
        self.with_sealed(&sealed)
    }

    fn with_sealed(&self, sealed: &[u8]) -> RepositoryContractModel {
        let mut bytes = snapshot(&self.model);
        replace_once(
            &mut bytes,
            &length_prefixed(
                self.model
                    .identity_state()
                    .unwrap()
                    .sealed_device_secrets()
                    .as_bytes(),
            ),
            &length_prefixed(sealed),
        );
        decode_model(&self.model, &bytes)
    }

    fn assert_accepted(
        &self,
        model: &RepositoryContractModel,
        history: &CanonicalIdentityHistoryV2,
    ) {
        let before = snapshot(model);
        let mut owner = RecoveredDeviceUnlockV1::locked();
        for _ in 0..2 {
            owner
                .unlock(model, model.anchor(), Some(&target_keys()))
                .unwrap();
            assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
            assert_eq!(
                owner.local_device(),
                Some(self.offer.offer().pending_device())
            );
            assert_eq!(owner.identity_history(), Some(history));
            assert_eq!(
                owner.manifest(),
                Some(history.current_manifest().manifest())
            );
            assert!(snapshot(model).eq(&before));
            owner.lock();
            assert_cleared_recovered(&owner);
        }
    }

    fn assert_refused(&self, model: &RepositoryContractModel) {
        self.assert_refused_with_owner(model, RecoveredDeviceUnlockV1::locked());
    }

    fn assert_refused_with_owner(
        &self,
        model: &RepositoryContractModel,
        mut owner: RecoveredDeviceUnlockV1,
    ) {
        let before = snapshot(model);
        assert_eq!(
            owner.unlock(model, model.anchor(), Some(&target_keys())),
            Err(RecoveredDeviceError::Fenced)
        );
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert_cleared_recovered(&owner);
        owner.lock();
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert_eq!(
            owner.unlock(&self.model, self.model.anchor(), Some(&target_keys())),
            Err(RecoveredDeviceError::Fenced)
        );
        assert_cleared_recovered(&owner);
        assert!(snapshot(model).eq(&before));
    }

    fn assert_plaintext_refused(&self, plaintext: &[u8]) {
        self.assert_refused(&self.with_plaintext(plaintext));
    }

    fn extend_history(&self, action: TransitionAction) -> CanonicalIdentityHistoryV2 {
        let held = self.source.owner.unlocked.as_ref().unwrap();
        let current = self.history.current_manifest().manifest();
        let unsigned = DeviceTransitionV3::from_signed_parts(
            current.identity_root(),
            current.generation() + 1,
            current.manifest_hash(),
            held.roles.device,
            action,
            [0; 64],
            [0; 64],
        );
        let recovery = held
            .roles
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
        let author = held
            .roles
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
        let genesis = DeviceBoundManifestV1::from_genesis(self.history.genesis_manifest()).unwrap();
        let mut transitions = self.history.transitions().to_vec();
        transitions.push(signed);
        encode_identity_history_v2(&genesis, &transitions).unwrap()
    }

    fn with_history(&self, history: &CanonicalIdentityHistoryV2) -> RepositoryContractModel {
        let mut model = reopened(&self.model);
        let original = model.identity_state().unwrap().clone();
        let original_history = model.identity_history_state().unwrap().clone();
        let manifest = history.current_manifest().manifest();
        let predecessor = Some(
            OpaqueStateHandle::from_opaque_bytes(manifest.predecessor().unwrap().to_bytes())
                .unwrap(),
        );
        let (sealed_manifest, manifest_nonce, digest) = seal_identity_manifest(
            manifest,
            predecessor,
            self.offer.offer().pending_device(),
            &target_keys(),
        )
        .unwrap();
        let new_history = seal_identity_history_record_v2(history, &target_keys()).unwrap();
        let aad = device_secrets_aad(
            original.identity_commitment(),
            original.local_device_commitment(),
            manifest.generation(),
            digest,
            predecessor,
        );
        let private = sealed_state(
            &aead_seal(
                target_keys().ratchet,
                original.device_secrets_nonce().as_bytes(),
                &self.plaintext,
                &aad,
            )
            .unwrap(),
        )
        .unwrap();
        let replacement = IdentityStateRecord::new(
            original.identity_commitment(),
            original.local_device_commitment(),
            manifest.generation(),
            digest,
            predecessor,
            sealed_manifest,
            private,
            manifest_nonce,
            original.device_secrets_nonce(),
        )
        .unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
                RepositoryMutation::ClaimStateAeadNonce(new_history.history_nonce()),
            ],
        )
        .unwrap();
        model.transact(transaction).unwrap();
        let mut bytes = snapshot(&model);
        replace_once(
            &mut bytes,
            &identity_encoding(&original),
            &identity_encoding(&replacement),
        );
        replace_once(
            &mut bytes,
            &history_encoding(&original_history),
            &history_encoding(&new_history),
        );
        let model = decode_model(&model, &bytes);
        assert_eq!(
            open_identity_history_record_v2(&model, &target_keys()).unwrap(),
            *history
        );
        model
    }

    fn resign_installation(&self, plaintext: &mut [u8], manifest: &DeviceManifest) {
        let end = self.pickle_end();
        let seed = Zeroizing::new(plaintext[40..72].try_into().unwrap());
        let key = SigningKey::from_bytes(&seed);
        let mut statement = b"wobbegong.secure-v1.recovery-v2.install-authorization\0".to_vec();
        for value in [28_u16, 7, 27, 7, 26, 6] {
            statement.extend_from_slice(&value.to_be_bytes());
        }
        statement.extend_from_slice(&plaintext[end + 64..end + 128]);
        statement.extend_from_slice(&manifest.identity_root().to_bytes());
        statement.extend_from_slice(&manifest.generation().to_be_bytes());
        statement.extend_from_slice(&manifest.manifest_hash().to_bytes());
        statement.extend_from_slice(&plaintext[8..40]);
        let signature = key.sign(&statement).to_bytes();
        verify_device_authorization(
            manifest,
            self.offer.offer().pending_device(),
            &statement,
            signature,
        )
        .unwrap();
        plaintext[end + 128..].copy_from_slice(&signature);
    }
}

fn assert_cleared_recovered(owner: &RecoveredDeviceUnlockV1) {
    assert!(owner.manifest().is_none());
    assert!(owner.identity_history().is_none());
    assert!(owner.local_device().is_none());
}

fn private_aad(state: &IdentityStateRecord) -> Vec<u8> {
    device_secrets_aad(
        state.identity_commitment(),
        state.local_device_commitment(),
        state.manifest_generation(),
        state.manifest_digest(),
        state.predecessor_digest(),
    )
}

fn length_prefixed(value: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(value.len()).unwrap().to_be_bytes().to_vec();
    bytes.extend_from_slice(value);
    bytes
}

fn replace_once(bytes: &mut Vec<u8>, old: &[u8], new: &[u8]) {
    assert_ne!(old.len(), 0);
    let matches = bytes
        .windows(old.len())
        .enumerate()
        .filter_map(|(index, value)| value.eq(old).then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "one exact canonical fixture field required"
    );
    bytes.splice(matches[0]..matches[0] + old.len(), new.iter().copied());
}

fn decode_model(original: &RepositoryContractModel, bytes: &[u8]) -> RepositoryContractModel {
    let model = decode_snapshot_v1(bytes, original.profile())
        .expect("fixture must reach endpoint after canonical model validation");
    assert!(snapshot(&model).eq(bytes));
    model
}

fn identity_encoding(state: &IdentityStateRecord) -> Vec<u8> {
    let mut bytes = state.identity_commitment().as_bytes().to_vec();
    bytes.extend_from_slice(&state.local_device_commitment().as_bytes());
    bytes.extend_from_slice(&state.manifest_generation().to_be_bytes());
    bytes.extend_from_slice(&state.manifest_digest().as_bytes());
    if let Some(predecessor) = state.predecessor_digest() {
        bytes.push(1);
        bytes.extend_from_slice(&predecessor.as_bytes());
    } else {
        bytes.push(0);
    }
    bytes.extend_from_slice(&length_prefixed(state.sealed_manifest().as_bytes()));
    bytes.extend_from_slice(&length_prefixed(state.sealed_device_secrets().as_bytes()));
    bytes.extend_from_slice(&state.manifest_nonce().as_bytes());
    bytes.extend_from_slice(&state.device_secrets_nonce().as_bytes());
    bytes
}

fn history_encoding(state: &IdentityHistoryStateRecord) -> Vec<u8> {
    let mut bytes = state.identity_commitment().as_bytes().to_vec();
    bytes.extend_from_slice(&state.current_generation().to_be_bytes());
    bytes.extend_from_slice(&state.current_manifest_digest().as_bytes());
    bytes.extend_from_slice(&state.history_digest().as_bytes());
    bytes.extend_from_slice(&length_prefixed(state.sealed_history().as_bytes()));
    bytes.extend_from_slice(&state.history_nonce().as_bytes());
    bytes
}

fn receipt_encoding(claim: OpaqueStateHandle, result: &RecoveryImportHistoryResult) -> Vec<u8> {
    let mut bytes = claim.as_bytes().to_vec();
    bytes.extend_from_slice(&result.transfer_set_digest().as_bytes());
    bytes.extend_from_slice(&result.successor_history_digest().as_bytes());
    bytes.extend_from_slice(&result.imported_live_items().to_be_bytes());
    bytes.extend_from_slice(&result.imported_tombstones().to_be_bytes());
    bytes
}

#[test]
fn genuine_recovered_private_frame_has_exact_roles_and_read_only_reconstruction() {
    let fixture = Fixture::new();
    assert_eq!(&fixture.plaintext[..8], b"WBGKEY03");
    assert_eq!(
        fixture.plaintext.len(),
        268 + fixture.pickle_end() - PICKLE_START
    );
    fixture.assert_accepted(&reopened(&fixture.model), &fixture.history);
}

#[test]
fn failed_authenticated_revalidation_clears_a_genuinely_unlocked_owner_and_stays_fenced() {
    let fixture = Fixture::new();
    let mut owner = RecoveredDeviceUnlockV1::locked();
    owner
        .unlock(&fixture.model, fixture.model.anchor(), Some(&target_keys()))
        .unwrap();
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
    let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
    plaintext[0] ^= 1;
    fixture.assert_refused_with_owner(&fixture.with_plaintext(&plaintext), owner);
}

#[test]
fn authenticated_wrong_legacy_magic_all_prefixes_and_trailing_bytes_refuse() {
    let fixture = Fixture::new();
    // Magic substitution under genuine AEAD is not independent validation of
    // an entire legacy frame or a supported legacy migration.
    for magic in [
        b"WBGKEY01",
        b"WBGKEY02",
        b"WBGRSK01",
        b"WBGFDV01",
        b"WBGKEY04",
    ] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[..8].copy_from_slice(magic);
        fixture.assert_plaintext_refused(&plaintext);
    }
    for end in 0..fixture.plaintext.len() {
        fixture.assert_plaintext_refused(&fixture.plaintext[..end]);
    }
    for suffix in [&[0_u8][..], &[0, 1][..], &fixture.plaintext[..8]] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext.extend_from_slice(suffix);
        fixture.assert_plaintext_refused(&plaintext);
    }
}

#[test]
fn every_authenticated_private_role_device_claim_digest_and_proof_substitution_refuses() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let end = fixture.pickle_end();
    let donor_end = other.pickle_end();
    for (start, replacement) in [
        (8, &other.plaintext[8..40]),
        (40, &other.plaintext[40..72]),
        (end, &other.plaintext[donor_end..donor_end + 32]),
        (end + 32, &other.plaintext[donor_end + 32..donor_end + 64]),
        (end + 64, &other.plaintext[donor_end + 64..donor_end + 96]),
        (end + 96, &other.plaintext[donor_end + 96..donor_end + 128]),
        (end + 128, &other.plaintext[donor_end + 128..]),
    ] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        assert!(plaintext[start..start + replacement.len()].ne(replacement));
        plaintext[start..start + replacement.len()].copy_from_slice(replacement);
        fixture.assert_plaintext_refused(&plaintext);
    }
    for start in [8, 40, end, end + 32, end + 64, end + 96, end + 128] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[start..start + 32].fill(0);
        fixture.assert_plaintext_refused(&plaintext);
    }
}

#[test]
fn pickle_lengths_utf8_corruption_and_authenticated_foreign_account_refuse() {
    let fixture = Fixture::new();
    let other = Fixture::new();
    let end = fixture.pickle_end();
    let length = u32::try_from(end - PICKLE_START).unwrap();
    for invalid in [0, 1, length - 1, length + 1, u32::MAX] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[PICKLE_LENGTH..PICKLE_START].copy_from_slice(&invalid.to_be_bytes());
        fixture.assert_plaintext_refused(&plaintext);
    }
    for byte in [0xff, b'!'] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[PICKLE_START] = byte;
        fixture.assert_plaintext_refused(&plaintext);
    }
    let foreign = &other.plaintext[PICKLE_START..other.pickle_end()];
    assert!(foreign.ne(&fixture.plaintext[PICKLE_START..end]));
    let mut plaintext = Zeroizing::new(Vec::with_capacity(268 + foreign.len()));
    plaintext.extend_from_slice(&fixture.plaintext[..PICKLE_LENGTH]);
    plaintext.extend_from_slice(&u32::try_from(foreign.len()).unwrap().to_be_bytes());
    plaintext.extend_from_slice(foreign);
    plaintext.extend_from_slice(&fixture.plaintext[end..]);
    fixture.assert_plaintext_refused(&plaintext);
}

#[test]
fn valid_device_signatures_cannot_substitute_an_unretained_claim_or_transfer_digest() {
    let fixture = Fixture::new();
    let manifest = fixture.history.current_manifest().manifest();
    let mut positive = Zeroizing::new(fixture.plaintext.to_vec());
    fixture.resign_installation(&mut positive, manifest);
    assert!(positive.as_slice().eq(fixture.plaintext.as_slice()));
    fixture.assert_accepted(&fixture.with_plaintext(&positive), &fixture.history);
    for start in [fixture.pickle_end() + 64, fixture.pickle_end() + 96] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext[start] ^= 1;
        fixture.resign_installation(&mut plaintext, manifest);
        fixture.assert_plaintext_refused(&plaintext);
    }
}

#[test]
fn sealed_size_nonce_version_tag_and_every_private_aad_field_are_checked() {
    let fixture = Fixture::new();
    let state = fixture.model.identity_state().unwrap();
    for length in [16_384, 16_385] {
        let mut plaintext = Zeroizing::new(fixture.plaintext.to_vec());
        plaintext.resize(length, 0);
        let model = fixture.with_plaintext(&plaintext);
        assert_eq!(
            model
                .identity_state()
                .unwrap()
                .sealed_device_secrets()
                .as_bytes()
                .len(),
            length + 29
        );
        fixture.assert_refused(&model);
    }
    for malformed in 0..4 {
        let mut sealed = state.sealed_device_secrets().as_bytes().to_vec();
        match malformed {
            0 => sealed[0] = 2,
            1 => sealed.truncate(28),
            2 => sealed[1] ^= 1,
            3 => *sealed.last_mut().unwrap() ^= 1,
            _ => unreachable!(),
        }
        fixture.assert_refused(&fixture.with_sealed(&sealed));
    }
    let aad = private_aad(state);
    // One substitution per exact purpose/identity/device/generation/manifest/
    // predecessor-presence/predecessor field. Every changed AAD also has an
    // independently authenticated positive envelope under that changed AAD.
    let domain_len = b"wobbegong.secure-v1.device-secrets-aes256-gcm-siv\0".len();
    assert_eq!(aad.len(), domain_len + 137);
    for index in [
        0,
        domain_len,
        domain_len + 32,
        domain_len + 64,
        domain_len + 72,
        domain_len + 104,
        domain_len + 105,
    ] {
        let mut wrong_aad = aad.clone();
        wrong_aad[index] ^= 1;
        let sealed = aead_seal(
            target_keys().ratchet,
            state.device_secrets_nonce().as_bytes(),
            &fixture.plaintext,
            &wrong_aad,
        )
        .unwrap();
        let opened = Zeroizing::new(aead_open(target_keys().ratchet, &sealed, &wrong_aad).unwrap());
        assert!(opened.as_slice().eq(fixture.plaintext.as_slice()));
        fixture.assert_refused(&fixture.with_sealed(&sealed));
    }
}

#[test]
fn valid_same_identity_pickle_growth_crosses_private_bound_without_trailing_data() {
    let fixture = Fixture::new();
    let end = fixture.pickle_end();
    let encrypted = std::str::from_utf8(&fixture.plaintext[PICKLE_START..end]).unwrap();
    let pickle =
        vodozemac::olm::AccountPickle::from_encrypted(encrypted, target_keys().pickle).unwrap();
    let mut account = Account::from_pickle(pickle);
    let original_keys = account.identity_keys();
    for (additional_keys, oversized) in [(1, false), (256, true)] {
        account.generate_one_time_keys(additional_keys);
        let encrypted = account.pickle().encrypt(target_keys().pickle);
        let reopened_pickle =
            vodozemac::olm::AccountPickle::from_encrypted(&encrypted, target_keys().pickle)
                .unwrap();
        let reopened_account = Account::from_pickle(reopened_pickle);
        assert_eq!(reopened_account.identity_keys(), original_keys);
        let mut plaintext = Zeroizing::new(Vec::with_capacity(268 + encrypted.len()));
        plaintext.extend_from_slice(&fixture.plaintext[..PICKLE_LENGTH]);
        plaintext.extend_from_slice(&u32::try_from(encrypted.len()).unwrap().to_be_bytes());
        plaintext.extend_from_slice(encrypted.as_bytes());
        plaintext.extend_from_slice(&fixture.plaintext[end..]);
        assert_eq!(plaintext.len() > 16_384, oversized);
        assert!(plaintext.len() < 1024 * 1024);
        let model = fixture.with_plaintext(&plaintext);
        if oversized {
            fixture.assert_refused(&model);
        } else {
            fixture.assert_accepted(&model, &fixture.history);
        }
    }
}

#[test]
fn valid_later_enrollment_restores_using_original_installation_prefix_not_current_tip() {
    let fixture = Fixture::new();
    let (_, new_offer, _) = target();
    let extended = fixture.extend_history(TransitionAction::Enroll(Box::new(
        new_offer.offer().pending_credential().clone(),
    )));
    let model = fixture.with_history(&extended);
    fixture.assert_accepted(&model, &extended);
    let claim =
        handle_from(&fixture.plaintext[fixture.pickle_end() + 64..fixture.pickle_end() + 96]);
    let receipt = model.recovery_import_history_result(claim).unwrap();
    assert_ne!(
        receipt.successor_history_digest(),
        model.identity_history_state().unwrap().history_digest()
    );
    let altered = RecoveryImportHistoryResult::new(
        receipt.transfer_set_digest(),
        model.identity_history_state().unwrap().history_digest(),
        receipt.imported_live_items(),
        receipt.imported_tombstones(),
    )
    .unwrap();
    let mut bytes = snapshot(&model);
    replace_once(
        &mut bytes,
        &receipt_encoding(claim, receipt),
        &receipt_encoding(claim, &altered),
    );
    fixture.assert_refused(&decode_model(&model, &bytes));
    // A valid signature for today's manifest cannot replace the fixed install
    // proof over the enrollment prefix, even with a current authenticated AAD.
    let mut wrong_proof = Zeroizing::new(fixture.plaintext.to_vec());
    fixture.resign_installation(&mut wrong_proof, extended.current_manifest().manifest());
    let state = model.identity_state().unwrap();
    let sealed = aead_seal(
        target_keys().ratchet,
        state.device_secrets_nonce().as_bytes(),
        &wrong_proof,
        &private_aad(state),
    )
    .unwrap();
    let mut bytes = snapshot(&model);
    replace_once(
        &mut bytes,
        &length_prefixed(state.sealed_device_secrets().as_bytes()),
        &length_prefixed(&sealed),
    );
    fixture.assert_refused(&decode_model(&model, &bytes));
}

#[test]
fn authenticated_revocation_or_recovery_promotion_refuses_ordinary_device_unlock() {
    let fixture = Fixture::new();
    let device = fixture.offer.offer().pending_device();
    for action in [
        TransitionAction::Revoke(device),
        TransitionAction::SetRecoveryCapable {
            device_id: device,
            capable: true,
        },
    ] {
        let extended = fixture.extend_history(action);
        let record = extended
            .current_manifest()
            .manifest()
            .device(device)
            .unwrap();
        assert!(record.is_revoked() || record.is_recovery_capable());
        fixture.assert_refused(&fixture.with_history(&extended));
    }
}

#[test]
fn import_receipt_history_digest_and_presence_are_required_without_model_mutation() {
    let fixture = Fixture::new();
    let end = fixture.pickle_end();
    let claim = handle_from(&fixture.plaintext[end + 64..end + 96]);
    let receipt = fixture.model.recovery_import_history_result(claim).unwrap();
    let wrong_history = handle(221);
    assert_ne!(receipt.successor_history_digest(), wrong_history);
    let altered = RecoveryImportHistoryResult::new(
        receipt.transfer_set_digest(),
        wrong_history,
        receipt.imported_live_items(),
        receipt.imported_tombstones(),
    )
    .unwrap();
    let mut bytes = snapshot(&fixture.model);
    replace_once(
        &mut bytes,
        &receipt_encoding(claim, receipt),
        &receipt_encoding(claim, &altered),
    );
    fixture.assert_refused(&decode_model(&fixture.model, &bytes));
    let mut entry = 1_u32.to_be_bytes().to_vec();
    entry.extend_from_slice(&receipt_encoding(claim, receipt));
    let mut bytes = snapshot(&fixture.model);
    replace_once(&mut bytes, &entry, &0_u32.to_be_bytes());
    let missing = decode_model(&fixture.model, &bytes);
    assert!(missing.recovery_import_history_result(claim).is_none());
    assert!(missing.has_retired_recovery_offer(claim));
    fixture.assert_refused(&missing);
}

#[test]
fn missing_nonce_claim_is_an_earlier_snapshot_refusal_not_decoder_coverage() {
    let fixture = Fixture::new();
    let state = fixture.model.identity_state().unwrap();
    let old = identity_encoding(state);
    let absent = StateAeadNonce::from_opaque_bytes([0xe1; 12]).unwrap();
    assert!(!fixture.model.has_state_aead_nonce(absent));
    let altered = IdentityStateRecord::new(
        state.identity_commitment(),
        state.local_device_commitment(),
        state.manifest_generation(),
        state.manifest_digest(),
        state.predecessor_digest(),
        state.sealed_manifest().clone(),
        state.sealed_device_secrets().clone(),
        state.manifest_nonce(),
        absent,
    )
    .unwrap();
    let before = snapshot(&fixture.model);
    let mut bytes = before.clone();
    replace_once(&mut bytes, &old, &identity_encoding(&altered));
    assert!(matches!(
        decode_snapshot_v1(&bytes, fixture.model.profile()),
        Err(RepositoryError::InvalidSnapshotEncoding)
    ));
    assert!(snapshot(&fixture.model).eq(&before));
}

fn handle_from(bytes: &[u8]) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes(bytes.try_into().unwrap()).unwrap()
}
