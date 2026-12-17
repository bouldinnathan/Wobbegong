//! Synthetic authenticated-record adversaries, not a raw production key API.
use super::super::tests::{repository, storage_keys};
use super::*;
use wobbegong_secure_repository::{IdentityHistoryStateRecord, RepositoryError, SealedState};

const AUTHORITY_OFFSET: usize = 8 + 16 + 32 + 4 * 32 + 32;
const LENGTH_OFFSET: usize = AUTHORITY_OFFSET + AUTHORITY_SEALED_BYTES;
const PICKLE_OFFSET: usize = LENGTH_OFFSET + 4;

fn private_aad(state: &IdentityStateRecord) -> Vec<u8> {
    device_secrets_aad(
        state.identity_commitment(),
        state.local_device_commitment(),
        state.manifest_generation(),
        state.manifest_digest(),
        state.predecessor_digest(),
    )
}

fn initialized() -> (RepositoryContractModel, Zeroizing<Vec<u8>>) {
    let mut complete = repository();
    let expected = complete.anchor();
    initialize_first_device_v1(&mut complete, expected, &storage_keys()).unwrap();
    let state = complete.identity_state().unwrap();
    let plaintext = Zeroizing::new(
        aead_open(
            storage_keys().ratchet,
            state.sealed_device_secrets().as_bytes(),
            &private_aad(state),
        )
        .unwrap(),
    );
    assert!(plaintext.len() > PICKLE_OFFSET);
    (complete, plaintext)
}

fn authority_nonce(plaintext: &[u8]) -> StateAeadNonce {
    sealed_value_nonce(&sealed_state(&plaintext[AUTHORITY_OFFSET..LENGTH_OFFSET]).unwrap()).unwrap()
}

fn replace_private(
    original: &IdentityStateRecord,
    sealed: SealedState,
    nonce: StateAeadNonce,
) -> IdentityStateRecord {
    IdentityStateRecord::new(
        original.identity_commitment(),
        original.local_device_commitment(),
        original.manifest_generation(),
        original.manifest_digest(),
        original.predecessor_digest(),
        original.sealed_manifest().clone(),
        sealed,
        original.manifest_nonce(),
        nonce,
    )
    .unwrap()
}

fn reseal(source: &RepositoryContractModel, plaintext: &[u8]) -> IdentityStateRecord {
    // Keep the SAME identity/manifest/history as this private bundle.
    // A second identity here would make every adversary a false pass.
    let original = source.identity_state().unwrap();
    let nonce = state_aead_nonce().unwrap();
    let sealed = sealed_state(
        &aead_seal(
            storage_keys().ratchet,
            nonce.as_bytes(),
            plaintext,
            &private_aad(original),
        )
        .unwrap(),
    )
    .unwrap();
    let opened = Zeroizing::new(
        aead_open(
            storage_keys().ratchet,
            sealed.as_bytes(),
            &private_aad(original),
        )
        .unwrap(),
    );
    assert!(
        opened.as_slice() == plaintext,
        "synthetic reseal must authenticate the intended bundle"
    );
    replace_private(original, sealed, nonce)
}

fn assemble(
    identity: IdentityStateRecord,
    history: Option<IdentityHistoryStateRecord>,
    authority: Option<StateAeadNonce>,
) -> RepositoryContractModel {
    let mut result = repository();
    let mut mutations = vec![
        RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
        RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
    ];
    if let Some(authority) = authority {
        mutations.push(RepositoryMutation::ClaimStateAeadNonce(authority));
    }
    if let Some(history) = history {
        mutations.push(RepositoryMutation::ClaimStateAeadNonce(
            history.history_nonce(),
        ));
        mutations.push(RepositoryMutation::InitializeIdentityWithHistory { identity, history });
    } else {
        mutations.push(RepositoryMutation::InitializeIdentityState(identity));
    }
    let transaction =
        RepositoryTransaction::new_canonical(result.profile(), result.anchor(), mutations).unwrap();
    result.transact(transaction).unwrap();
    result
}

fn rebuilt(
    source: &RepositoryContractModel,
    plaintext: &[u8],
    authority: Option<StateAeadNonce>,
) -> RepositoryContractModel {
    assemble(
        reseal(source, plaintext),
        source.identity_history_state().cloned(),
        authority,
    )
}

fn positive_control(source: &RepositoryContractModel, plaintext: &[u8]) {
    let reconstructed = rebuilt(source, plaintext, Some(authority_nonce(plaintext)));
    let mut first = FirstDeviceUnlockV1::locked();
    let mut second = FirstDeviceUnlockV1::locked();
    first
        .unlock(source, source.anchor(), Some(&storage_keys()))
        .unwrap();
    second
        .unlock(
            &reconstructed,
            reconstructed.anchor(),
            Some(&storage_keys()),
        )
        .unwrap();
    assert!(
        first.manifest() == second.manifest(),
        "synthetic manifest control differs"
    );
    assert!(
        first.local_device() == second.local_device(),
        "synthetic device control differs"
    );
    assert!(
        first.deletion_commitment() == second.deletion_commitment(),
        "synthetic authority control differs"
    );
    assert_eq!(second.state(), FirstDeviceUnlockStateV1::Unlocked);
}

fn assert_fenced_from_unlocked(
    source: &RepositoryContractModel,
    malformed: &RepositoryContractModel,
) {
    let before = encode_snapshot_v1(malformed).unwrap();
    let healthy_before = encode_snapshot_v1(source).unwrap();
    let mut unlock = FirstDeviceUnlockV1::locked();
    unlock
        .unlock(source, source.anchor(), Some(&storage_keys()))
        .unwrap();
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Unlocked);
    assert!(
        unlock.manifest().is_some()
            && unlock.local_device().is_some()
            && unlock.deletion_commitment().is_some()
    );
    assert_eq!(
        unlock.unlock(malformed, malformed.anchor(), Some(&storage_keys())),
        Err(FirstDeviceError::Fenced)
    );
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(
        unlock.manifest().is_none()
            && unlock.local_device().is_none()
            && unlock.deletion_commitment().is_none()
    );
    unlock.lock();
    assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_eq!(
        unlock.unlock(source, source.anchor(), Some(&storage_keys())),
        Err(FirstDeviceError::Fenced)
    );
    assert!(
        unlock.manifest().is_none()
            && unlock.local_device().is_none()
            && unlock.deletion_commitment().is_none()
    );
    assert!(
        encode_snapshot_v1(malformed).unwrap() == before,
        "rejected restore mutated synthetic state"
    );
    assert!(
        encode_snapshot_v1(source).unwrap() == healthy_before,
        "rejected restore mutated healthy state"
    );
}

#[test]
fn authenticated_private_bundle_mutations_clear_all_previously_unlocked_roles() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    // Claim the original inner-authority nonce so malformed role tests cannot
    // all pass because of an unrelated missing nonce in the fixture.
    let authority = Some(authority_nonce(&valid));
    for offset in [
        0,
        8,
        24,
        56,
        88,
        120,
        152,
        184,
        LENGTH_OFFSET - 1,
        PICKLE_OFFSET,
    ] {
        let mut changed = Zeroizing::new(valid.to_vec());
        changed[offset] ^= 0x40;
        let malformed = rebuilt(&source, &changed, authority);
        assert_fenced_from_unlocked(&source, &malformed);
    }
    for seed in [56, 88, 120, 152] {
        let mut changed = Zeroizing::new(valid.to_vec());
        changed[seed..seed + 32].fill(0);
        assert_fenced_from_unlocked(&source, &rebuilt(&source, &changed, authority));
    }
}

#[test]
fn authenticated_private_lengths_and_invalid_pickle_refuse_without_effects() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    let authority = Some(authority_nonce(&valid));
    let mut variants = Vec::new();
    let mut huge = Zeroizing::new(valid.to_vec());
    huge[LENGTH_OFFSET..PICKLE_OFFSET].fill(255);
    variants.push(huge);
    let mut empty = Zeroizing::new(valid.to_vec());
    empty[LENGTH_OFFSET..PICKLE_OFFSET].fill(0);
    variants.push(empty);
    let mut utf8 = Zeroizing::new(valid.to_vec());
    utf8[PICKLE_OFFSET] = 255;
    variants.push(utf8);
    let mut trailing = Zeroizing::new(valid.to_vec());
    trailing.push(0);
    variants.push(trailing);
    variants.push(Zeroizing::new(valid[..valid.len() - 1].to_vec()));
    variants.push(Zeroizing::new(vec![0; MAX_PRIVATE_BYTES + 1]));
    for changed in variants {
        assert_fenced_from_unlocked(&source, &rebuilt(&source, &changed, authority));
    }
}

#[test]
fn valid_foreign_olm_pickle_and_authenticated_zero_authority_are_rejected() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    let mut foreign = Zeroizing::new(valid[..LENGTH_OFFSET].to_vec());
    let pickle = Account::new().pickle().encrypt(storage_keys().pickle);
    foreign.extend_from_slice(&u32::try_from(pickle.len()).unwrap().to_be_bytes());
    foreign.extend_from_slice(pickle.as_bytes());
    assert!(vodozemac::olm::AccountPickle::from_encrypted(&pickle, storage_keys().pickle).is_ok());
    assert_fenced_from_unlocked(
        &source,
        &rebuilt(&source, &foreign, Some(authority_nonce(&valid))),
    );

    let manifest = restore_identity_manifest(&source, source.anchor(), &storage_keys()).unwrap();
    let nonce = state_aead_nonce().unwrap();
    let aad = authority_aad(
        &source.anchor().writer_epoch().as_bytes(),
        manifest.manifest().identity_root(),
        manifest.local_device(),
    );
    let authority = aead_seal(
        storage_keys().content_wrap,
        nonce.as_bytes(),
        &[0; 32],
        &aad,
    )
    .unwrap();
    assert_eq!(authority.len(), AUTHORITY_SEALED_BYTES);
    let opened = Zeroizing::new(aead_open(storage_keys().content_wrap, &authority, &aad).unwrap());
    assert!(
        opened.as_slice() == [0; 32],
        "synthetic zero-authority fixture did not authenticate"
    );
    let mut changed = Zeroizing::new(valid.to_vec());
    changed[AUTHORITY_OFFSET..LENGTH_OFFSET].copy_from_slice(&authority);
    assert_fenced_from_unlocked(&source, &rebuilt(&source, &changed, Some(nonce)));
}

#[test]
fn missing_inner_authority_claim_fences_an_otherwise_authentic_bundle() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    let malformed = rebuilt(&source, &valid, None);
    assert!(!malformed.has_state_aead_nonce(authority_nonce(&valid)));
    assert_fenced_from_unlocked(&source, &malformed);
}

#[test]
fn missing_or_corrupted_history_clears_prior_unlock() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    let identity = source.identity_state().unwrap().clone();
    let authority = Some(authority_nonce(&valid));
    assert_fenced_from_unlocked(&source, &assemble(identity.clone(), None, authority));
    let history = source.identity_history_state().unwrap();
    let mut bytes = history.sealed_history().as_bytes().to_vec();
    let last = bytes.last_mut().unwrap();
    *last ^= 1;
    let changed = IdentityHistoryStateRecord::new(
        history.identity_commitment(),
        history.current_generation(),
        history.current_manifest_digest(),
        history.history_digest(),
        sealed_state(&bytes).unwrap(),
        history.history_nonce(),
    )
    .unwrap();
    assert_fenced_from_unlocked(&source, &assemble(identity, Some(changed), authority));
}

#[test]
fn private_nonce_metadata_substitution_cannot_retain_old_authority() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    let original = source.identity_state().unwrap();
    let wrong = state_aead_nonce().unwrap();
    assert_ne!(wrong, original.device_secrets_nonce());
    let identity = replace_private(original, original.sealed_device_secrets().clone(), wrong);
    let malformed = assemble(
        identity,
        source.identity_history_state().cloned(),
        Some(authority_nonce(&valid)),
    );
    assert_fenced_from_unlocked(&source, &malformed);
}

#[test]
fn missing_outer_nonce_claims_are_model_rejections_not_fake_restore_cases() {
    let (source, valid) = initialized();
    positive_control(&source, &valid);
    let identity = source.identity_state().unwrap();
    let history = source.identity_history_state().unwrap();
    let nonces = [
        identity.manifest_nonce(),
        identity.device_secrets_nonce(),
        history.history_nonce(),
    ];
    for omitted in 0..3 {
        let mutations = nonces
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != omitted)
            .map(|(_, nonce)| RepositoryMutation::ClaimStateAeadNonce(*nonce))
            .chain([
                RepositoryMutation::ClaimStateAeadNonce(authority_nonce(&valid)),
                RepositoryMutation::InitializeIdentityWithHistory {
                    identity: identity.clone(),
                    history: history.clone(),
                },
            ])
            .collect();
        let mut pristine = repository();
        let before = encode_snapshot_v1(&pristine).unwrap();
        let transaction =
            RepositoryTransaction::new_canonical(pristine.profile(), pristine.anchor(), mutations)
                .unwrap();
        assert_eq!(
            pristine.transact(transaction),
            Err(RepositoryError::InvalidIdentityHistoryState)
        );
        assert!(
            encode_snapshot_v1(&pristine).unwrap() == before,
            "invalid nonce transaction changed state"
        );
    }
}
