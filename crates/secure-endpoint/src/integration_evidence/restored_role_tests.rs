use super::*;
use crate::integration_evidence::device_bound_history::open_identity_history_record_v2;
use crate::integration_evidence::initialize_first_device_v1;
use crate::integration_evidence::tests::{repository, storage_keys};

#[test]
fn current_codecs_fit_separate_retention_and_restore_ceilings() {
    let (retained, working) = bounds();
    assert!(retained > MAX_IDENTITY_HISTORY_BYTES_V2 + MAX_LOCAL_OLM_ACCOUNT_BYTES);
    assert!(working > 128 * MAX_LOCAL_OLM_ACCOUNT_BYTES);
    assert!(retained <= RETAINED_BYTES);
    assert!(working <= WORKING_BYTES);
    check().unwrap();
}

#[test]
fn short_history_still_accounts_for_reserved_maximum_bytes() {
    let mut model = repository();
    let expected = model.anchor();
    initialize_first_device_v1(&mut model, expected, &storage_keys()).unwrap();
    let value = open_identity_history_record_v2(&model, &storage_keys()).unwrap();
    assert!(value.as_bytes().len() < MAX_IDENTITY_HISTORY_BYTES_V2);
    assert!(history() > MAX_IDENTITY_HISTORY_BYTES_V2);
    let wrapped = RestoredHistory::new(value);
    let copied: CanonicalIdentityHistoryV2 = wrapped.clone();
    assert_eq!(wrapped.as_bytes(), copied.as_bytes());
    drop(wrapped);
    assert_eq!(copied.current_manifest().manifest().generation(), 1);
}

#[test]
fn oversized_manifest_is_rejected_before_aead_open() {
    use crate::integration_evidence::{SEALED_VALUE_VERSION, restore_identity_manifest};
    use wobbegong_secure_repository::{
        IdentityStateRecord, RepositoryMutation, RepositoryTransaction, SealedState,
    };
    let mut source = repository();
    let expected = source.anchor();
    initialize_first_device_v1(&mut source, expected, &storage_keys()).unwrap();
    let old = source.identity_state().unwrap();
    let mut bytes = vec![0; MAX_CANONICAL_DEVICE_MANIFEST_BYTES + 30];
    bytes[0] = SEALED_VALUE_VERSION;
    bytes[1..13].copy_from_slice(&old.manifest_nonce().as_bytes());
    let identity = IdentityStateRecord::new(
        old.identity_commitment(),
        old.local_device_commitment(),
        old.manifest_generation(),
        old.manifest_digest(),
        old.predecessor_digest(),
        SealedState::from_sealed_bytes(&bytes).unwrap(),
        old.sealed_device_secrets().clone(),
        old.manifest_nonce(),
        old.device_secrets_nonce(),
    )
    .unwrap();
    let mut model = repository();
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(old.manifest_nonce()),
            RepositoryMutation::ClaimStateAeadNonce(old.device_secrets_nonce()),
            RepositoryMutation::InitializeIdentityState(identity),
        ],
    )
    .unwrap();
    model.transact(transaction).unwrap();
    // Invalid ciphertext would produce InvalidSessionState if decryption ran.
    assert!(matches!(
        restore_identity_manifest(&model, model.anchor(), &storage_keys()),
        Err(crate::EndpointError::RepositoryCommitFailure)
    ));
}
