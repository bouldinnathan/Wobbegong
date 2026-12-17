//! Custodied native target recovery; no caller wrapping key or unlock permit.

#[cfg(test)]
#[path = "native_pending_restore_tests.rs"]
mod malformed_tests;

use super::super::{
    NativeRecoveryDeleteEvidenceError, REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN,
    REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN, REGISTERED_RECOVERY_TARGET_SECRETS_MAGIC,
    RegisteredRecoveryOfferCommit, RegisteredRecoveryReviewV2, append_public_role_keys,
    check_pending_offer_backing, native_offer_admission, registered_pending_aad,
};
use super::{
    CanonicalRegisteredRecoveryOfferV1, CanonicalRegisteredRecoverySelectionV1, EndpointError,
    EvidenceDecoder, EvidenceStorageKeys, RegisteredRecoveryImportCommit, RepositoryContractModel,
    RouteKem, StoreAnchor, VerifiedContact, aead_open, native_import_admission,
    registered_claim_handle, sealed_value_nonce,
};
use crate::integration_evidence::native_role_admission;
use crate::native_device_recovery_review::{
    NativeDeviceRecoveryReviewError,
    review_registered_recovery_v2_custodied_native as review_native,
};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{Deserializable, Serializable, kem::Kem as KemTrait};
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DevicePublicKeys, IdentityRoot, SafetyCode,
};
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, RecoveryOfferV1, encode_recovery_offer_v1,
    recovery_offer_authorization_statement_v1,
};
use wobbegong_secure_repository_linux::LinuxEncryptedRepository;
use zeroize::Zeroizing;

/// Reviews a registered source history against the native store's current
/// custodied keys and anchor without exporting, signing, or mutating recovery
/// state. The returned projection is suitable for the user's source-approval
/// screen; the export operation must still revalidate at commit time.
///
/// # Errors
///
/// Refuses stale anchors, missing custody/history, expired offers, invalid
/// source authority, an enrolled target, or a selection bound to another offer.
pub async fn review_registered_recovery_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    source_device: DeviceId,
    current_bucket: u64,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    selection: &CanonicalRegisteredRecoverySelectionV1,
) -> Result<RegisteredRecoveryReviewV2, NativeRecoveryDeleteEvidenceError> {
    review_native(
        repository,
        expected,
        source_device,
        current_bucket,
        offer,
        selection,
    )
    .await
    .map_err(|error| match error {
        NativeDeviceRecoveryReviewError::Endpoint(error) => {
            NativeRecoveryDeleteEvidenceError::Endpoint(error)
        }
        NativeDeviceRecoveryReviewError::Storage(error) => {
            NativeRecoveryDeleteEvidenceError::Storage(error)
        }
    })
}

/// Registers a target-first offer using only this native store's custodied keys.
///
/// A cancelled/uncertain commit must be reopened and reconciled with
/// [`restore_recovery_offer_v2_custodied_native`], never blindly regenerated.
/// Registration alone is not an account unlock or product durability claim.
///
/// # Errors
/// Refuses stale anchors, unavailable/missing custody, existing pending/identity
/// state, invalid expiry or failed/uncertain commit. No offer escapes before a
/// post-commit native custody check and exact pending-role reconstruction.
pub async fn register_recovery_offer_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    current_bucket: u64,
    expiry_bucket: u64,
) -> Result<RegisteredRecoveryOfferCommit, NativeRecoveryDeleteEvidenceError> {
    let native = repository.anchor();
    if native.as_store_anchor() != expected {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let prepared = repository
        .with_endpoint_wrapping_keys(native, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])?;
            native_offer_admission::prepare(model, expected, current_bucket, expiry_bucket, &keys)
        })
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
    #[cfg(all(test, target_os = "linux"))]
    crate::integration_evidence::recovery_faults::checkpoint(
        crate::integration_evidence::recovery_faults::Point::OfferPrepared,
    )
    .await;
    let committed = prepared.commit(repository, native).await?;
    #[cfg(all(test, target_os = "linux"))]
    crate::integration_evidence::recovery_faults::checkpoint(
        crate::integration_evidence::recovery_faults::Point::OfferCommitted,
    )
    .await;
    let after = repository.anchor().as_store_anchor();
    let restored = restore_offer_with_work(repository, after, committed.working()).await?;
    if &restored != committed.offer() {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RecoveryTransferRejected,
        ));
    }
    #[cfg(all(test, target_os = "linux"))]
    crate::integration_evidence::recovery_faults::checkpoint(
        crate::integration_evidence::recovery_faults::Point::OfferChecked,
    )
    .await;
    let mut result = committed.finish()?;
    result.offer = restored;
    Ok(result)
}

/// Reconstructs exactly the already committed pending offer after lost delivery.
///
/// This is explicit historical reconciliation, including after expiry; a source
/// still rejects a fresh export to an expired offer. No new random material,
/// identity, nonce claim or transaction is generated. Retired/imported targets
/// cannot recover erased pending roles through this API.
///
/// # Errors
/// Refuses stale anchors, missing/retired pending state, any failed private-role,
/// nonce/claim/metadata binding, legacy missing custody, or native custody loss.
pub async fn restore_recovery_offer_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
) -> Result<CanonicalRecoveryOfferV1, NativeRecoveryDeleteEvidenceError> {
    let working = native_role_admission::working()
        .map_err(|()| NativeRecoveryDeleteEvidenceError::Endpoint(EndpointError::RecoveryBounds))?;
    restore_offer_with_work(repository, expected, &working).await
}

async fn restore_offer_with_work(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    working: &native_role_admission::Reservation<'_>,
) -> Result<CanonicalRecoveryOfferV1, NativeRecoveryDeleteEvidenceError> {
    working
        .check_working()
        .map_err(|()| NativeRecoveryDeleteEvidenceError::Endpoint(EndpointError::RecoveryBounds))?;
    let native = repository.anchor();
    if native.as_store_anchor() != expected {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let offer = repository
        .with_endpoint_wrapping_keys(native, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])?;
            restore_pending_offer(model, expected, &keys)
        })
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
    working
        .check_working()
        .map_err(|()| NativeRecoveryDeleteEvidenceError::Endpoint(EndpointError::RecoveryBounds))?;
    Ok(offer)
}

/// Summarizes a transfer addressed to this replacement device before import.
///
/// The result is for display and comparison with the trusted source. The
/// independently verified account is still required at import.
///
/// # Errors
/// Refuses stale anchors, missing custody, expired or consumed offers, and
/// transfers that fail authentication for the pending local device.
pub async fn review_recovery_transfer_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    exact_chunks: &[Vec<u8>],
) -> Result<super::RegisteredRecoveryTargetReviewV2, NativeRecoveryDeleteEvidenceError> {
    let native = repository.anchor();
    if native.as_store_anchor() != expected {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    repository
        .with_endpoint_wrapping_keys(native, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])?;
            super::review_registered_target_transfer(
                model,
                expected,
                current_bucket,
                offer,
                exact_chunks,
                &keys,
            )
        })
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)
}

/// Imports the exact transfer that the replacement reviewed.
///
/// Call after the user confirms the review using an independently verified
/// account root. The underlying import rechecks the pending offer and store
/// before installing the transfer.
///
/// # Errors
/// Rejects a different account or transfer, plus all errors returned by
/// [`import_registered_recovery_transfer_v2_custodied_native`].
#[allow(clippy::too_many_arguments)]
pub async fn confirm_recovery_transfer_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    current_bucket: u64,
    review: &super::RegisteredRecoveryTargetReviewV2,
    verified_account: VerifiedContact,
    offer: &CanonicalRecoveryOfferV1,
    exact_chunks: &[Vec<u8>],
) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
    review
        .verify_confirmation(verified_account, exact_chunks)
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
    import_registered_recovery_transfer_v2_custodied_native(
        repository,
        expected,
        current_bucket,
        verified_account,
        offer,
        exact_chunks,
    )
    .await
}

/// Installs the exact reviewed transfer after a separate account-code comparison.
///
/// The user supplies the full code from a trusted source device. The target
/// never takes the expected code from the received transfer.
///
/// # Errors
/// Rejects an account-code mismatch or changed transfer and all native import errors.
pub async fn confirm_recovery_transfer_with_account_code_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    current_bucket: u64,
    review: &super::RegisteredRecoveryTargetReviewV2,
    compared_account_code: SafetyCode,
    offer: &CanonicalRecoveryOfferV1,
    exact_chunks: &[Vec<u8>],
) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
    let verified_root = review
        .verify_compared_account_code(compared_account_code, exact_chunks)
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
    import_confirmed_recovery_transfer(
        repository,
        expected,
        current_bucket,
        verified_root,
        offer,
        exact_chunks,
    )
    .await
}

/// Authenticates and atomically installs one versioned transfer using native custody.
///
/// No caller key or boolean account confirmation is accepted. The root must be
/// independently verified. Pending secrets retire in the same transaction as
/// identity/history/content; exact duplicates are custody-checked reconciliation.
/// This returns an import result, never a recovered-device unlock capability.
///
/// # Errors
/// Refuses stale anchors, wrong verified root, malformed/old/mixed chunks,
/// missing custody, failed authentication and uncertain native commits. A
/// successful result requires a final check of the current native custody.
pub async fn import_registered_recovery_transfer_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    current_bucket: u64,
    verified_account: VerifiedContact,
    offer: &CanonicalRecoveryOfferV1,
    exact_chunks: &[Vec<u8>],
) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
    import_confirmed_recovery_transfer(
        repository,
        expected,
        current_bucket,
        verified_account.identity_root(),
        offer,
        exact_chunks,
    )
    .await
}

async fn import_confirmed_recovery_transfer(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    current_bucket: u64,
    verified_root: IdentityRoot,
    offer: &CanonicalRecoveryOfferV1,
    exact_chunks: &[Vec<u8>],
) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
    let native = repository.anchor();
    if native.as_store_anchor() != expected {
        return Err(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }
    let mut prepared = repository
        .with_endpoint_wrapping_keys(native, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])?;
            native_import_admission::prepare(
                model,
                expected,
                current_bucket,
                verified_root,
                offer,
                exact_chunks,
                &keys,
            )
        })
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
    #[cfg(all(test, target_os = "linux"))]
    crate::integration_evidence::recovery_faults::checkpoint(
        crate::integration_evidence::recovery_faults::Point::ImportPrepared,
    )
    .await;
    let commit = if let Some(transaction) = prepared
        .take_transaction()
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?
    {
        let committed = repository
            .commit_transaction(native, transaction)
            .await
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?
            .contract_commit();
        prepared
            .check()
            .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
        #[cfg(all(test, target_os = "linux"))]
        crate::integration_evidence::recovery_faults::checkpoint(
            crate::integration_evidence::recovery_faults::Point::ImportCommitted,
        )
        .await;
        Some(committed)
    } else {
        None
    };
    repository
        .verify_secure_state(repository.anchor())
        .await
        .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
    prepared
        .check()
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)?;
    #[cfg(all(test, target_os = "linux"))]
    crate::integration_evidence::recovery_faults::checkpoint(
        crate::integration_evidence::recovery_faults::Point::ImportChecked,
    )
    .await;
    prepared
        .finish(commit)
        .map_err(NativeRecoveryDeleteEvidenceError::Endpoint)
}

// All fields are recovered from the retained, independently wrapped pending
// secret, not from a directory/offer supplied by an unauthenticated sender.
// Ed25519 signing here only reproduces the fixed credential and schema-19 offer
// statements; compare the exact retained claim before returning public bytes.
#[allow(clippy::too_many_lines)]
fn restore_pending_offer(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CanonicalRecoveryOfferV1, EndpointError> {
    model
        .verify_anchor(expected)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let pending = model
        .pending_recovery_offer()
        .ok_or(EndpointError::RecoveryUnavailable)?;
    if model.identity_state().is_some()
        || model.has_retired_recovery_offer(pending.claim())
        || !model.has_state_aead_nonce(pending.target_secrets_nonce())
        || !model.has_state_aead_nonce(pending.wrapped_key_nonce())
        || sealed_value_nonce(pending.sealed_target_secrets())? != pending.target_secrets_nonce()
        || sealed_value_nonce(pending.wrapped_target_secret_key())? != pending.wrapped_key_nonce()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    check_pending_offer_backing(pending)?;
    let key = Zeroizing::new(aead_open(
        keys.ratchet,
        pending.wrapped_target_secret_key().as_bytes(),
        &registered_pending_aad(
            REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN,
            pending.claim(),
            pending.target_store_commitment(),
            pending.expiry_bucket(),
        ),
    )?);
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(
        key.as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
    );
    let plaintext = Zeroizing::new(aead_open(
        &key,
        pending.sealed_target_secrets().as_bytes(),
        &registered_pending_aad(
            REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN,
            pending.claim(),
            pending.target_store_commitment(),
            pending.expiry_bucket(),
        ),
    )?);
    let mut decoder = EvidenceDecoder::new(&plaintext);
    if decoder.take(8)? != REGISTERED_RECOVERY_TARGET_SECRETS_MAGIC {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let device_bytes = decoder.array::<32>()?;
    if device_bytes == [0; 32] {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let device = DeviceId::from_bytes(device_bytes);
    let recipient_seed = Zeroizing::new(decoder.array::<32>()?);
    let recipient = <RouteKem as KemTrait>::PrivateKey::from_bytes(recipient_seed.as_slice())
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let recipient_public = decoder.array::<32>()?;
    let challenge = decoder.array::<32>()?;
    let authorization_seed = Zeroizing::new(decoder.array::<32>()?);
    let authorization = SigningKey::from_bytes(&authorization_seed);
    let olm_len = usize::try_from(decoder.u32()?).map_err(|_| EndpointError::RecoveryBounds)?;
    let encrypted_olm = std::str::from_utf8(decoder.take(olm_len)?)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let pickle = vodozemac::olm::AccountPickle::from_encrypted(encrypted_olm, keys.pickle)
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let olm = vodozemac::olm::Account::from_pickle(pickle);
    let mls_seed = Zeroizing::new(decoder.array::<32>()?);
    let mls = SigningKey::from_bytes(&mls_seed);
    let route_seed = Zeroizing::new(decoder.array::<32>()?);
    let route = <RouteKem as KemTrait>::PrivateKey::from_bytes(route_seed.as_slice())
        .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if !decoder.finished()
        || recipient_public != pending.recipient_key()
        || challenge != pending.challenge()
        || RouteKem::sk_to_pk(&recipient).to_bytes().as_slice() != recipient_public
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    let public = DevicePublicKeys::from_bytes(
        authorization.verifying_key().to_bytes(),
        olm.curve25519_key().to_bytes(),
        *olm.ed25519_key().as_bytes(),
        mls.verifying_key().to_bytes(),
        RouteKem::sk_to_pk(&route)
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| EndpointError::RecoveryTransferRejected)?,
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&device.to_bytes());
    append_public_role_keys(&mut statement, &public);
    let credential = DeviceCredential::from_signed_parts(
        device,
        public,
        authorization.sign(&statement).to_bytes(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let statement = recovery_offer_authorization_statement_v1(
        &credential,
        recipient_public,
        challenge,
        pending.target_store_commitment().as_bytes(),
        pending.expiry_bucket(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let offer = RecoveryOfferV1::from_signed_parts(
        credential,
        recipient_public,
        challenge,
        pending.target_store_commitment().as_bytes(),
        pending.expiry_bucket(),
        authorization.sign(&statement).to_bytes(),
    )
    .map_err(|_| EndpointError::RecoveryTransferRejected)?;
    let canonical =
        encode_recovery_offer_v1(&offer).map_err(|_| EndpointError::RecoveryTransferRejected)?;
    if registered_claim_handle(&canonical)? != pending.claim() {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_evidence::register_recovery_offer_v1;
    use crate::integration_evidence::tests::{repository, storage_keys};
    use wobbegong_secure_repository::encode_snapshot_v1;

    #[test]
    fn pending_reconstruction_is_exact_read_only_and_rejects_stale_anchor_and_wrong_keys() {
        let mut model = repository();
        let before = model.anchor();
        let keys = storage_keys();
        assert!(restore_pending_offer(&model, before, &keys).is_err());
        let registration =
            register_recovery_offer_v1(&mut model, before, 500, 1_000, &keys).unwrap();
        let expected = model.anchor();
        let snapshot = encode_snapshot_v1(&model).unwrap();
        for _ in 0..3 {
            assert_eq!(
                restore_pending_offer(&model, expected, &keys).unwrap(),
                *registration.offer()
            );
        }
        assert!(restore_pending_offer(&model, before, &keys).is_err());
        let wrong = [0x91; 32];
        let wrong_pickle =
            EvidenceStorageKeys::new(&wrong, keys.ratchet, keys.content_wrap).unwrap();
        let wrong_ratchet =
            EvidenceStorageKeys::new(keys.pickle, &wrong, keys.content_wrap).unwrap();
        assert!(restore_pending_offer(&model, expected, &wrong_pickle).is_err());
        assert!(restore_pending_offer(&model, expected, &wrong_ratchet).is_err());
        assert_eq!(encode_snapshot_v1(&model).unwrap(), snapshot);
    }
}
