//! Local custody upgrade for a device that separately confirms a signed grant.

use super::{
    EvidenceStorageKeys, MAX_PRIVATE_BYTES, REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC,
    RecoveredDeviceError, RecoveredDeviceUnlockStateV1, RecoveredDeviceUnlockV1,
    RepositoryContractModel, RouteKem, StoreAnchor, UnlockedRecoveredRoles, restore_roles,
};
use crate::EndpointError;
use crate::integration_evidence::{
    RegisteredRecoveryExportCommitV2, RegisteredRecoveryExportRequestV2,
    device_bound_history::seal_identity_history_record_v2,
    first_device::{
        authority::{
            MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1, OpenedRecoveryAuthorityGrant, open_grant,
        },
        recovery_transition_proofs,
    },
    random_nonzero,
    recovery_delete::{
        device_bound_recovery::{
            PreparedRegisteredRecoveryExportV2, prepare_registered_recovery_export_transaction_v2,
        },
        prepare_successor_identity_state_with_secrets,
    },
};
use ed25519_dalek::Signer;
use hpke::{Serializable, kem::Kem as KemTrait};
use sha2::{Digest, Sha256};
use wobbegong_secure_recovery_wire::authority::{
    CanonicalRecoveryAuthorityOfferV1, MAX_RECOVERY_AUTHORITY_OFFER_BUCKETS_V1,
    RecoveryAuthorityOfferV1,
};
use wobbegong_secure_recovery_wire::{CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1};
use wobbegong_secure_repository::{
    LocalIdentityHistoryAdvance, RepositoryMutation, RepositoryTransaction,
};
use zeroize::Zeroizing;

pub(super) const PROMOTED_DEVICE_MAGIC: &[u8; 8] = b"WBGKEY04";

/// One unlocked device ceremony's ephemeral recipient key and exact offer.
/// Only the signed offer is available outside the endpoint.
pub struct PendingRecoveryAuthorityOfferV1 {
    offer: CanonicalRecoveryAuthorityOfferV1,
    private: <RouteKem as KemTrait>::PrivateKey,
}

impl PendingRecoveryAuthorityOfferV1 {
    /// Returns the signed request to show the recovery-capable device.
    #[must_use]
    pub const fn offer(&self) -> &CanonicalRecoveryAuthorityOfferV1 {
        &self.offer
    }
}

impl RecoveredDeviceUnlockV1 {
    /// Indicates whether this unlocked device has the separately granted authority.
    #[must_use]
    pub fn holds_recovery_authority(&self) -> bool {
        self.unlocked
            .as_ref()
            .is_some_and(|current| current.recovery_authority.is_some())
    }

    /// Uses separately granted authority to enroll another replacement device.
    /// A selection transfers eligible retained history. Without a selection,
    /// this enrolls the new device without contacts or messages.
    ///
    /// # Errors
    /// Refuses locked or ordinary devices, stale custody, and invalid offers.
    /// A failed or interrupted commit requires an authenticated reopen.
    pub fn export_recovery_with_authority_v2(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        current_bucket: u64,
        offer: &CanonicalRecoveryOfferV1,
        selection: Option<&CanonicalRecoverySelectionV1>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<RegisteredRecoveryExportCommitV2, RecoveredDeviceError> {
        let known = self
            .unlocked
            .as_ref()
            .ok_or(RecoveredDeviceError::Unavailable)?;
        if known.recovery_authority.is_none() {
            return Err(RecoveredDeviceError::Unavailable);
        }
        let current = restore_roles(repository, expected, keys)?;
        crate::integration_evidence::owned_dm::require_continuation(
            &known.history,
            known.roles.device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let prepared = prepare_recovery(
            repository,
            expected,
            &current,
            current_bucket,
            offer,
            selection,
            keys,
        )?;
        drop(current);
        self.unlocked = None;
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let committed = prepared
            .apply_to_model(repository)
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        if restored.recovery_authority.is_none() {
            return Err(RecoveredDeviceError::Fenced);
        }
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(committed)
    }

    /// Signs a short-lived request from the already enrolled ordinary device.
    ///
    /// # Errors
    /// Refuses absent or stale custody, existing recovery authority, invalid
    /// expiry and entropy failure. The offer is valid for this exact history.
    pub fn begin_recovery_authority_offer_v1(
        &self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        current_bucket: u64,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<PendingRecoveryAuthorityOfferV1, RecoveredDeviceError> {
        let current = self.restore_grant_recipient(repository, expected, keys)?;
        prepare_offer(&current, current_bucket)
    }

    /// Validates a grant and returns the exact digest to display for approval.
    ///
    /// # Errors
    /// Refuses a changed or expired request, wrong recipient or invalid grant.
    pub fn review_recovery_authority_grant_v1(
        &self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        pending: &PendingRecoveryAuthorityOfferV1,
        file: &[u8],
        current_bucket: u64,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<[u8; 32], RecoveredDeviceError> {
        let current = self.restore_grant_recipient(repository, expected, keys)?;
        validate_grant(&current, pending, file, current_bucket)?;
        Ok(Sha256::digest(file).into())
    }

    /// Commits exactly the reviewed authority and successor history together.
    ///
    /// # Errors
    /// Refuses stale custody, a changed file or an unauthenticated grant. After
    /// a failed or interrupted write, reopen to determine the retained state.
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_recovery_authority_grant_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        pending: PendingRecoveryAuthorityOfferV1,
        file: &[u8],
        approved_sha256: [u8; 32],
        current_bucket: u64,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<(), RecoveredDeviceError> {
        if file.len() > MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1
            || <[u8; 32]>::from(Sha256::digest(file)) != approved_sha256
        {
            return Err(RecoveredDeviceError::Fenced);
        }
        let current = self.restore_grant_recipient(repository, expected, keys)?;
        let grant = validate_grant(&current, &pending, file, current_bucket)?;
        let transaction = prepare_installation(repository, expected, keys, &current, &grant)?;
        self.unlocked = None;
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        repository
            .transact(transaction)
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        if !restored.recovery_authority.as_ref().is_some_and(|key| {
            key.verifying_key().to_bytes() == grant.authority.verifying_key().to_bytes()
        }) || *restored.history != grant.history
        {
            return Err(RecoveredDeviceError::Fenced);
        }
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(())
    }

    fn restore_grant_recipient(
        &self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
        let known = self
            .unlocked
            .as_ref()
            .ok_or(RecoveredDeviceError::Unavailable)?;
        let current = restore_roles(repository, expected, keys)?;
        if current.recovery_authority.is_some()
            || current.roles.device != known.roles.device
            || *current.history != *known.history
        {
            return Err(RecoveredDeviceError::Fenced);
        }
        Ok(current)
    }
}

pub(super) fn prepare_offer(
    current: &UnlockedRecoveredRoles,
    current_bucket: u64,
) -> Result<PendingRecoveryAuthorityOfferV1, RecoveredDeviceError> {
    let expiry = current_bucket
        .checked_add(MAX_RECOVERY_AUTHORITY_OFFER_BUCKETS_V1)
        .ok_or(RecoveredDeviceError::Fenced)?;
    let (private, public) = RouteKem::gen_keypair();
    let fields = RecoveryAuthorityOfferV1::for_device(
        &current.history,
        current.roles.device,
        public
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| RecoveredDeviceError::Fenced)?,
        random_nonzero().map_err(|_| RecoveredDeviceError::Fenced)?,
        current_bucket,
        expiry,
    )
    .map_err(|_| RecoveredDeviceError::Fenced)?;
    let signature = current
        .roles
        .authorization
        .sign(&fields.signing_bytes())
        .to_bytes();
    let offer = fields
        .authenticate(signature, &current.history, current_bucket)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(PendingRecoveryAuthorityOfferV1 { offer, private })
}

pub(super) fn prepare_recovery(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    current: &UnlockedRecoveredRoles,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    selection: Option<&CanonicalRecoverySelectionV1>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedRegisteredRecoveryExportV2, RecoveredDeviceError> {
    let authority = current
        .recovery_authority
        .as_ref()
        .ok_or(RecoveredDeviceError::Unavailable)?;
    let request = RegisteredRecoveryExportRequestV2::with_scope(
        expected,
        current_bucket,
        current.roles.device,
        offer,
        selection,
        keys,
    );
    prepare_registered_recovery_export_transaction_v2(
        repository,
        &request,
        |unsigned| recovery_transition_proofs(authority, &current.roles.authorization, unsigned),
        |statement| current.roles.authorization.sign(statement).to_bytes(),
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

pub(super) fn validate_grant(
    current: &UnlockedRecoveredRoles,
    pending: &PendingRecoveryAuthorityOfferV1,
    file: &[u8],
    current_bucket: u64,
) -> Result<OpenedRecoveryAuthorityGrant, RecoveredDeviceError> {
    if current.recovery_authority.is_some() || pending.offer.device() != current.roles.device {
        return Err(RecoveredDeviceError::Fenced);
    }
    open_grant(
        &pending.offer,
        &current.history,
        &pending.private,
        file,
        current_bucket,
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

pub(super) fn prepare_installation(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    current: &UnlockedRecoveredRoles,
    grant: &OpenedRecoveryAuthorityGrant,
) -> Result<RepositoryTransaction, RecoveredDeviceError> {
    let (identity, manifest_nonce, secrets_nonce, previous_manifest) =
        prepare_successor_identity_state_with_secrets(
            repository,
            current.history.current_manifest().manifest(),
            grant.history.current_manifest().manifest(),
            current.roles.device,
            keys,
            |plaintext| {
                if !plaintext.starts_with(REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC)
                    || plaintext.len() > MAX_PRIVATE_BYTES - 32
                {
                    return Err(EndpointError::RecoveryTransferRejected);
                }
                let mut promoted = Zeroizing::new(Vec::with_capacity(plaintext.len() + 32));
                promoted.extend_from_slice(PROMOTED_DEVICE_MAGIC);
                promoted.extend_from_slice(&plaintext[8..]);
                promoted.extend_from_slice(Zeroizing::new(grant.authority.to_bytes()).as_slice());
                *plaintext = promoted;
                Ok(())
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let previous_history = repository
        .identity_history_state()
        .ok_or(RecoveredDeviceError::Fenced)?
        .history_digest();
    let history = seal_identity_history_record_v2(&grant.history, keys)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let history_nonce = history.history_nonce();
    let advance =
        LocalIdentityHistoryAdvance::new(previous_manifest, previous_history, identity, history)
            .map_err(|_| RecoveredDeviceError::Fenced)?;
    RepositoryTransaction::new_canonical(
        repository.profile(),
        expected,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(manifest_nonce),
            RepositoryMutation::ClaimStateAeadNonce(secrets_nonce),
            RepositoryMutation::ClaimStateAeadNonce(history_nonce),
            RepositoryMutation::AdvanceLocalIdentityHistory(Box::new(advance)),
        ],
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}
