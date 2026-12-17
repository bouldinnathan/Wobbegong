//! Signed removal of another device by an unlocked first-device owner.

use super::{
    CanonicalIdentityHistoryV2, DeviceId, DeviceManifest, EvidenceStorageKeys, FirstDeviceError,
    FirstDeviceUnlockStateV1, FirstDeviceUnlockV1, RecoveryAuthoritySigner,
    RepositoryContractModel, RepositoryMutation, RepositoryTransaction, SourceRecoveryViewV2,
    StoreAnchor, restore_recovery_source, restore_roles, seal_identity_history_record_v2,
};
use wobbegong_secure_identity::TransitionAction;
use wobbegong_secure_repository::LocalIdentityHistoryAdvance;

impl FirstDeviceUnlockV1 {
    /// Revokes another device and returns the locally committed signed history.
    /// Repeating an already committed revocation returns the current history
    /// without signing or writing again. Peer application is a separate step.
    ///
    /// # Errors
    /// Refuses a locked or stale owner, the local or an unknown device, and an
    /// unverified or failed repository advance. A failed advance fences the
    /// handle and requires an authenticated reopen.
    pub fn revoke_lost_device_v2(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        lost_device: DeviceId,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<CanonicalIdentityHistoryV2, FirstDeviceError> {
        let known = self.begin_recovery_export()?;
        let (history, transaction) =
            prepare_revocation(repository, expected, lost_device, keys, &known)?;
        if let Some(transaction) = transaction {
            repository
                .transact(transaction)
                .map_err(|_| FirstDeviceError::CommitRejected)?;
        }
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        if *restored.history != history {
            return Err(FirstDeviceError::Fenced);
        }
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
        Ok(history)
    }
}

pub(super) fn prepare_revocation(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    lost_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
    known: &SourceRecoveryViewV2,
) -> Result<(CanonicalIdentityHistoryV2, Option<RepositoryTransaction>), FirstDeviceError> {
    let current = restore_recovery_source(repository, expected, keys, known)?;
    prepare_revocation_for_signer(
        repository,
        expected,
        &current.history,
        current.roles.recovery_signer(),
        lost_device,
        keys,
    )
}

pub(in crate::integration_evidence) fn prepare_revocation_for_signer(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    history: &CanonicalIdentityHistoryV2,
    signer: RecoveryAuthoritySigner<'_>,
    lost_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(CanonicalIdentityHistoryV2, Option<RepositoryTransaction>), FirstDeviceError> {
    let manifest = history.current_manifest().manifest();
    let authority = manifest
        .device(signer.device)
        .ok_or(FirstDeviceError::Fenced)?;
    if !authority.is_recovery_capable() || lost_device == signer.device {
        return Err(FirstDeviceError::InvalidState);
    }
    let device = manifest
        .device(lost_device)
        .ok_or(FirstDeviceError::InvalidState)?;
    if device.is_revoked() {
        return Ok((history.clone(), None));
    }

    let history =
        signer.sign_device_history_change(history, TransitionAction::Revoke(lost_device))?;
    let transaction = prepare_local_history_advance(
        repository,
        expected,
        manifest,
        &history,
        signer.device,
        keys,
    )?;
    Ok((history, Some(transaction)))
}

pub(super) fn prepare_local_history_advance(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    manifest: &DeviceManifest,
    history: &CanonicalIdentityHistoryV2,
    local_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<RepositoryTransaction, FirstDeviceError> {
    let (identity, manifest_nonce, secrets_nonce, previous_manifest) =
        super::super::recovery_delete::prepare_successor_identity_state(
            repository,
            manifest,
            history.current_manifest().manifest(),
            local_device,
            keys,
        )
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let previous_history = repository
        .identity_history_state()
        .ok_or(FirstDeviceError::InvalidState)?
        .history_digest();
    let sealed_history = seal_identity_history_record_v2(history, keys)
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let history_nonce = sealed_history.history_nonce();
    let advance = LocalIdentityHistoryAdvance::new(
        previous_manifest,
        previous_history,
        identity,
        sealed_history,
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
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
    .map_err(|_| FirstDeviceError::InvalidState)
}
