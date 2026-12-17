//! Fixed export ownership through custody, commit, restoration and publication.
use super::{
    EvidenceStorageKeys, FirstDeviceError, NativeFirstDeviceError, SourceRecoveryViewV2,
    UnlockedRoles, prepare_source_recovery_export,
};
use crate::integration_evidence::{
    RegisteredRecoveryExportCommitV2,
    native_role_admission::{self, Reservation},
    recovery_delete::device_bound_recovery::PreparedRegisteredRecoveryExportV2,
    restored_roles,
};
use wobbegong_secure_recovery_wire::{CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1};
use wobbegong_secure_repository::{
    ContractCommit, RepositoryContractModel, RepositoryTransaction, StoreAnchor,
};
use wobbegong_secure_repository_linux::LinuxEncryptedRepository;

// The prepared data retires before its reservation, including cancellation.
pub(super) struct Prepared {
    value: PreparedRegisteredRecoveryExportV2,
    working: Reservation<'static>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    selection: Option<&CanonicalRecoverySelectionV1>,
    keys: &EvidenceStorageKeys<'_>,
    known: &SourceRecoveryViewV2,
) -> Result<Prepared, FirstDeviceError> {
    let working = native_role_admission::working().map_err(|()| FirstDeviceError::InvalidState)?;
    restored_roles::check_recovery_export().map_err(|()| FirstDeviceError::InvalidState)?;
    let value = prepare_source_recovery_export(
        repository,
        expected,
        current_bucket,
        offer,
        selection,
        keys,
        known,
    )?;
    value
        .check_native_preparation()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let prepared = Prepared { value, working };
    prepared.check()?;
    Ok(prepared)
}

impl Prepared {
    pub(super) fn check(&self) -> Result<(), FirstDeviceError> {
        self.working
            .check_working()
            .map_err(|()| FirstDeviceError::InvalidState)
    }

    // The native adapter keeps this owner alive across its nested commit await.
    pub(super) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, FirstDeviceError> {
        self.check()?;
        self.value
            .take_transaction()
            .map_err(|_| FirstDeviceError::CommitRejected)
    }

    pub(super) fn restore_roles(
        &self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<UnlockedRoles, FirstDeviceError> {
        self.check()?;
        let retained = native_role_admission::retained_under_work(&self.working)
            .map_err(|()| FirstDeviceError::InvalidState)?;
        let mut roles = super::restore_roles(repository, expected, keys)?;
        roles
            .history
            .retain(retained)
            .map_err(|()| FirstDeviceError::InvalidState)?;
        self.check()?;
        Ok(roles)
    }

    pub(super) async fn restore_custodied(
        &self,
        repository: &mut LinuxEncryptedRepository,
    ) -> Result<UnlockedRoles, NativeFirstDeviceError> {
        self.check().map_err(NativeFirstDeviceError::Endpoint)?;
        let expected = repository.anchor();
        let roles = repository
            .with_endpoint_wrapping_keys(expected, |model, keys| {
                let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                    .map_err(|_| FirstDeviceError::Fenced)?;
                self.restore_roles(model, expected.as_store_anchor(), &keys)
                    .map_err(|_| FirstDeviceError::Fenced)
            })
            .await
            .map_err(NativeFirstDeviceError::Storage)?
            .map_err(NativeFirstDeviceError::Endpoint)?;
        self.check().map_err(NativeFirstDeviceError::Endpoint)?;
        Ok(roles)
    }

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<RegisteredRecoveryExportCommitV2, FirstDeviceError> {
        self.check()?;
        self.value
            .into_native_commit(commit)
            .map_err(|_| FirstDeviceError::CommitRejected)
    }
}
