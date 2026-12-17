//! Fixed V2 import ownership through native custody/commit, not caller admission.
use super::{
    CanonicalRegisteredRecoveryOfferV1, ContractCommit, EndpointError, EvidenceEffectDisposition,
    EvidenceStorageKeys, IdentityRoot, PreparedRegisteredRecoveryImport,
    RegisteredRecoveryImportCommit, RepositoryContractModel, RepositoryTransaction, StoreAnchor,
    prepare_registered_recovery_import_transaction_v2,
};
use crate::integration_evidence::{
    native_role_admission::{self, Reservation},
    restored_roles,
};

// Field order retires the sealed transaction before its workspace reservation,
// including when the containing custody future has never been polled again.
pub(in crate::integration_evidence) struct Prepared {
    value: PreparedRegisteredRecoveryImport,
    working: Reservation<'static>,
}

pub(in crate::integration_evidence) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    current_bucket: u64,
    verified_root: IdentityRoot,
    offer: &CanonicalRegisteredRecoveryOfferV1,
    chunks: &[Vec<u8>],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Prepared, EndpointError> {
    let working = native_role_admission::working().map_err(|()| EndpointError::RecoveryBounds)?;
    restored_roles::check_recovery_import().map_err(|()| EndpointError::RecoveryBounds)?;
    let value = prepare_registered_recovery_import_transaction_v2(
        repository,
        expected,
        current_bucket,
        verified_root,
        offer,
        chunks,
        keys,
    )?;
    if let Some(transaction) = &value.transaction {
        transaction
            .check_backing_limit_v1(restored_roles::WORKING_BYTES)
            .map_err(|_| EndpointError::RecoveryBounds)?;
    }
    let prepared = Prepared { value, working };
    prepared.check()?;
    Ok(prepared)
}

impl Prepared {
    pub(in crate::integration_evidence) fn check(&self) -> Result<(), EndpointError> {
        self.working
            .check_working()
            .map_err(|()| EndpointError::RecoveryBounds)
    }

    // Only the fixed native adapter may move this into its nested commit await.
    // Keep this owner alive until that await and final custody validation retire.
    pub(in crate::integration_evidence) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        self.check()?;
        match (self.value.disposition, self.value.transaction.take()) {
            (EvidenceEffectDisposition::Applied, Some(transaction)) => Ok(Some(transaction)),
            (EvidenceEffectDisposition::Duplicate, None) => Ok(None),
            _ => Err(EndpointError::RepositoryCommitFailure),
        }
    }

    pub(in crate::integration_evidence) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<RegisteredRecoveryImportCommit, EndpointError> {
        self.check()?;
        if self.value.transaction.is_some()
            || !matches!(
                (self.value.disposition, commit),
                (EvidenceEffectDisposition::Applied, Some(_))
                    | (EvidenceEffectDisposition::Duplicate, None)
            )
        {
            return Err(EndpointError::RepositoryCommitFailure);
        }
        Ok(self.value.into_commit(commit))
    }
}
