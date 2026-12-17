//! Fixed native recovery-offer ownership; no caller budget or commit provider.
use super::{
    CanonicalRegisteredRecoveryOfferV1, EndpointError, EvidenceStorageKeys,
    NativeRecoveryDeleteEvidenceError, PreparedRegisteredRecoveryOffer,
    RegisteredRecoveryOfferCommit, RepositoryContractModel, StoreAnchor,
    prepare_registered_recovery_offer_v1,
};
use crate::integration_evidence::native_role_admission::{self, Reservation};
use wobbegong_secure_repository_linux::{EvidenceAnchor, LinuxEncryptedRepository};

// Declaration order also governs cleanup when a containing future is unpolled.
pub(super) struct Prepared {
    value: PreparedRegisteredRecoveryOffer,
    working: Reservation<'static>,
}

pub(super) struct Committed {
    value: RegisteredRecoveryOfferCommit,
    working: Reservation<'static>,
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    current_bucket: u64,
    expiry_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Prepared, EndpointError> {
    let working = native_role_admission::working().map_err(|()| EndpointError::RecoveryBounds)?;
    let value = prepare_registered_recovery_offer_v1(
        repository,
        expected,
        current_bucket,
        expiry_bucket,
        keys,
    )?;
    working
        .check_working()
        .map_err(|()| EndpointError::RecoveryBounds)?;
    Ok(Prepared { value, working })
}

impl Prepared {
    pub(super) async fn commit(
        self,
        repository: &mut LinuxEncryptedRepository,
        expected: EvidenceAnchor,
    ) -> Result<Committed, NativeRecoveryDeleteEvidenceError> {
        // Nested commit data retires before this earlier declared reservation.
        let working = self.working;
        let prepared = self.value;
        check(&working)?;
        let committed = repository
            .commit_transaction(expected, prepared.transaction)
            .await
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        check(&working)?;
        Ok(Committed {
            value: RegisteredRecoveryOfferCommit {
                contract_commit: committed.contract_commit(),
                offer: prepared.offer,
            },
            working,
        })
    }
}

impl Committed {
    pub(super) const fn offer(&self) -> &CanonicalRegisteredRecoveryOfferV1 {
        &self.value.offer
    }

    pub(super) const fn working(&self) -> &Reservation<'static> {
        &self.working
    }

    pub(super) fn finish(
        self,
    ) -> Result<RegisteredRecoveryOfferCommit, NativeRecoveryDeleteEvidenceError> {
        check(&self.working)?;
        Ok(self.value)
    }
}

fn check(working: &Reservation<'_>) -> Result<(), NativeRecoveryDeleteEvidenceError> {
    working
        .check_working()
        .map_err(|()| NativeRecoveryDeleteEvidenceError::Endpoint(EndpointError::RecoveryBounds))
}

#[cfg(test)]
#[path = "native_recovery_offer_admission_tests.rs"]
mod tests;
