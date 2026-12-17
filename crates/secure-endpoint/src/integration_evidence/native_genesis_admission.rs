//! Fixed native genesis preparation/commit ownership, never caller admission.
use super::{
    EvidenceStorageKeys, FirstDeviceError, FirstDeviceInitializationV1, NativeFirstDeviceError,
    PreparedFirstDevice, os_entropy, prepare_first_device,
};
use crate::integration_evidence::native_role_admission::{self, Reservation};
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};
use wobbegong_secure_repository_linux::{EvidenceAnchor, LinuxEncryptedRepository};

// Fields drop in declaration order, including when a future was never polled.
// The prepared ciphertext and mutation backing retire before the work lease.
pub(super) struct Prepared {
    value: PreparedFirstDevice,
    working: Reservation<'static>,
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Prepared, FirstDeviceError> {
    let working = native_role_admission::working().map_err(|()| FirstDeviceError::InvalidState)?;
    let value = prepare_first_device(repository, expected, keys, &mut os_entropy)?;
    working
        .check_working()
        .map_err(|()| FirstDeviceError::InvalidState)?;
    Ok(Prepared { value, working })
}

impl Prepared {
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn test_identity(
        &self,
    ) -> (
        wobbegong_secure_identity::IdentityRoot,
        wobbegong_secure_identity::DeviceId,
    ) {
        (self.value.identity, self.value.device)
    }

    pub(super) async fn commit_native(
        self,
        repository: &mut LinuxEncryptedRepository,
        expected: EvidenceAnchor,
    ) -> Result<FirstDeviceInitializationV1, NativeFirstDeviceError> {
        // Declare work before the moved transaction so cancellation retires
        // nested commit data first. No task is detached by this adapter.
        let working = self.working;
        let prepared = self.value;
        working
            .check_working()
            .map_err(|()| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
        let committed = repository
            .commit_transaction(expected, prepared.transaction)
            .await
            .map_err(NativeFirstDeviceError::Storage)?;
        working
            .check_working()
            .map_err(|()| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
        Ok(FirstDeviceInitializationV1 {
            identity: prepared.identity,
            device: prepared.device,
            anchor: committed.contract_commit().anchor(),
        })
    }

    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-profile-initialization-evidence"
    ))]
    pub(super) async fn commit_profile(
        self,
        store: &mut wobbegong_secure_repository_linux::NativeProfileInitializationStoreV1,
    ) -> Result<
        (
            wobbegong_secure_identity::IdentityRoot,
            wobbegong_secure_identity::DeviceId,
        ),
        (),
    > {
        let working = self.working;
        let prepared = self.value;
        working.check_working()?;
        store
            .commit_initialization(prepared.transaction)
            .await
            .map_err(|_| ())?;
        working.check_working()?;
        Ok((prepared.identity, prepared.device))
    }
}

#[cfg(test)]
#[path = "native_genesis_admission_tests.rs"]
mod tests;
