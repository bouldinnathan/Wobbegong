//! Fixed native DM ownership; no caller pool, budget or outcome provider.
use super::{
    EndpointError,
    native_role_admission::{self, Reservation},
    owned_dm::{DmCommitOutput, PreparedDmOutput},
    restored_roles,
};
use wobbegong_secure_repository::{ContractCommit, RepositoryTransaction};

pub(super) struct Working {
    reservation: Reservation<'static>,
}

// Owned data is declared before its workspace so cancellation retires it first.
pub(super) struct Prepared {
    value: PreparedDmOutput,
    working: Working,
}
pub(super) struct Committed {
    value: DmCommitOutput,
    working: Working,
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation =
            native_role_admission::working().map_err(|()| EndpointError::EnvelopeBounds)?;
        restored_roles::dm_preparation_limit().map_err(|()| EndpointError::EnvelopeBounds)?;
        Ok(Self { reservation })
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        self.reservation
            .check_working()
            .map_err(|()| EndpointError::EnvelopeBounds)
    }

    pub(super) fn retained(&self) -> Result<Reservation<'static>, EndpointError> {
        native_role_admission::retained_under_work(&self.reservation)
            .map_err(|()| EndpointError::EnvelopeBounds)
    }

    pub(super) fn bind(self, value: PreparedDmOutput) -> Result<Prepared, EndpointError> {
        let prepared = Prepared {
            value,
            working: self,
        };
        prepared.working.check()?;
        prepared.value.check_native_preparation()?;
        Ok(prepared)
    }
}

impl Prepared {
    pub(super) fn working(&self) -> &Working {
        &self.working
    }

    pub(super) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        self.working.check()?;
        Ok(self.value.take_transaction())
    }

    pub(super) fn finish(self, commit: Option<ContractCommit>) -> Result<Committed, EndpointError> {
        self.working.check()?;
        let value = self.value.finish(commit)?;
        Ok(Committed {
            value,
            working: self.working,
        })
    }
}

impl Committed {
    // Only the adapter's final installation/publication boundary releases work.
    // A Full result then belongs to its caller; Client holds fixed metadata only.
    pub(super) fn publish(self) -> Result<DmCommitOutput, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}
