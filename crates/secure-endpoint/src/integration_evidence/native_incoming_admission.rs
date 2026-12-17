//! Fixed receive ownership; no caller pool, budget or synthetic outcome.
use super::{
    EndpointError, OwnedIncomingOutcomeV1,
    native_role_admission::{self, Reservation},
    owned_receive::PreparedOwnedIncoming,
    restored_roles,
};
use wobbegong_secure_repository::{ContractCommit, RepositoryTransaction};

pub(super) struct Working {
    reservation: Reservation<'static>,
}

// Cancelled futures retire owned data before releasing the original workspace.
pub(super) struct Prepared {
    value: PreparedOwnedIncoming,
    working: Working,
}
pub(super) struct Committed {
    value: OwnedIncomingOutcomeV1,
    working: Working,
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation =
            native_role_admission::working().map_err(|()| EndpointError::EnvelopeBounds)?;
        restored_roles::check_incoming().map_err(|()| EndpointError::EnvelopeBounds)?;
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

    pub(super) fn bind(self, value: PreparedOwnedIncoming) -> Result<Prepared, EndpointError> {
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
    pub(super) fn publish(self) -> Result<OwnedIncomingOutcomeV1, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}
