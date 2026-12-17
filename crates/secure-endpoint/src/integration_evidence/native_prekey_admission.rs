//! Fixed native prekey work; prepared/public data retires before its reservation.
use super::{
    EndpointError,
    native_role_admission::{self, Reservation},
    owned_prekeys::{PrekeyOutcome, PreparedPrekeyOperation},
    restored_roles,
};
use wobbegong_secure_repository::{ContractCommit, RepositoryTransaction};

pub(super) struct Working {
    reservation: Reservation<'static>,
}

const fn bounds() -> EndpointError {
    EndpointError::EnvelopeBounds
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation = native_role_admission::working().map_err(|()| bounds())?;
        restored_roles::check_prekey().map_err(|()| bounds())?;
        Ok(Self { reservation })
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        self.reservation.check_working().map_err(|()| bounds())
    }

    pub(super) fn retained(&self) -> Result<Reservation<'static>, EndpointError> {
        native_role_admission::retained_under_work(&self.reservation).map_err(|()| bounds())
    }

    pub(super) fn bind(self, value: PreparedPrekeyOperation) -> Result<Prepared, EndpointError> {
        let prepared = Prepared {
            value,
            working: self,
        };
        prepared.check()?;
        Ok(prepared)
    }
}

pub(super) struct Prepared {
    value: PreparedPrekeyOperation,
    working: Working,
}

pub(super) struct Committed {
    value: PrekeyOutcome,
    working: Working,
}

impl Prepared {
    fn check(&self) -> Result<(), EndpointError> {
        self.working.check()?;
        if self
            .value
            .native_backing_bound()?
            .checked_add(size_of::<Self>())
            .ok_or_else(bounds)?
            > restored_roles::prekey_output_limit().map_err(|()| bounds())?
        {
            return Err(bounds());
        }
        Ok(())
    }

    pub(super) fn working(&self) -> &Working {
        &self.working
    }

    pub(super) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        self.check()?;
        Ok(self.value.take_transaction())
    }

    pub(super) fn finish(self, commit: Option<ContractCommit>) -> Result<Committed, EndpointError> {
        self.check()?;
        // Original finish verifies the exact receipt and moves the already
        // bounded public vector; no new private account or output is allocated.
        let value = self.value.finish(commit)?;
        Ok(Committed {
            value,
            working: self.working,
        })
    }
}

impl Committed {
    pub(super) fn publish(self) -> Result<PrekeyOutcome, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}

#[cfg(test)]
#[path = "native_prekey_backing_tests.rs"]
mod tests;
