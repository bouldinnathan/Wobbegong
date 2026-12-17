//! Fixed private route work; owned prepared/output values retire before the lease.
use super::{
    ContractCommit, EndpointError,
    native_role_admission::{self, Reservation},
    owned_failover, owned_route_issuance, owned_routes, restored_roles,
};
use wobbegong_secure_repository::{RepositoryTransaction, StoreAnchor};

pub(super) struct Working {
    reservation: Reservation<'static>,
    failover: bool,
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation = native_role_admission::working().map_err(|()| bounds())?;
        restored_roles::check_route().map_err(|()| bounds())?;
        Ok(Self {
            reservation,
            failover: false,
        })
    }

    pub(super) fn begin_failover() -> Result<Self, EndpointError> {
        let mut work = Self::begin()?;
        restored_roles::check_failover().map_err(|()| bounds())?;
        work.failover = true;
        Ok(work)
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        self.reservation.check_working().map_err(|()| bounds())
    }

    pub(super) fn retained(&self) -> Result<Reservation<'static>, EndpointError> {
        native_role_admission::retained_under_work(&self.reservation).map_err(|()| bounds())
    }

    pub(super) fn bind<T: Preparation>(self, value: T) -> Result<Prepared<T>, EndpointError> {
        let prepared = Prepared {
            value,
            working: self,
        };
        prepared.check()?;
        Ok(prepared)
    }
}

const fn bounds() -> EndpointError {
    EndpointError::EnvelopeBounds
}

// Only these fixed private preparation types participate. No application
// API exposes a generic preparation, callback, supplied budget or success value.
pub(super) trait Preparation: sealed::Sealed {
    type Output;
    const FAILOVER: bool;
    fn backing_bound(&self) -> Result<usize, EndpointError>;
    fn take_transaction(&mut self) -> Option<RepositoryTransaction>;
    fn finish(
        self,
        commit: Option<ContractCommit>,
        anchor: StoreAnchor,
    ) -> Result<Self::Output, EndpointError>;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::owned_routes::Prepared {}
    impl Sealed for super::owned_failover::Prepared {}
    impl Sealed for super::owned_route_issuance::Prepared {}
}

macro_rules! fixed_preparation {
    ($preparation:ty, $output:ty, $failover:expr) => {
        impl Preparation for $preparation {
            type Output = $output;
            const FAILOVER: bool = $failover;
            fn backing_bound(&self) -> Result<usize, EndpointError> {
                self.native_backing_bound()
            }
            fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
                <$preparation>::take_transaction(self)
            }
            fn finish(
                self,
                commit: Option<ContractCommit>,
                anchor: StoreAnchor,
            ) -> Result<Self::Output, EndpointError> {
                <$preparation>::finish(self, commit, anchor)
            }
        }
    };
}
fixed_preparation!(owned_routes::Prepared, super::OwnedRouteOutcomeV1, false);
fixed_preparation!(
    owned_failover::Prepared,
    super::OwnedRouteFailoverOutcomeV1,
    true
);
fixed_preparation!(
    owned_route_issuance::Prepared,
    owned_route_issuance::Outcome,
    false
);

pub(super) struct Prepared<T: Preparation> {
    value: T,
    working: Working,
}

pub(super) struct Committed<T> {
    value: T,
    working: Working,
}

impl<T: Preparation> Prepared<T> {
    fn check(&self) -> Result<(), EndpointError> {
        self.working.check()?;
        if T::FAILOVER && !self.working.failover {
            return Err(bounds());
        }
        // Conservatively include the wrapper in addition to the full value's
        // inline/owned backing. Actual capacities are checked before commit.
        if self
            .value
            .backing_bound()?
            .checked_add(size_of::<Self>())
            .ok_or_else(bounds)?
            > restored_roles::route_output_limit().map_err(|()| bounds())?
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

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
        anchor: StoreAnchor,
    ) -> Result<Committed<T::Output>, EndpointError> {
        self.check()?;
        // Original finish only installs a fixed-size receipt and moves the
        // already bounded output. Its exact anchor/transaction checks remain.
        let value = self.value.finish(commit, anchor)?;
        Ok(Committed {
            value,
            working: self.working,
        })
    }
}

impl<T> Committed<T> {
    pub(super) fn publish(self) -> Result<T, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}

#[cfg(test)]
#[path = "native_route_backing_tests.rs"]
pub(super) mod tests;
