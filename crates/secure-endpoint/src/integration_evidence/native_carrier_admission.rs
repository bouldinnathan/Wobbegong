//! Fixed native carrier workspace; owned sealed values retire before its lease.
use super::{
    EndpointError, OwnedCarrierStateV1, SealedSubmission, TrustedCarrierProxyV1,
    native_role_admission::{self, Reservation},
    owned_carrier_dispatch::{self, DispatchError, Plan},
    restored_roles,
};
use wobbegong_secure_repository_linux::LinuxEncryptedRepository;

pub(super) struct Working {
    reservation: Reservation<'static>,
    failover: bool,
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation = native_role_admission::working().map_err(|()| bounds())?;
        restored_roles::check_carrier().map_err(|()| bounds())?;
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

    pub(super) fn bind_plan(self, value: Plan) -> Result<Prepared, EndpointError> {
        if matches!(&value,Plan::Call{sequence,..} if *sequence>1) && !self.failover {
            return Err(bounds());
        }
        let prepared = Prepared {
            value: Some(value),
            working: self,
        };
        prepared.working.check()?;
        let extra = match prepared.value.as_ref().ok_or_else(bounds)? {
            Plan::Cached(_) => 0,
            Plan::Call {
                transaction,
                submission,
                ..
            }
            | Plan::Scheduled {
                transaction,
                submission,
                ..
            } => transaction
                .backing_bound_v1()
                .map_err(|_| bounds())?
                .checked_add(submission_bytes(submission)?)
                .ok_or_else(bounds)?,
        };
        check_output::<Prepared>(extra)?;
        Ok(prepared)
    }

    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    pub(super) fn bind_file(self, value: SealedSubmission) -> Result<FilePrepared, EndpointError> {
        let prepared = FilePrepared {
            value,
            working: self,
        };
        prepared.working.check()?;
        check_output::<FilePrepared>(submission_bytes(&prepared.value)?)?;
        Ok(prepared)
    }
}

fn bounds() -> EndpointError {
    EndpointError::EnvelopeBounds
}

fn submission_bytes(value: &SealedSubmission) -> Result<usize, EndpointError> {
    value
        .ciphertext()
        .as_bytes()
        .len()
        .checked_add(64)
        .ok_or_else(bounds)
}

fn check_output<T>(extra: usize) -> Result<(), EndpointError> {
    let limit = restored_roles::carrier_output_limit().map_err(|()| bounds())?;
    if extra.checked_add(size_of::<T>()).ok_or_else(bounds)? > limit {
        return Err(bounds());
    }
    Ok(())
}

pub(super) struct Prepared {
    value: Option<Plan>,
    working: Working,
}

pub(super) struct Committed {
    value: OwnedCarrierStateV1,
    working: Working,
}

impl Prepared {
    #[cfg(test)]
    pub(super) fn working_for_test(&self) -> &Working {
        &self.working
    }

    #[cfg(test)]
    pub(super) fn plan_for_test(&self) -> &Plan {
        self.value.as_ref().unwrap()
    }

    // Borrow self across the actual execution. Dropping that child future must
    // precede dropping its borrowed owner and the owner's real reservation.
    async fn execute_borrowed(
        &mut self,
        repository: &mut LinuxEncryptedRepository,
        proxy: &mut impl TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<OwnedCarrierStateV1, DispatchError> {
        self.working.check().map_err(|_| DispatchError::Refused)?;
        let plan = self.value.take().ok_or(DispatchError::Refused)?;
        let value = owned_carrier_dispatch::execute(repository, plan, proxy, now_ms).await?;
        self.working.check().map_err(|_| DispatchError::Refused)?;
        Ok(value)
    }

    pub(super) async fn execute(
        mut self,
        repository: &mut LinuxEncryptedRepository,
        proxy: &mut impl TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<Committed, DispatchError> {
        let value = self.execute_borrowed(repository, proxy, now_ms).await?;
        Ok(Committed {
            value,
            working: self.working,
        })
    }
}

impl Committed {
    pub(super) fn working(&self) -> &Working {
        &self.working
    }

    pub(super) fn publish(self) -> Result<OwnedCarrierStateV1, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
pub(super) struct FilePrepared {
    value: SealedSubmission,
    working: Working,
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
impl FilePrepared {
    pub(super) fn working(&self) -> &Working {
        &self.working
    }

    pub(super) fn submission(&self) -> Result<&SealedSubmission, EndpointError> {
        self.working.check()?;
        Ok(&self.value)
    }

    pub(super) fn publish(self) -> Result<SealedSubmission, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}

#[cfg(test)]
#[path = "native_carrier_backing_tests.rs"]
pub(super) mod tests;
