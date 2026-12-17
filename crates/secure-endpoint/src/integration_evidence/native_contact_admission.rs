//! Fixed native contact work retained through original confirmation and publication.
use super::{
    EndpointError,
    native_role_admission::{self, Reservation},
    owned_contact::{ContactOperationResult, PreparedContactOperation},
    restored_roles,
};
use wobbegong_secure_repository::{ContractCommit, RepositoryTransaction};

#[cfg(test)]
#[path = "native_contact_backing_tests.rs"]
mod tests;

pub(super) struct Working {
    reservation: Reservation<'static>,
}

const fn bounds() -> EndpointError {
    EndpointError::EnvelopeBounds
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation = native_role_admission::working().map_err(|()| bounds())?;
        restored_roles::check_contact().map_err(|()| bounds())?;
        Ok(Self { reservation })
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        self.reservation.check_working().map_err(|()| bounds())
    }

    pub(super) fn retained(&self) -> Result<Reservation<'static>, EndpointError> {
        native_role_admission::retained_under_work(&self.reservation).map_err(|()| bounds())
    }

    pub(super) fn bind(self, value: PreparedContactOperation) -> Result<Prepared, EndpointError> {
        let prepared = Prepared {
            value,
            working: self,
        };
        prepared.check()?;
        Ok(prepared)
    }
}

// Drop returned data before releasing the actual original workspace.
pub(super) struct Prepared {
    value: PreparedContactOperation,
    working: Working,
}

pub(super) struct Committed {
    value: ContactOperationResult,
    working: Working,
}

impl Prepared {
    // Genuine model Plan transition only; no ConfirmedContact or human/native
    // authority is constructed. This bridge is absent from library builds.
    #[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
    pub(super) fn advance_model_for_test(
        self,
        commit: ContractCommit,
        model: &super::RepositoryContractModel,
        local: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
        comparison: &super::ClientContactComparisonV1,
        confirmation: (
            wobbegong_secure_identity::VerifiedContact,
            super::contact_confirmation_intent::Identity,
        ),
        keys: &super::EvidenceStorageKeys<'_>,
    ) -> Result<Self, EndpointError> {
        self.check()?;
        let Self { value, working } = self;
        let PreparedContactOperation::Confirmed(plan) = value else {
            return Err(EndpointError::AuthorizationRejected);
        };
        let next = (*plan).advance(commit, model, local, comparison, confirmation, keys)?;
        working.bind(PreparedContactOperation::Confirmed(Box::new(next)))
    }

    fn check(&self) -> Result<(), EndpointError> {
        self.working.check()?;
        if self
            .value
            .native_backing_bound()?
            .checked_add(size_of::<Self>())
            .ok_or_else(bounds)?
            > restored_roles::contact_output_limit().map_err(|()| bounds())?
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

    #[cfg(any(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
    pub(super) fn needs_contact_application(&self) -> bool {
        self.value.needs_contact_application()
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn advance_contact_application(
        self,
        commit: ContractCommit,
        model: &super::RepositoryContractModel,
        local: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
        operation: super::owned_contact::ContactOperation<'_>,
        keys: &super::EvidenceStorageKeys<'_>,
    ) -> Result<Self, EndpointError> {
        self.check()?;
        let Self { value, working } = self;
        // Use the exact original operation and native begin receipt. No fresh
        // confirmation, caller budget or alternative application path enters.
        let value = value.advance_contact_application(commit, model, local, operation, keys)?;
        working.bind(value)
    }

    pub(super) fn finish(self, commit: Option<ContractCommit>) -> Result<Committed, EndpointError> {
        self.check()?;
        let committed = Committed {
            value: self.value.finish(commit)?,
            working: self.working,
        };
        committed.check()?;
        Ok(committed)
    }
}

impl Committed {
    fn check(&self) -> Result<(), EndpointError> {
        self.working.check()?;
        if self
            .value
            .native_backing_bound()?
            .checked_add(size_of::<Self>())
            .ok_or_else(bounds)?
            > restored_roles::contact_output_limit().map_err(|()| bounds())?
        {
            return Err(bounds());
        }
        Ok(())
    }

    pub(super) fn publish(self) -> Result<ContactOperationResult, EndpointError> {
        self.check()?;
        Ok(self.value)
    }
}
