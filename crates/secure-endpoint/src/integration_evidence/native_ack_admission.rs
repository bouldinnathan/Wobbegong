//! Fixed ACK work owners. Sealed data drops before its real pool reservation.
use super::{
    EndpointError, OwnedIncomingAckOutcomeV1, OwnedReceivedAckOutcomeV1,
    native_role_admission::{self, Reservation},
    owned_incoming_ack::PreparedOwnedIncomingAck,
    owned_received_ack::PreparedOwnedReceivedAck,
    restored_roles,
};
use wobbegong_secure_repository::{ContractCommit, RepositoryTransaction};

pub(super) struct Working {
    reservation: Reservation<'static>,
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation =
            native_role_admission::working().map_err(|()| EndpointError::EnvelopeBounds)?;
        restored_roles::check_ack().map_err(|()| EndpointError::EnvelopeBounds)?;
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

    pub(super) fn bind_incoming(
        self,
        value: PreparedOwnedIncomingAck,
    ) -> Result<IncomingPrepared, EndpointError> {
        let prepared = IncomingPrepared {
            value,
            working: self,
        };
        prepared.working.check()?;
        prepared.value.check_native_preparation()?;
        Ok(prepared)
    }

    pub(super) fn bind_received(
        self,
        value: PreparedOwnedReceivedAck,
    ) -> Result<ReceivedPrepared, EndpointError> {
        let prepared = ReceivedPrepared {
            value,
            working: self,
        };
        prepared.working.check()?;
        prepared.value.check_native_preparation()?;
        Ok(prepared)
    }
}

pub(super) struct IncomingPrepared {
    value: PreparedOwnedIncomingAck,
    working: Working,
}
pub(super) struct IncomingCommitted {
    value: OwnedIncomingAckOutcomeV1,
    working: Working,
}

impl IncomingPrepared {
    pub(super) fn working(&self) -> &Working {
        &self.working
    }

    pub(super) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        self.working.check()?;
        Ok(self.value.take_transaction())
    }

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<IncomingCommitted, EndpointError> {
        self.working.check()?;
        let value = self.value.finish(commit)?;
        Ok(IncomingCommitted {
            value,
            working: self.working,
        })
    }
}

impl IncomingCommitted {
    pub(super) fn publish(self) -> Result<OwnedIncomingAckOutcomeV1, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}

pub(super) struct ReceivedPrepared {
    value: PreparedOwnedReceivedAck,
    working: Working,
}
pub(super) struct ReceivedCommitted {
    value: OwnedReceivedAckOutcomeV1,
    working: Working,
}

impl ReceivedPrepared {
    pub(super) fn working(&self) -> &Working {
        &self.working
    }

    pub(super) fn take_transaction(
        &mut self,
    ) -> Result<Option<RepositoryTransaction>, EndpointError> {
        self.working.check()?;
        Ok(self.value.take_transaction())
    }

    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<ReceivedCommitted, EndpointError> {
        self.working.check()?;
        let value = self.value.finish(commit)?;
        Ok(ReceivedCommitted {
            value,
            working: self.working,
        })
    }
}

impl ReceivedCommitted {
    pub(super) fn publish(self) -> Result<OwnedReceivedAckOutcomeV1, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}

#[cfg(test)]
#[path = "native_ack_backing_tests.rs"]
mod tests;
