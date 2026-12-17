//! Fixed native read work and typed public snapshot construction.
use super::{
    ClientConversationListV1, ClientConversationV1, ClientMessageDraftV1, EndpointError,
    MessagePageV1,
    native_role_admission::{self, Reservation},
    restored_roles,
};

#[cfg(test)]
#[path = "native_projection_backing_tests.rs"]
mod tests;

pub(super) struct Working {
    reservation: Reservation<'static>,
}

// No public constructor or caller-selected size/implementation. Values retire
// before their actual original work reservation on every cancellation path.
pub(super) struct ReadOutput<T> {
    value: T,
    working: Working,
}

const fn bounds() -> EndpointError {
    EndpointError::EnvelopeBounds
}

impl Working {
    pub(super) fn begin() -> Result<Self, EndpointError> {
        let reservation = native_role_admission::working().map_err(|()| bounds())?;
        restored_roles::projection_output_limit().map_err(|()| bounds())?;
        Ok(Self { reservation })
    }

    pub(super) fn check(&self) -> Result<(), EndpointError> {
        self.reservation.check_working().map_err(|()| bounds())
    }

    pub(super) fn retained(&self) -> Result<Reservation<'static>, EndpointError> {
        native_role_admission::retained_under_work(&self.reservation).map_err(|()| bounds())
    }

    pub(super) fn bind_catalogue(
        self,
        value: ClientConversationListV1,
    ) -> Result<ReadOutput<ClientConversationListV1>, EndpointError> {
        let backing = value.native_backing_bound()?;
        self.bind(value, backing)
    }

    pub(super) fn bind_outbox(
        self,
        value: super::OutboxDmPageV1,
    ) -> Result<ReadOutput<super::OutboxDmPageV1>, EndpointError> {
        self.bind(value, size_of::<super::OutboxDmPageV1>())
    }

    pub(super) fn bind_conversation(
        self,
        value: ClientConversationV1,
    ) -> Result<ReadOutput<ClientConversationV1>, EndpointError> {
        self.bind(value, size_of::<ClientConversationV1>())
    }

    pub(super) fn bind_draft(
        self,
        value: ClientMessageDraftV1,
    ) -> Result<ReadOutput<ClientMessageDraftV1>, EndpointError> {
        let backing = value.native_backing_bound()?;
        self.bind(value, backing)
    }

    pub(super) fn bind_messages(
        self,
        value: MessagePageV1,
    ) -> Result<ReadOutput<MessagePageV1>, EndpointError> {
        let backing = value.native_backing_bound()?;
        self.bind(value, backing)
    }

    pub(super) fn bind_delivery_receipt(
        self,
        value: super::client_dm_commit_evidence::ClientDeliveryReceiptScanV1,
    ) -> Result<
        ReadOutput<super::client_dm_commit_evidence::ClientDeliveryReceiptScanV1>,
        EndpointError,
    > {
        self.bind(
            value,
            size_of::<super::client_dm_commit_evidence::ClientDeliveryReceiptScanV1>(),
        )
    }

    pub(super) fn copy_manifest(
        self,
        value: &wobbegong_secure_identity::DeviceManifest,
    ) -> Result<ReadOutput<wobbegong_secure_identity::DeviceManifest>, EndpointError> {
        self.copy_public(value)
    }

    pub(super) fn copy_history(
        self,
        value: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
    ) -> Result<
        ReadOutput<wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2>,
        EndpointError,
    > {
        self.copy_public(value)
    }

    // Private generic implementation, reached only by the two fixed public-data
    // types above. Check the complete clone allowance BEFORE allocating it.
    fn copy_public<T: Clone>(self, value: &T) -> Result<ReadOutput<T>, EndpointError> {
        self.check()?;
        let backing = restored_roles::public_snapshot_bound();
        if backing
            .checked_add(size_of::<ReadOutput<T>>())
            .ok_or_else(bounds)?
            > restored_roles::projection_output_limit().map_err(|()| bounds())?
        {
            return Err(bounds());
        }
        self.bind(value.clone(), backing)
    }

    // Private to this module: only the four fixed binders above can construct
    // a result. No supplied allocator, backing callback or budget reaches here.
    fn bind<T>(self, value: T, backing: usize) -> Result<ReadOutput<T>, EndpointError> {
        let output = ReadOutput {
            value,
            working: self,
        };
        output.working.check()?;
        if backing
            .checked_add(size_of::<ReadOutput<T>>())
            .ok_or_else(bounds)?
            > restored_roles::projection_output_limit().map_err(|()| bounds())?
        {
            return Err(bounds());
        }
        Ok(output)
    }
}

impl<T> ReadOutput<T> {
    // The native owner first installs the same authenticated roles/repository.
    // Published data then belongs to its separately charged caller; this grants
    // no conversation, private-output, live-custody or send authority.
    pub(super) fn publish(self) -> Result<T, EndpointError> {
        self.working.check()?;
        Ok(self.value)
    }
}
