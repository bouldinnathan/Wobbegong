//! Model-only restored outbox source with ordinary owner continuation checks.
use super::{
    EvidenceStorageKeys, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    RecoveredDeviceUnlockV1, RepositoryContractModel, StoreAnchor, owned_dm, restore_roles,
};
use crate::integration_evidence::{CarrierOperationId, OwnedOutboxDmSourceV1, owned_outbox};
impl RecoveredDeviceUnlockV1 {
    /// Restore an original DM source from its operation ID, without the original
    /// plaintext request. No write, send, native durability or output grant occurs.
    /// Admitted failures fence the owner; successful reads preserve the anchor.
    /// # Errors
    /// Locked/stale/foreign, revoked, deleted or corrupted sources refuse.
    pub fn restore_outbox_dm_source_v1(
        &mut self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        operation: CarrierOperationId,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedOutboxDmSourceV1, RecoveredDeviceError> {
        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let source = owned_outbox::restore(
            repository,
            expected,
            operation,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let restored = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(source)
    }
    /// Restore an already queued ACK from its persisted receipt and original
    /// sealed route. No original request, peer token or caller route is needed.
    /// This model-only read emits no carrier claim, write or native output grant.
    /// # Errors
    /// Missing/legacy, expired, stale, revoked or corrupted state refuses and
    /// fences an admitted owner. Locked owners remain locked.
    pub fn restore_queued_ack_v1(
        &mut self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        claim: crate::integration_evidence::OpaqueStateHandle,
        at: crate::ExpiryBucket,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingAckOutcomeV1, RecoveredDeviceError> {
        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let source = crate::integration_evidence::owned_incoming_ack::restore_queued(
            repository,
            expected,
            claim,
            at,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let restored = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(source)
    }
}
