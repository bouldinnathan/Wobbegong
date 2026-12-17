//! Fixed owner route operations; private roles never leave this module.
#[path = "recovered_device_outbox.rs"]
mod outbox;
use super::{
    EvidenceStorageKeys, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    RecoveredDeviceUnlockV1, RepositoryContractModel, StoreAnchor, restore_roles,
};
use crate::integration_evidence::{
    OwnedRouteAcceptRequestV1, OwnedRouteOutcomeV1, OwnedRouteQueryV1, owned_dm, owned_routes,
};
impl RecoveredDeviceUnlockV1 {
    /// Authenticate and retain an exact route under this unlocked owner's pin.
    /// Evidence-only keys/anchor; no native durability, privacy or sending grant.
    /// # Errors
    /// Locked, corrupt, stale, conflicting or expired inputs refuse; an admitted
    /// failure fences the owner. Exact valid same-content retries do not write.
    pub fn accept_route_bundle_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &OwnedRouteAcceptRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedRouteOutcomeV1, RecoveredDeviceError> {
        self.route_operation(
            repository,
            expected,
            owned_routes::Operation::Accept(request),
            keys,
        )
    }
    /// Reopen only the retained highest epoch using current histories and keys.
    /// # Errors
    /// Missing, expired, changed-membership or invalid stored state refuses.
    /// No older-route fallback or floor erasure occurs. No send authority returns.
    pub fn select_route_bundle_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        query: &OwnedRouteQueryV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedRouteOutcomeV1, RecoveredDeviceError> {
        self.route_operation(
            repository,
            expected,
            owned_routes::Operation::Select(query),
            keys,
        )
    }
    /// Prepare and commit one authenticated fresh-route attempt in the model.
    /// No native persistence, carrier invocation or production authority is granted.
    /// # Errors
    /// Locked, stale, revoked, expired, deleted or unresolved state refuses.
    /// An admitted failure fences the owner; exact retries do not write.
    pub fn prepare_and_commit_route_failover_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedRouteFailoverOutcomeV1, RecoveredDeviceError>
    {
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
        let mut prepared = crate::integration_evidence::owned_failover::prepare(
            repository,
            expected,
            request,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &owned_routes::RouteOwner {
                history: &current.history,
                device: current.roles.device,
                route: &current.roles.route,
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let commit = prepared
            .take_transaction()
            .map(|t| repository.transact(t))
            .transpose()
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let outcome = prepared
            .finish(commit, repository.anchor())
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(outcome)
    }
    fn route_operation(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        operation: owned_routes::Operation<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedRouteOutcomeV1, RecoveredDeviceError> {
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
        let mut prepared = owned_routes::prepare(
            repository,
            expected,
            operation,
            keys,
            &owned_routes::RouteOwner {
                history: &current.history,
                device: current.roles.device,
                route: &current.roles.route,
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let commit = prepared
            .take_transaction()
            .map(|t| repository.transact(t))
            .transpose()
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let outcome = prepared
            .finish(commit, repository.anchor())
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(outcome)
    }
}
