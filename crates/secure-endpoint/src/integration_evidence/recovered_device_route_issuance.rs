//! Fixed issuance under original restored roles and final custody/anchor fences.
use super::{
    EvidenceStorageKeys, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    RecoveredDeviceUnlockV1, RepositoryContractModel, StoreAnchor, restore_roles,
};
use crate::integration_evidence::{
    OwnedRouteIssueOutcomeV1, OwnedRouteIssueQueryV1, OwnedRouteIssueRequestV1,
    OwnedRouteIssueStatusV1, owned_dm, owned_route_issuance,
};
use owned_route_issuance::{Operation, Outcome};
impl RecoveredDeviceUnlockV1 {
    /// Issue exactly the next epoch, or return the exact retained encrypted retry.
    /// Generates its own handle and selects only actual owned unassigned prekeys.
    /// Time is evidence-only; this grants no carrier, consent or GUI authority.
    /// # Errors
    /// Locked, stale, conflicting, expired, exhausted or corrupt state refuses.
    /// Admitted failure fences this owner. A lost result can follow
    /// a commit: use fresh unlock and exact retry/status to reconcile its effect.
    pub fn issue_route_bundle_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &OwnedRouteIssueRequestV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedRouteIssueOutcomeV1, RecoveredDeviceError> {
        match self.route_issuance_operation(
            repository,
            expected,
            Operation::Issue(request),
            keys,
        )? {
            Outcome::Issued(value) => Ok(*value),
            Outcome::Status(_) => Err(RecoveredDeviceError::Fenced),
        }
    }
    /// Authenticate the persisted issuer floor without returning stale ciphertext.
    /// Expiry, membership changes and bootstrap consumption do not reset epochs.
    /// # Errors
    /// Requires current custody and a valid pin; corrupt state refuses and fences.
    pub fn route_issuance_status_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        query: &OwnedRouteIssueQueryV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedRouteIssueStatusV1, RecoveredDeviceError> {
        match self.route_issuance_operation(repository, expected, Operation::Status(query), keys)? {
            Outcome::Status(value) => Ok(value),
            Outcome::Issued(_) => Err(RecoveredDeviceError::Fenced),
        }
    }
    fn route_issuance_operation(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        operation: owned_route_issuance::Operation<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<Outcome, RecoveredDeviceError> {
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
        let mut prepared = owned_route_issuance::prepare(
            repository,
            expected,
            operation,
            keys,
            &owned_dm::OwnedSender {
                history: &current.history,
                device: current.roles.device,
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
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

#[cfg(test)]
impl RecoveredDeviceUnlockV1 {
    pub(in crate::integration_evidence) fn prepare_stored_draft_boundary_for_test(
        &self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        draft: &crate::integration_evidence::ClientMessageDraftV1,
        context: &crate::integration_evidence::ClientStoredDraftSendV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<(), crate::EndpointError> {
        let held = self.unlocked.as_ref().expect("fixture owner is unlocked");
        crate::integration_evidence::owned_dm::Preparation::StoredDraft { draft, context }
            .prepare(
                repository,
                expected,
                keys,
                &crate::integration_evidence::owned_dm::OwnedSender {
                    account: &held.roles.olm,
                    authorization: &held.roles.authorization,
                    history: &held.history,
                    device: held.roles.device,
                },
                &held.roles.route,
            )
            .map(|_| ())
    }
}
