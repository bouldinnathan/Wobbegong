//! Bounded opaque route floors. Only endpoints authenticate the sealed contents.
use super::{
    BTreeSet, Debug, Formatter, MAX_STATE_AEAD_NONCES, OpaqueStateHandle, RepositoryContractModel,
    RepositoryError, RepositoryMutation, SealedState, StateAeadNonce,
};

/// Hard slot bound. No expiry eviction, automatic reset or lossy truncation.
pub const MAX_STORED_ROUTES_V1: usize = 1024;
/// A bounded sealed current bundle and its authenticated local context.
pub const MAX_STORED_ROUTE_BYTES_V1: usize = 2048;

/// One opaque device/direction scope's latest bundle and permanent epoch floor.
/// Repository shape validation is not endpoint signature/AEAD authentication.
#[derive(Clone, Eq, PartialEq)]
pub struct StoredRouteRecordV1 {
    pub(super) scope: OpaqueStateHandle,
    pub(super) local_identity: OpaqueStateHandle,
    pub(super) local_device: OpaqueStateHandle,
    pub(super) peer_identity: OpaqueStateHandle,
    pub(super) epoch: u64,
    pub(super) commitment: OpaqueStateHandle,
    pub(super) sealed: SealedState,
    pub(super) nonce: StateAeadNonce,
}
impl StoredRouteRecordV1 {
    /// Groups bounded opaque metadata; does not authorize or verify a route.
    /// # Errors
    /// Zero epoch, self-peer binding or out-of-bound sealed contents refuse.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        scope: OpaqueStateHandle,
        local_identity: OpaqueStateHandle,
        local_device: OpaqueStateHandle,
        peer_identity: OpaqueStateHandle,
        epoch: u64,
        commitment: OpaqueStateHandle,
        sealed: SealedState,
        nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        if epoch == 0
            || local_identity == peer_identity
            || !(30..=MAX_STORED_ROUTE_BYTES_V1).contains(&sealed.as_bytes().len())
        {
            return Err(invalid());
        }
        Ok(Self {
            scope,
            local_identity,
            local_device,
            peer_identity,
            epoch,
            commitment,
            sealed,
            nonce,
        })
    }
    /// Opaque complete issuer/recipient/device/direction scope, without manifests.
    #[must_use]
    pub const fn scope(&self) -> OpaqueStateHandle {
        self.scope
    }
    /// Installed local account commitment.
    #[must_use]
    pub const fn local_identity(&self) -> OpaqueStateHandle {
        self.local_identity
    }
    /// Installed local device commitment.
    #[must_use]
    pub const fn local_device(&self) -> OpaqueStateHandle {
        self.local_device
    }
    /// Previously pinned remote account commitment.
    #[must_use]
    pub const fn peer_identity(&self) -> OpaqueStateHandle {
        self.peer_identity
    }
    /// Highest retained authenticated epoch for this exact scope.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Endpoint commitment to signed route content, independent of HPKE randomness.
    #[must_use]
    pub const fn commitment(&self) -> OpaqueStateHandle {
        self.commitment
    }
    /// Sealed route bytes; neither the repository nor its codecs decrypt them.
    #[must_use]
    pub const fn sealed(&self) -> &SealedState {
        &self.sealed
    }
    /// Claimed state-key nonce, retained even when a newer epoch replaces this row.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }
}
impl Debug for StoredRouteRecordV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoredRouteRecordV1([redacted])")
    }
}
const fn invalid() -> RepositoryError {
    RepositoryError::InvalidRouteState
}

fn context(
    model: &RepositoryContractModel,
    record: &StoredRouteRecordV1,
) -> Result<(), RepositoryError> {
    let identity = model.identity_state.as_ref().ok_or(invalid())?;
    if identity.identity_commitment != record.local_identity
        || identity.local_device_commitment != record.local_device
        || model.identity_history_state.is_none()
        || !model
            .pinned_contact_histories
            .contains_key(&record.peer_identity)
        || record.local_identity == record.peer_identity
        || record.epoch == 0
        || !(30..=MAX_STORED_ROUTE_BYTES_V1).contains(&record.sealed.as_bytes().len())
    {
        return Err(invalid());
    }
    Ok(())
}

impl RepositoryContractModel {
    /// Whether an opaque replay claim is retained. Presence is not authorization.
    #[must_use]
    pub fn has_replay_claim(&self, claim: OpaqueStateHandle) -> bool {
        self.replay_claims.contains(&claim)
    }
    pub(super) fn publish_stored_route(
        &mut self,
        expected_epoch: u64,
        record: StoredRouteRecordV1,
        prekey_claim: Option<OpaqueStateHandle>,
    ) -> Result<(), RepositoryError> {
        if expected_epoch.checked_add(1) != Some(record.epoch) {
            return Err(invalid());
        }
        if let Some(claim) = prekey_claim {
            super::insert_unique_bounded(
                &mut self.replay_claims,
                claim,
                super::MAX_REPLAY_CLAIMS,
                RepositoryError::ReplayDetected,
            )?;
        }
        // transact applies this only to its private candidate; any later refusal
        // discards both the reservation and all route/nonce changes atomically.
        self.advance_stored_route(expected_epoch, record)
    }
    /// Reads opaque stored state. Authentication and freshness are endpoint work.
    #[must_use]
    pub fn stored_route_v1(&self, scope: OpaqueStateHandle) -> Option<&StoredRouteRecordV1> {
        self.stored_routes.get(&scope)
    }
    pub(super) fn advance_stored_route(
        &mut self,
        expected_epoch: u64,
        record: StoredRouteRecordV1,
    ) -> Result<(), RepositoryError> {
        context(self, &record)?;
        if let Some(old) = self.stored_routes.get(&record.scope) {
            if old.epoch != expected_epoch
                || record.epoch <= old.epoch
                || old.local_identity != record.local_identity
                || old.local_device != record.local_device
                || old.peer_identity != record.peer_identity
            {
                return Err(invalid());
            }
        } else if expected_epoch != 0 {
            return Err(invalid());
        } else if self.stored_routes.len() >= MAX_STORED_ROUTES_V1 {
            return Err(RepositoryError::CapacityExceeded);
        }
        if self.state_aead_nonces.len() >= MAX_STATE_AEAD_NONCES {
            return Err(RepositoryError::CapacityExceeded);
        }
        if !self.state_aead_nonces.insert(record.nonce) {
            return Err(invalid());
        }
        self.stored_routes.insert(record.scope, record);
        Ok(())
    }
}
pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    if mutations.iter().any(|m| {
        matches!(
            m,
            RepositoryMutation::AdvanceStoredRouteV1 { .. }
                | RepositoryMutation::PublishStoredRouteV1 { .. }
        )
    }) && mutations.len() != 1
    {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn validate_model(
    model: &RepositoryContractModel,
    used: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    if model.stored_routes.len() > MAX_STORED_ROUTES_V1 {
        return Err(invalid());
    }
    for (scope, record) in &model.stored_routes {
        context(model, record)?;
        if *scope != record.scope
            || !model.state_aead_nonces.contains(&record.nonce)
            || !used.insert(record.nonce)
        {
            return Err(invalid());
        }
    }
    Ok(())
}
