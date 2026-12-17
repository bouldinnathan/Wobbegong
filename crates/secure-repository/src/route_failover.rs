//! Immutable sealed authorization binding for an owned later outer attempt.
//! The repository enforces coupling/fences; only the endpoint authenticates bytes.
use super::{
    AttemptState, BTreeSet, CarrierCallPhase, Debug, DurableOperationId, Formatter,
    MAX_ATTEMPTS_PER_OPERATION, MAX_OUTBOX_OPERATIONS, OpaqueStateHandle, RepositoryContractModel,
    RepositoryError, RepositoryMutation, SealedState, StateAeadNonce,
};
/// Hard bound for a sealed fixed-field attempt binding; never message ciphertext.
pub const MAX_ROUTE_FAILOVER_BINDING_BYTES_V1: usize = 512;
pub(super) const MAX_BINDINGS: usize =
    MAX_OUTBOX_OPERATIONS * (MAX_ATTEMPTS_PER_OPERATION as usize - 1);
/// Opaque endpoint authentication of the exact new wrapper and original inner.
#[derive(Clone, Eq, PartialEq)]
pub struct RouteFailoverBindingV1 {
    pub(super) event: OpaqueStateHandle,
    pub(super) operation: DurableOperationId,
    pub(super) sequence: u32,
    pub(super) nonce: StateAeadNonce,
    pub(super) sealed: SealedState,
}
impl RouteFailoverBindingV1 {
    /// Groups already sealed bytes. This grants no route or carrier authority.
    /// # Errors
    /// Refuses an original/overbound sequence or invalid sealed envelope length.
    pub fn new(
        event: OpaqueStateHandle,
        operation: DurableOperationId,
        sequence: u32,
        nonce: StateAeadNonce,
        sealed: SealedState,
    ) -> Result<Self, RepositoryError> {
        let value = Self {
            event,
            operation,
            sequence,
            nonce,
            sealed,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<(), RepositoryError> {
        if !(2..=MAX_ATTEMPTS_PER_OPERATION).contains(&self.sequence)
            || !(29..=MAX_ROUTE_FAILOVER_BINDING_BYTES_V1).contains(&self.sealed.as_bytes().len())
        {
            return Err(invalid());
        }
        Ok(())
    }
    /// Original event claim, with no event body.
    #[must_use]
    pub const fn event(&self) -> OpaqueStateHandle {
        self.event
    }
    /// Stable original fanout operation.
    #[must_use]
    pub const fn operation(&self) -> DurableOperationId {
        self.operation
    }
    /// Exact later attempt sequence.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }
    /// Fresh independently claimed state nonce.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }
    /// Opaque binding; must be opened and checked by the endpoint before dispatch.
    #[must_use]
    pub const fn sealed(&self) -> &SealedState {
        &self.sealed
    }
}
impl Debug for RouteFailoverBindingV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("RouteFailoverBindingV1([REDACTED])")
    }
}
const fn invalid() -> RepositoryError {
    RepositoryError::InvalidCarrierJournal
}
fn context(
    model: &RepositoryContractModel,
    record: &RouteFailoverBindingV1,
) -> Result<(), RepositoryError> {
    record.validate()?;
    if model
        .retained_inner
        .get(&record.operation)
        .is_none_or(|r| r.event != record.event)
        || model.event_operation_claims.get(&record.operation) != Some(&record.event)
        || (record.sequence > 2
            && !model
                .route_failovers
                .contains_key(&(record.operation, record.sequence - 1)))
    {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn validate_coupling(
    model: &RepositoryContractModel,
    changes: &[RepositoryMutation],
) -> Result<(), RepositoryError> {
    let Some(record) = changes.iter().find_map(|m| match m {
        RepositoryMutation::RecordRouteFailoverV1(r) => Some(r),
        _ => None,
    }) else {
        return Ok(());
    };
    context(model, record)?;
    if changes.len() != 3
        || model
            .attempts
            .contains_key(&(record.operation, record.sequence))
        || model
            .route_failovers
            .contains_key(&(record.operation, record.sequence))
    {
        return Err(invalid());
    }
    let attempt = changes
        .iter()
        .find_map(|m| match m {
            RepositoryMutation::PutDeliveryAttempt(a)
                if a.operation_id == record.operation && a.sequence == record.sequence =>
            {
                Some(a)
            }
            _ => None,
        })
        .ok_or(invalid())?;
    if changes
        .iter()
        .filter(|m| matches!(m, RepositoryMutation::RecordRouteFailoverV1(_)))
        .count()
        != 1
        || changes
            .iter()
            .filter(|m| matches!(m,RepositoryMutation::ClaimStateAeadNonce(n) if *n==record.nonce))
            .count()
            != 1
    {
        return Err(invalid());
    }
    let prior = model
        .attempts
        .range((record.operation, 0)..=(record.operation, u32::MAX));
    if prior
        .clone()
        .next_back()
        .is_none_or(|(key, _)| key.1.checked_add(1) != Some(record.sequence))
    {
        return Err(invalid());
    }
    for (key, previous) in prior {
        if previous.attempt.exact_outer == attempt.exact_outer {
            return Err(invalid());
        }
        let journal = model.carrier_calls.get(key);
        let allowed = match previous.state {
            AttemptState::IntentPersisted => journal.is_none(),
            AttemptState::CarrierAccepted(_)
            | AttemptState::CarrierStored(_)
            | AttemptState::Rejected => {
                journal.is_some_and(|r| r.phase() == CarrierCallPhase::Resolved)
            }
            _ => false,
        };
        if !allowed {
            return Err(invalid());
        }
    }
    Ok(())
}
impl RepositoryContractModel {
    /// Borrows a binding, never an authenticated dispatch capability.
    #[must_use]
    pub fn route_failover_v1(
        &self,
        operation: DurableOperationId,
        sequence: u32,
    ) -> Option<&RouteFailoverBindingV1> {
        self.route_failovers.get(&(operation, sequence))
    }
    pub(super) fn record_route_failover(
        &mut self,
        record: RouteFailoverBindingV1,
    ) -> Result<(), RepositoryError> {
        context(self, &record)?;
        if self
            .route_failovers
            .contains_key(&(record.operation, record.sequence))
        {
            return Err(invalid());
        }
        if self.route_failovers.len() >= MAX_BINDINGS {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.route_failovers
            .insert((record.operation, record.sequence), record);
        Ok(())
    }
}
pub(super) fn validate_model(
    model: &RepositoryContractModel,
    nonces: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    if model.route_failovers.len() > MAX_BINDINGS {
        return Err(invalid());
    }
    for (key, record) in &model.route_failovers {
        context(model, record)?;
        if *key != (record.operation, record.sequence)
            || !model.state_aead_nonces.contains(&record.nonce)
            || !nonces.insert(record.nonce)
        {
            return Err(invalid());
        }
        let attempt = model.attempts.get(key).ok_or(invalid())?;
        if model
            .attempts
            .range((record.operation, 0)..(record.operation, record.sequence))
            .any(|(_, prior)| prior.attempt.exact_outer == attempt.attempt.exact_outer)
        {
            return Err(invalid());
        }
        // Prior journal states can legitimately change after this record commits.
        // Fresh eligibility is checked only during the original transaction.
    }
    Ok(())
}
