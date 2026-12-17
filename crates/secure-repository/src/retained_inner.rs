//! Opaque encrypted original inner ciphertext; no decryption or send authority.
use super::{
    BTreeSet, Debug, DurableOperationId, Formatter, MAX_OUTBOX_OPERATIONS, OpaqueStateHandle,
    RepositoryContractModel, RepositoryError, RepositoryMutation, SealedState, StateAeadNonce,
};

/// Capsule envelope: magic, nine commitments, version, length, bounded inner,
/// and the state AEAD's version byte, 12-byte nonce and 16-byte tag. Endpoint parsing is stricter.
pub const MAX_RETAINED_INNER_CAPSULE_BYTES_V1: usize = 8 + 9 * 32 + 8 + 4 + 65_423 + 1 + 12 + 16;

/// Immutable original-event binding. Ciphertext is authenticated by the endpoint.
#[derive(Clone, Eq, PartialEq)]
pub struct RetainedInnerCapsuleV1 {
    pub(super) event: OpaqueStateHandle,
    pub(super) operation: DurableOperationId,
    pub(super) nonce: StateAeadNonce,
    pub(super) sealed: SealedState,
}
impl RetainedInnerCapsuleV1 {
    /// Groups opaque sealed data, without interpreting or authorizing it.
    /// # Errors
    /// Rejects data outside the bounded capsule envelope.
    pub fn new(
        event: OpaqueStateHandle,
        operation: DurableOperationId,
        nonce: StateAeadNonce,
        sealed: SealedState,
    ) -> Result<Self, RepositoryError> {
        let value = Self {
            event,
            operation,
            nonce,
            sealed,
        };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<(), RepositoryError> {
        if !(29..=MAX_RETAINED_INNER_CAPSULE_BYTES_V1).contains(&self.sealed.as_bytes().len()) {
            return Err(invalid());
        }
        Ok(())
    }
    /// Original event's opaque replay claim.
    #[must_use]
    pub const fn event(&self) -> OpaqueStateHandle {
        self.event
    }
    /// Stable original fanout operation; never a new logical send.
    #[must_use]
    pub const fn operation(&self) -> DurableOperationId {
        self.operation
    }
    /// Independently claimed state-encryption nonce.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }
    /// Sealed bytes; their presence does not authorize a route or carrier call.
    #[must_use]
    pub const fn sealed(&self) -> &SealedState {
        &self.sealed
    }
}
impl Debug for RetainedInnerCapsuleV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("RetainedInnerCapsuleV1([REDACTED])")
    }
}
const fn invalid() -> RepositoryError {
    RepositoryError::InvalidEventCommit
}

pub(super) fn validate_coupling(
    model: &RepositoryContractModel,
    changes: &[RepositoryMutation],
) -> Result<(), RepositoryError> {
    // Borrowed scans allocate no extra scratch trees. Require complete fanout
    // whenever a new event opts into retained-inner storage; legacy events remain valid.
    for change in changes {
        let RepositoryMutation::RecordRetainedInnerV1(record) = change else {
            continue;
        };
        record.validate()?;
        if model.retained_inner.contains_key(&record.operation)
            || model.event_commits.contains_key(&record.event)
            || changes
                .iter()
                .filter(|m| {
                    matches!(m,
                RepositoryMutation::RecordRetainedInnerV1(r) if r.operation == record.operation)
                })
                .count()
                != 1
            || changes
                .iter()
                .filter(|m| {
                    matches!(m,
                RepositoryMutation::RecordSentEventAckContext(c) if c.event == record.event)
                })
                .count()
                != 1
        {
            return Err(invalid());
        }
        let event = changes
            .iter()
            .find_map(|m| match m {
                RepositoryMutation::RecordEventCommit(e) if e.replay_claim == record.event => {
                    Some(e)
                }
                _ => None,
            })
            .ok_or(invalid())?;
        if !event.operation_ids.contains(&record.operation)
            || changes
                .iter()
                .filter(|m| {
                    matches!(m,
                RepositoryMutation::RecordRetainedInnerV1(r) if r.event == record.event)
                })
                .count()
                != event.operation_ids.len()
        {
            return Err(invalid());
        }
    }
    Ok(())
}
impl RepositoryContractModel {
    /// Reads opaque original ciphertext; caller must authenticate all bindings.
    #[must_use]
    pub fn retained_inner_v1(
        &self,
        operation: DurableOperationId,
    ) -> Option<&RetainedInnerCapsuleV1> {
        self.retained_inner.get(&operation)
    }
    pub(super) fn record_retained_inner(
        &mut self,
        record: RetainedInnerCapsuleV1,
    ) -> Result<(), RepositoryError> {
        record.validate()?;
        if self.retained_inner.contains_key(&record.operation) {
            return Err(invalid());
        }
        if self.retained_inner.len() >= MAX_OUTBOX_OPERATIONS {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.retained_inner.insert(record.operation, record);
        Ok(())
    }
}
pub(super) fn validate_model(
    model: &RepositoryContractModel,
    nonces: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    if model.retained_inner.len() > MAX_OUTBOX_OPERATIONS {
        return Err(invalid());
    }
    for (operation, record) in &model.retained_inner {
        record.validate()?;
        if *operation != record.operation
            || model.event_operation_claims.get(operation) != Some(&record.event)
            || !model.sent_event_ack_contexts.contains_key(&record.event)
            || !model.state_aead_nonces.contains(&record.nonce)
            || !nonces.insert(record.nonce)
        {
            return Err(invalid());
        }
        let event = model.event_commits.get(&record.event).ok_or(invalid())?;
        if event.intent.operation_ids.iter().any(|op| {
            model
                .retained_inner
                .get(op)
                .is_none_or(|r| r.event != record.event)
        }) {
            return Err(invalid());
        }
        let outbox = model.outbox.get(operation).ok_or(invalid())?;
        let first = model.attempts.get(&(*operation, 1)).ok_or(invalid())?;
        if first.attempt.exact_outer != outbox.submission {
            return Err(invalid());
        }
    }
    Ok(())
}
