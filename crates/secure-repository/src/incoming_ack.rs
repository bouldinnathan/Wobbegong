//! Atomic pending-ACK to outbox coupling. All payloads are already sealed.

use super::{
    BTreeSet, ContractCommit, Debug, DeliveryAttempt, DurableOperationId, Formatter,
    MAX_INCOMING_COMMITS, OpaqueStateHandle, OutboxIntent, RatchetAdvance, RepositoryContractModel,
    RepositoryError, RepositoryMutation, SealedState, StateAeadNonce,
};

/// Maximum endpoint-sealed restart/result binding for one queued acknowledgement.
pub const MAX_INCOMING_ACK_RESULT_BYTES: usize = 4_096;

/// One established-session advance, exact ACK outbox/first attempt and result.
///
/// Only its two fresh state-nonce claims may share the transaction. This never
/// erases the original receive receipt or asks for an acknowledgement of an ACK.
#[derive(Clone, Eq, PartialEq)]
pub struct IncomingAckQueueBatch {
    pub(super) incoming_claim: OpaqueStateHandle,
    pub(super) pending_ack_nonce: StateAeadNonce,
    pub(super) ratchet: RatchetAdvance,
    pub(super) outbox: OutboxIntent,
    pub(super) attempt: DeliveryAttempt,
    pub(super) sealed_result: SealedState,
    pub(super) result_nonce: StateAeadNonce,
}

impl IncomingAckQueueBatch {
    /// Groups a sealed ACK effect; authorization belongs to the endpoint.
    ///
    /// # Errors
    /// Refuses bootstrap/uncoupled ratchets, ACK loops, mismatched first attempts,
    /// reused nonces and oversized result bindings.
    pub fn new(
        incoming_claim: OpaqueStateHandle,
        pending_ack_nonce: StateAeadNonce,
        ratchet: RatchetAdvance,
        outbox: OutboxIntent,
        attempt: DeliveryAttempt,
        sealed_result: SealedState,
        result_nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        let value = Self {
            incoming_claim,
            pending_ack_nonce,
            ratchet,
            outbox,
            attempt,
            sealed_result,
            result_nonce,
        };
        value.validate()?;
        Ok(value)
    }

    pub(super) fn validate(&self) -> Result<(), RepositoryError> {
        if self.ratchet.expected_version == 0
            || self.ratchet.expected_version.checked_add(1) != Some(self.ratchet.new_version)
            || self.ratchet.state_aead_nonce.is_none()
            || self.ratchet.first_use_prekey_claim.is_some()
            || self.outbox.expected_device_acknowledgements != 0
            || self.attempt.sequence != 1
            || self.attempt.operation_id != self.outbox.submission.durable_operation_id()
            || self.attempt.exact_outer != self.outbox.submission
            || self.sealed_result.as_bytes().is_empty()
            || self.sealed_result.as_bytes().len() > MAX_INCOMING_ACK_RESULT_BYTES
            || self.nonces().len() != 2
            || self.nonces().contains(&self.pending_ack_nonce)
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn nonces(&self) -> BTreeSet<StateAeadNonce> {
        [self.result_nonce]
            .into_iter()
            .chain(self.ratchet.state_aead_nonce)
            .collect()
    }
}

impl Debug for IncomingAckQueueBatch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("IncomingAckQueueBatch([REDACTED])")
    }
}

/// Retained exact ACK queue result, independent of the original receive commit.
/// This is not sending, delivery, peer acknowledgement or local durability.
#[derive(Clone, Eq, PartialEq)]
pub struct QueuedIncomingAck {
    pub(super) incoming_claim: OpaqueStateHandle,
    pub(super) pending_ack_nonce: StateAeadNonce,
    pub(super) ratchet_version: u64,
    pub(super) operation: DurableOperationId,
    pub(super) sealed_result: SealedState,
    pub(super) result_nonce: StateAeadNonce,
    pub(super) commit: ContractCommit,
}

impl QueuedIncomingAck {
    /// Original pending obligation nonce, not a new send capability.
    #[must_use]
    pub const fn pending_ack_nonce(&self) -> StateAeadNonce {
        self.pending_ack_nonce
    }
    /// Ratchet version installed by this queue transaction, not the latest one.
    #[must_use]
    pub const fn ratchet_version(&self) -> u64 {
        self.ratchet_version
    }
    /// Exact retained operation; authenticate the sealed result before reuse.
    #[must_use]
    pub const fn operation_id(&self) -> DurableOperationId {
        self.operation
    }
    /// Borrows endpoint-sealed queue context.
    #[must_use]
    pub const fn sealed_result(&self) -> &SealedState {
        &self.sealed_result
    }
    /// Nonce independently claimed with the queue result.
    #[must_use]
    pub const fn result_nonce(&self) -> StateAeadNonce {
        self.result_nonce
    }
    /// Original non-durable queue commit, not the earlier receive commit.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
}

impl Debug for QueuedIncomingAck {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("QueuedIncomingAck([REDACTED])")
    }
}

const fn invalid() -> RepositoryError {
    RepositoryError::InvalidIncomingCommit
}

pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    let mut batches = mutations.iter().filter_map(|m| match m {
        RepositoryMutation::CommitIncomingAckQueue(value) => Some(value.as_ref()),
        _ => None,
    });
    let Some(batch) = batches.next() else {
        return Ok(());
    };
    batch.validate()?;
    let nonces = batch.nonces();
    if batches.next().is_some()
        || mutations.len() != 3
        || mutations.iter().any(|m| match m {
            RepositoryMutation::CommitIncomingAckQueue(_) => false,
            RepositoryMutation::ClaimStateAeadNonce(nonce) => !nonces.contains(nonce),
            _ => true,
        })
        || mutations
            .iter()
            .filter_map(|m| match m {
                RepositoryMutation::ClaimStateAeadNonce(nonce) => Some(*nonce),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            != nonces
    {
        return Err(invalid());
    }
    Ok(())
}

impl RepositoryContractModel {
    /// Borrows an exact queued result. It must be authenticated by the endpoint.
    #[must_use]
    pub fn queued_incoming_ack(&self, claim: OpaqueStateHandle) -> Option<&QueuedIncomingAck> {
        self.queued_incoming_acks.get(&claim)
    }

    pub(super) fn commit_incoming_ack_queue(
        &mut self,
        batch: IncomingAckQueueBatch,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        batch.validate()?;
        let incoming = self
            .incoming_commits
            .get(&batch.incoming_claim)
            .ok_or_else(invalid)?;
        if incoming.pending_ack.nonce != batch.pending_ack_nonce
            || batch.ratchet.handle != incoming.ratchet_handle
            || batch.ratchet.expected_version < incoming.ratchet_version
            || self
                .queued_incoming_acks
                .contains_key(&batch.incoming_claim)
            || self
                .outbox
                .contains_key(&batch.outbox.submission.durable_operation_id())
            || self.queued_incoming_acks.len() >= MAX_INCOMING_COMMITS
            || !self.state_aead_nonces.contains(&batch.pending_ack_nonce)
            || !batch
                .nonces()
                .iter()
                .all(|n| self.state_aead_nonces.contains(n))
        {
            return Err(invalid());
        }
        let record = QueuedIncomingAck {
            incoming_claim: batch.incoming_claim,
            pending_ack_nonce: batch.pending_ack_nonce,
            ratchet_version: batch.ratchet.new_version,
            operation: batch.outbox.submission.durable_operation_id(),
            sealed_result: batch.sealed_result,
            result_nonce: batch.result_nonce,
            commit,
        };
        self.advance_ratchet(batch.ratchet)?;
        self.put_outbox(batch.outbox)?;
        self.put_attempt(batch.attempt)?;
        self.queued_incoming_acks
            .insert(record.incoming_claim, record);
        Ok(())
    }
}

pub(super) fn validate_model(
    model: &RepositoryContractModel,
    nonces: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    if model.queued_incoming_acks.len() > MAX_INCOMING_COMMITS {
        return Err(invalid());
    }
    let mut versions: BTreeSet<_> = model
        .incoming_commits
        .values()
        .map(|r| (r.ratchet_handle, r.ratchet_version))
        .collect();
    let mut generations: BTreeSet<_> = model
        .incoming_commits
        .values()
        .map(|r| r.commit.generation)
        .collect();
    let mut operations = BTreeSet::new();
    for (claim, record) in &model.queued_incoming_acks {
        let incoming = model.incoming_commits.get(claim).ok_or_else(invalid)?;
        let outbox = model.outbox.get(&record.operation).ok_or_else(invalid)?;
        if claim != &record.incoming_claim
            || incoming.pending_ack.nonce != record.pending_ack_nonce
            || record.ratchet_version <= incoming.ratchet_version
            || model
                .ratchet_version(incoming.ratchet_handle)
                .is_none_or(|v| v < record.ratchet_version)
            || !versions.insert((incoming.ratchet_handle, record.ratchet_version))
            || !operations.insert(record.operation)
            || model.event_operation_claims.contains_key(&record.operation)
            || outbox.expected_device_acknowledgements != 0
            || model.exact_attempt(record.operation, 1) != Some(&outbox.submission)
            || record.sealed_result.as_bytes().is_empty()
            || record.sealed_result.as_bytes().len() > MAX_INCOMING_ACK_RESULT_BYTES
            || !model.state_aead_nonces.contains(&record.result_nonce)
            || !nonces.insert(record.result_nonce)
            || record.commit.generation != record.commit.anchor.generation()
            || record.commit.generation <= incoming.commit.generation
            || record.commit.generation > model.generation
            || !generations.insert(record.commit.generation)
            || record.commit.anchor.writer_epoch() != model.writer_epoch
            || (record.commit.generation == model.generation
                && record.commit.anchor != model.anchor())
        {
            return Err(invalid());
        }
    }
    Ok(())
}
