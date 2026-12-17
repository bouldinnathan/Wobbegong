//! Sealed original-recipient authority and atomic received-ACK effects.
//! The endpoint authenticates ciphertext; these types enforce persistence only.

#[cfg(test)]
#[path = "ack_receive_tests.rs"]
mod tests;

use super::{
    BTreeSet, ContractCommit, Debug, DurableOperationId, Formatter, MAX_EVENT_COMMITS,
    MAX_OUTBOX_OPERATIONS, MAX_REPLAY_CLAIMS, OpaqueAckClaim, OpaqueStateHandle, RatchetAdvance,
    RepositoryContractModel, RepositoryError, RepositoryMutation, SealedState, StateAeadNonce,
    insert_unique_bounded,
};

/// Bounded encrypted fanout context; contains no message body.
pub const MAX_SENT_ACK_CONTEXT_BYTES: usize = 16_384;
/// Bounded encrypted authenticated ACK receipt, not another message.
pub const MAX_RECEIVED_ACK_RESULT_BYTES: usize = 4_096;

/// Endpoint-sealed recipient/session membership installed with its original event.
#[derive(Clone, Eq, PartialEq)]
pub struct SentEventAckContext {
    pub(super) event: OpaqueStateHandle,
    pub(super) nonce: StateAeadNonce,
    pub(super) sealed: SealedState,
}

impl SentEventAckContext {
    /// Groups already sealed authority. No retrospective installation is allowed.
    ///
    /// # Errors
    /// Refuses empty or oversized sealed context.
    pub fn new(
        event: OpaqueStateHandle,
        nonce: StateAeadNonce,
        sealed: SealedState,
    ) -> Result<Self, RepositoryError> {
        let value = Self {
            event,
            nonce,
            sealed,
        };
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> Result<(), RepositoryError> {
        if self.sealed.as_bytes().is_empty()
            || self.sealed.as_bytes().len() > MAX_SENT_ACK_CONTEXT_BYTES
        {
            return Err(invalid());
        }
        Ok(())
    }
    /// Nonce independently claimed with the event.
    #[must_use]
    pub const fn nonce(&self) -> StateAeadNonce {
        self.nonce
    }
    /// Borrows encrypted recipient membership, not trusted parsed authority.
    #[must_use]
    pub const fn sealed_context(&self) -> &SealedState {
        &self.sealed
    }
}

impl Debug for SentEventAckContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("SentEventAckContext([REDACTED])")
    }
}

#[derive(Clone, Eq, PartialEq)]
pub(super) struct SentEventAckRecord {
    pub(super) context: SentEventAckContext,
    pub(super) commit: ContractCommit,
}

/// One received signed ACK: established ratchet, replay, device credit and receipt.
/// Only its two fresh nonce claims may accompany this batch. No content/outbox
/// write, pending ACK, account replacement or ACK-of-ACK is permitted.
#[derive(Clone, Eq, PartialEq)]
pub struct ReceivedDeviceAckBatch {
    pub(super) replay: OpaqueStateHandle,
    pub(super) request_digest: [u8; 32],
    pub(super) event: OpaqueStateHandle,
    pub(super) operation: DurableOperationId,
    pub(super) device_claim: OpaqueAckClaim,
    pub(super) ratchet: RatchetAdvance,
    pub(super) result: SealedState,
    pub(super) result_nonce: StateAeadNonce,
}

impl ReceivedDeviceAckBatch {
    /// Groups endpoint-authenticated sealed effects; does not verify signatures.
    ///
    /// # Errors
    /// Refuses bootstrap, skipped versions, uncoupled/reused nonces and bounds.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        replay: OpaqueStateHandle,
        request_digest: [u8; 32],
        event: OpaqueStateHandle,
        operation: DurableOperationId,
        device_claim: OpaqueAckClaim,
        ratchet: RatchetAdvance,
        result: SealedState,
        result_nonce: StateAeadNonce,
    ) -> Result<Self, RepositoryError> {
        let value = Self {
            replay,
            request_digest,
            event,
            operation,
            device_claim,
            ratchet,
            result,
            result_nonce,
        };
        value.validate()?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> Result<(), RepositoryError> {
        if self.request_digest == [0; 32]
            || self.ratchet.expected_version == 0
            || self.ratchet.expected_version.checked_add(1) != Some(self.ratchet.new_version)
            || self.ratchet.state_aead_nonce.is_none()
            || self.ratchet.first_use_prekey_claim.is_some()
            || self.result.as_bytes().is_empty()
            || self.result.as_bytes().len() > MAX_RECEIVED_ACK_RESULT_BYTES
            || self.nonces().len() != 2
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

impl Debug for ReceivedDeviceAckBatch {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReceivedDeviceAckBatch([REDACTED])")
    }
}

/// Retained non-durable authenticated ACK result. No content or send capability.
#[derive(Clone, Eq, PartialEq)]
pub struct ReceivedDeviceAckRecord {
    pub(super) replay: OpaqueStateHandle,
    pub(super) request_digest: [u8; 32],
    pub(super) event: OpaqueStateHandle,
    pub(super) operation: DurableOperationId,
    pub(super) device_claim: OpaqueAckClaim,
    pub(super) ratchet: OpaqueStateHandle,
    pub(super) version: u64,
    pub(super) result: SealedState,
    pub(super) result_nonce: StateAeadNonce,
    pub(super) commit: ContractCommit,
}

impl ReceivedDeviceAckRecord {
    /// Original event replay handle, not decoded event contents.
    #[must_use]
    pub const fn event_claim(&self) -> OpaqueStateHandle {
        self.event
    }
    /// Exactly one original recipient operation.
    #[must_use]
    pub const fn operation_id(&self) -> DurableOperationId {
        self.operation
    }
    /// Deterministic endpoint-authenticated device credit.
    #[must_use]
    pub const fn device_claim(&self) -> OpaqueAckClaim {
        self.device_claim
    }
    /// Established session advanced by this receipt.
    #[must_use]
    pub const fn ratchet_handle(&self) -> OpaqueStateHandle {
        self.ratchet
    }
    /// Version installed at this receipt, not the latest one.
    #[must_use]
    pub const fn ratchet_version(&self) -> u64 {
        self.version
    }
    /// Borrows sealed receipt bytes for endpoint authentication.
    #[must_use]
    pub const fn sealed_result(&self) -> &SealedState {
        &self.result
    }
    /// Independently claimed receipt nonce.
    #[must_use]
    pub const fn result_nonce(&self) -> StateAeadNonce {
        self.result_nonce
    }
    /// Original non-durable commit, including after later state changes.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
    /// Compares the exact incoming binding without publishing the retained hash.
    ///
    /// Prefer this comparison for retries; reading the stored digest below must
    /// never substitute for matching the actual retried input.
    #[must_use]
    pub fn matches_request_digest(&self, candidate: [u8; 32]) -> bool {
        self.request_digest
            .iter()
            .zip(candidate)
            .fold(0_u8, |d, (a, b)| d | (*a ^ b))
            == 0
    }

    /// Stored request binding for authenticating the sealed receipt after restart.
    /// This is untrusted persistence metadata until endpoint AEAD and signature
    /// checks succeed. It grants no retry, receipt or delivery authority and must
    /// not be logged. Diagnostics remain redacted.
    #[must_use]
    pub const fn request_binding_digest(&self) -> [u8; 32] {
        self.request_digest
    }
}

impl Debug for ReceivedDeviceAckRecord {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReceivedDeviceAckRecord([REDACTED])")
    }
}

const fn invalid() -> RepositoryError {
    RepositoryError::InvalidIncomingCommit
}

pub(super) fn validate_coupling(
    repository: &RepositoryContractModel,
    mutations: &[RepositoryMutation],
) -> Result<(), RepositoryError> {
    let received: Vec<_> = mutations
        .iter()
        .filter_map(|m| {
            if let RepositoryMutation::CommitReceivedDeviceAck(b) = m {
                Some(b)
            } else {
                None
            }
        })
        .collect();
    if let Some(batch) = received.first() {
        batch.validate()?;
        let nonces = batch.nonces();
        if received.len() != 1
            || mutations.len() != 3
            || mutations.iter().any(|m| match m {
                RepositoryMutation::CommitReceivedDeviceAck(_) => false,
                RepositoryMutation::ClaimStateAeadNonce(n) => !nonces.contains(n),
                _ => true,
            })
            || mutations
                .iter()
                .filter_map(|m| {
                    if let RepositoryMutation::ClaimStateAeadNonce(n) = m {
                        Some(*n)
                    } else {
                        None
                    }
                })
                .collect::<BTreeSet<_>>()
                != nonces
        {
            return Err(invalid());
        }
    }
    let bound_now: BTreeSet<_> = mutations
        .iter()
        .filter_map(|m| match m {
            RepositoryMutation::RecordSentEventAckContext(c) => Some(c.event),
            _ => None,
        })
        .collect();
    let mut events = BTreeSet::new();
    for mutation in mutations {
        match mutation {
            RepositoryMutation::RecordSentEventAckContext(context) => {
                let count = mutations
                    .iter()
                    .filter(|mutation| {
                        matches!(mutation, RepositoryMutation::RecordEventCommit(event)
                        if event.replay_claim == context.event)
                    })
                    .count();
                if count != 1
                    || !events.insert(context.event)
                    || repository.event_commits.contains_key(&context.event)
                {
                    return Err(invalid());
                }
            }
            RepositoryMutation::RecordVerifiedDeviceAck { operation_id, .. }
                if repository
                    .event_operation_claims
                    .get(operation_id)
                    .is_some_and(|event| {
                        repository.sent_event_ack_contexts.contains_key(event)
                    })
                    || mutations.iter().any(|mutation| {
                        matches!(mutation, RepositoryMutation::RecordEventCommit(event)
                            if bound_now.contains(&event.replay_claim)
                                && event.operation_ids.contains(operation_id))
                    }) =>
            {
                return Err(invalid());
            }
            _ => {}
        }
    }
    Ok(())
}

impl RepositoryContractModel {
    /// Original encrypted fanout; absent for legacy events, never synthesized.
    #[must_use]
    pub fn sent_event_ack_context(&self, event: OpaqueStateHandle) -> Option<&SentEventAckContext> {
        self.sent_event_ack_contexts.get(&event).map(|r| &r.context)
    }
    /// Exact received-ACK receipt, not authenticated until opened by the endpoint.
    #[must_use]
    pub fn received_device_ack(
        &self,
        replay: OpaqueStateHandle,
    ) -> Option<&ReceivedDeviceAckRecord> {
        self.received_device_acks.get(&replay)
    }
    /// Bounded opaque inventory for exact incoming retry discovery; never log it.
    #[must_use = "consume the returned opaque handle inventory"]
    pub fn received_device_ack_handles(
        &self,
    ) -> impl ExactSizeIterator<Item = OpaqueStateHandle> + '_ {
        self.received_device_acks.keys().copied()
    }

    /// Reads at most sixteen opaque receipt handles strictly after `after`.
    /// Uses a tree seek without allocating or scanning earlier records. Keep the
    /// original expected anchor between pages; an empty page marks the end.
    /// These are untrusted inventory handles, not authenticated ACK evidence.
    /// Never log them or infer recipient delivery from their presence.
    ///
    /// # Errors
    /// Refuses any generation, writer or tip change against the expected anchor.
    pub fn received_device_ack_page(
        &self,
        expected: super::StoreAnchor,
        after: Option<OpaqueStateHandle>,
    ) -> Result<impl Iterator<Item = OpaqueStateHandle> + '_, RepositoryError> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.verify_anchor(expected)?;
        Ok(self
            .received_device_acks
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .take(16)
            .map(|(handle, _)| *handle))
    }

    pub(super) fn record_sent_ack_context(
        &mut self,
        context: SentEventAckContext,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        if self
            .event_commits
            .get(&context.event)
            .is_none_or(|r| r.commit != commit)
            || self.sent_event_ack_contexts.contains_key(&context.event)
            || self.sent_event_ack_contexts.len() >= MAX_EVENT_COMMITS
            || !self.state_aead_nonces.contains(&context.nonce)
        {
            return Err(invalid());
        }
        self.sent_event_ack_contexts
            .insert(context.event, SentEventAckRecord { context, commit });
        Ok(())
    }

    pub(super) fn commit_received_ack(
        &mut self,
        batch: ReceivedDeviceAckBatch,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        batch.validate()?;
        if !self.sent_event_ack_contexts.contains_key(&batch.event)
            || self.event_operation_claims.get(&batch.operation) != Some(&batch.event)
            || self
                .outbox
                .get(&batch.operation)
                .is_none_or(|o| o.expected_device_acknowledgements != 1)
            || self
                .ack_claims
                .get(&batch.operation)
                .is_some_and(|c| !c.is_empty())
            || self.received_device_acks.contains_key(&batch.replay)
            || self.received_device_acks.len() >= MAX_OUTBOX_OPERATIONS
            || self
                .received_device_acks
                .values()
                .any(|r| r.request_digest == batch.request_digest || r.operation == batch.operation)
            || !batch
                .nonces()
                .iter()
                .all(|n| self.state_aead_nonces.contains(n))
        {
            return Err(invalid());
        }
        let record = ReceivedDeviceAckRecord {
            replay: batch.replay,
            request_digest: batch.request_digest,
            event: batch.event,
            operation: batch.operation,
            device_claim: batch.device_claim,
            ratchet: batch.ratchet.handle,
            version: batch.ratchet.new_version,
            result: batch.result,
            result_nonce: batch.result_nonce,
            commit,
        };
        insert_unique_bounded(
            &mut self.replay_claims,
            batch.replay,
            MAX_REPLAY_CLAIMS,
            RepositoryError::ReplayDetected,
        )?;
        self.advance_ratchet(batch.ratchet)?;
        self.record_ack(batch.operation, batch.device_claim)?;
        self.received_device_acks.insert(record.replay, record);
        Ok(())
    }
}

// Keep the complete cross-record acceptance predicate together for review.
#[allow(clippy::too_many_lines)]
pub(super) fn validate_model(
    model: &RepositoryContractModel,
    nonces: &mut BTreeSet<StateAeadNonce>,
) -> Result<(), RepositoryError> {
    if model.sent_event_ack_contexts.len() > MAX_EVENT_COMMITS
        || model.received_device_acks.len() > MAX_OUTBOX_OPERATIONS
    {
        return Err(invalid());
    }
    for (event, record) in &model.sent_event_ack_contexts {
        let context = &record.context;
        if *event != context.event
            || model
                .event_commits
                .get(event)
                .is_none_or(|r| r.commit != record.commit)
            || context.sealed.as_bytes().is_empty()
            || context.sealed.as_bytes().len() > MAX_SENT_ACK_CONTEXT_BYTES
            || !model.state_aead_nonces.contains(&context.nonce)
            || !nonces.insert(context.nonce)
        {
            return Err(invalid());
        }
    }
    let mut operations = BTreeSet::new();
    let mut requests = BTreeSet::new();
    let mut versions: BTreeSet<_> = model
        .incoming_commits
        .values()
        .map(|r| (r.ratchet_handle, r.ratchet_version))
        .collect();
    for record in model.queued_incoming_acks.values() {
        let incoming = model
            .incoming_commits
            .get(&record.incoming_claim)
            .ok_or_else(invalid)?;
        versions.insert((incoming.ratchet_handle, record.ratchet_version));
    }
    let mut generations: BTreeSet<_> = model
        .incoming_commits
        .values()
        .map(|r| r.commit.generation)
        .chain(
            model
                .queued_incoming_acks
                .values()
                .map(|r| r.commit.generation),
        )
        .chain(
            model
                .event_commits
                .values()
                .map(|record| record.commit.generation),
        )
        .collect();
    for (replay, record) in &model.received_device_acks {
        let sent = model
            .sent_event_ack_contexts
            .get(&record.event)
            .ok_or_else(invalid)?;
        if *replay != record.replay
            || !model.replay_claims.contains(replay)
            || model.event_commits.contains_key(replay)
            || model.incoming_commits.contains_key(replay)
            || model.event_operation_claims.get(&record.operation) != Some(&record.event)
            || model
                .outbox
                .get(&record.operation)
                .is_none_or(|o| o.expected_device_acknowledgements != 1)
            || model.ack_claims.get(&record.operation)
                != Some(&BTreeSet::from([record.device_claim]))
            || !operations.insert(record.operation)
            || !requests.insert(record.request_digest)
            || record.request_digest == [0; 32]
            || record.version < 2
            || model.ratchets.get(&record.ratchet).is_none_or(|ratchet| {
                ratchet.version < record.version || ratchet.state_aead_nonce.is_none()
            })
            || !versions.insert((record.ratchet, record.version))
            || !generations.insert(record.commit.generation)
            || record.result.as_bytes().is_empty()
            || record.result.as_bytes().len() > MAX_RECEIVED_ACK_RESULT_BYTES
            || !model.state_aead_nonces.contains(&record.result_nonce)
            || !nonces.insert(record.result_nonce)
            || record.commit.generation != record.commit.anchor.generation()
            || record.commit.generation <= sent.commit.generation
            || record.commit.generation > model.generation
            || record.commit.anchor.writer_epoch() != model.writer_epoch
            || (record.commit.generation == model.generation
                && record.commit.anchor != model.anchor())
        {
            return Err(invalid());
        }
    }
    // A bound operation cannot gain a caller-inserted legacy credit without a receipt.
    for operation in model.ack_claims.keys() {
        if model
            .event_operation_claims
            .get(operation)
            .is_some_and(|event| model.sent_event_ack_contexts.contains_key(event))
            && !operations.contains(operation)
        {
            return Err(invalid());
        }
    }
    Ok(())
}
