//! Bounded discovery in an already authenticated repository snapshot.
use super::{
    DurableOperationId, OpaqueStateHandle, RepositoryContractModel, RepositoryError, StoreAnchor,
};
use std::ops::Bound::{Excluded, Unbounded};

/// Maximum opaque operation identifiers borrowed by one outbox scan page.
pub const MAX_OUTBOX_SCAN_ROWS_V1: usize = 64;

impl RepositoryContractModel {
    /// Finds the original event claim indexed by a committed outgoing operation.
    /// This is a source locator, not an authenticated event or dispatch permit.
    /// The endpoint must still open and authenticate its retained context and
    /// live content. ACK operations and standalone legacy intents have no event
    /// index and return `None`; no source is fabricated for them.
    ///
    /// # Errors
    /// Rejects a stale or forked expected anchor before revealing a locator.
    pub fn outbox_event_claim_v1(
        &self,
        expected: StoreAnchor,
        operation: DurableOperationId,
    ) -> Result<Option<OpaqueStateHandle>, RepositoryError> {
        self.verify_anchor(expected)?;
        Ok(self.event_operation_claims.get(&operation).copied())
    }

    /// Enumerates source locators for ACKs already committed into the outbox.
    /// A received message with a pending but unqueued ACK does not appear here.
    /// Resume with the last returned claim and the same expected anchor. The
    /// endpoint must authenticate the queued result and original receive context;
    /// this iterator grants no new ACK, send or journal authority.
    ///
    /// Uses the same fixed page ceiling as operation discovery and allocates no
    /// output buffer. Includes terminal records so reconciliation is not hidden.
    ///
    /// # Errors
    /// Rejects a stale/forked anchor or a zero/oversized page limit.
    pub fn queued_ack_claims_after_v1(
        &self,
        expected: StoreAnchor,
        after: Option<OpaqueStateHandle>,
        limit: usize,
    ) -> Result<impl Iterator<Item = OpaqueStateHandle> + '_, RepositoryError> {
        self.verify_anchor(expected)?;
        if !(1..=MAX_OUTBOX_SCAN_ROWS_V1).contains(&limit) {
            return Err(RepositoryError::CapacityExceeded);
        }
        Ok(self
            .queued_incoming_acks
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .take(limit)
            .map(|(claim, _)| *claim))
    }

    /// Enumerates retained operations in stable opaque-ID order without copying
    /// ciphertext or allocating a page. `after` is an exclusive position, not
    /// authority. Reuse the same expected anchor for every page; any intervening
    /// commit requires a fresh scan. Native callers must authenticate custody
    /// and the snapshot independently before using this model view.
    ///
    /// Includes terminal, uncertain and in-flight operations. Discovery neither
    /// selects retry eligibility nor grants a carrier claim, dispatch permission,
    /// recipient acknowledgement or permission to recover an abandoned call.
    /// The endpoint must authenticate each retained source before acting on it.
    ///
    /// # Errors
    /// Rejects a stale/forked anchor or a zero/oversized page limit.
    pub fn outbox_operations_after_v1(
        &self,
        expected: StoreAnchor,
        after: Option<DurableOperationId>,
        limit: usize,
    ) -> Result<impl Iterator<Item = DurableOperationId> + '_, RepositoryError> {
        self.verify_anchor(expected)?;
        if !(1..=MAX_OUTBOX_SCAN_ROWS_V1).contains(&limit) {
            return Err(RepositoryError::CapacityExceeded);
        }
        Ok(self
            .outbox
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .take(limit)
            .map(|(operation, _)| *operation))
    }
}
