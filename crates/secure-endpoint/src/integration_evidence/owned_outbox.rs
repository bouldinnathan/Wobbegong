//! Reconstruct original DM source identity from sealed state, never a send grant.
use super::{
    CarrierOperationId, ConversationId, EndpointError, EventId, EvidenceStorageKeys, IdentityRoot,
    RepositoryContractModel, StoreAnchor, owned_dm, retained_inner, sent_ack_context,
};

/// Bounded discovery request; a continuation is tied to one observed snapshot.
/// It carries no permission to submit, cancel or reconcile an operation.
pub struct OutboxDmScanV1 {
    limit: usize,
    continuation: Option<(StoreAnchor, CarrierOperationId)>,
    rolling: bool,
}

impl OutboxDmScanV1 {
    /// Begin a fresh scan of up to 64 retained operation rows.
    /// # Errors
    /// A zero or oversized row limit is refused before native work begins.
    pub fn new(limit: usize) -> Result<Self, EndpointError> {
        if !(1..=wobbegong_secure_repository::MAX_OUTBOX_SCAN_ROWS_V1).contains(&limit) {
            return Err(EndpointError::EnvelopeBounds);
        }
        Ok(Self {
            limit,
            continuation: None,
            rolling: false,
        })
    }

    #[cfg(any(test, feature = "native-linux-supervised-carrier-evidence"))]
    pub(super) fn copy_request(&self) -> Self {
        Self {
            limit: self.limit,
            continuation: self.continuation,
            rolling: self.rolling,
        }
    }
}

/// Opaque DM operation locators from an authenticated repository snapshot.
/// Terminal and in-flight records remain visible. Each dispatch must separately
/// authenticate its retained source and current eligibility. No ciphertext,
/// plaintext, key, carrier claim or acknowledgement is returned.
pub struct OutboxDmPageV1 {
    operations: [Option<CarrierOperationId>; wobbegong_secure_repository::MAX_OUTBOX_SCAN_ROWS_V1],
    count: usize,
    next: Option<OutboxDmScanV1>,
    restart_required: bool,
    #[cfg(any(test, feature = "native-linux-supervised-carrier-evidence"))]
    automatic: [bool; wobbegong_secure_repository::MAX_OUTBOX_SCAN_ROWS_V1],
}

impl OutboxDmPageV1 {
    /// A commit invalidated the privately minted continuation. This empty result
    /// grants no authority; begin a fresh bounded scan under current custody.
    #[must_use]
    pub const fn restart_required(&self) -> bool {
        self.restart_required
    }

    /// Original DM operation locators, in stable repository order.
    pub fn operations(&self) -> impl Iterator<Item = CarrierOperationId> + '_ {
        self.operations[..self.count].iter().flatten().copied()
    }

    /// Continue after the last scanned row, including rows omitted as non-DMs.
    /// Any intervening commit makes this continuation stale. A full final page
    /// may produce one empty continuation page before exhaustion is known.
    #[must_use]
    pub fn next_page(&self) -> Option<OutboxDmScanV1> {
        self.next.as_ref().map(|next| OutboxDmScanV1 {
            limit: next.limit,
            continuation: next.continuation,
            rolling: next.rolling,
        })
    }

    // A scheduler traversal is a sequence of fresh authenticated snapshots, not
    // one consistent inventory. Keep the last scanned opaque position across
    // our own commits; new rows before it are visited on the next finite sweep.
    #[cfg(any(test, feature = "native-linux-supervised-carrier-evidence"))]
    pub(super) fn rolling_next(&self) -> Option<OutboxDmScanV1> {
        self.next_page().map(|mut next| {
            next.rolling = true;
            next
        })
    }

    #[cfg(any(test, feature = "native-linux-supervised-carrier-evidence"))]
    pub(super) fn automatic_operations(&self) -> impl Iterator<Item = CarrierOperationId> + '_ {
        self.operations[..self.count]
            .iter()
            .zip(&self.automatic)
            .filter_map(|(operation, candidate)| candidate.then_some(*operation).flatten())
    }
}

impl std::fmt::Debug for OutboxDmScanV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OutboxDmScanV1([REDACTED])")
    }
}

impl std::fmt::Debug for OutboxDmPageV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OutboxDmPageV1([REDACTED])")
    }
}

// Native owners authenticate repository custody and role continuity before this
// bounded index read. Source contents are authenticated only when dispatched.
#[cfg(any(
    test,
    all(target_os = "linux", feature = "native-linux-integration-evidence")
))]
pub(super) fn scan(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OutboxDmScanV1,
) -> Result<OutboxDmPageV1, EndpointError> {
    // A stale cursor is ordinary scheduling state, but a stale current snapshot
    // is still a refusal. Native custody and role continuity precede this read.
    model.verify_anchor(expected).map_err(|_| refused())?;
    let mut page = OutboxDmPageV1 {
        operations: [None; wobbegong_secure_repository::MAX_OUTBOX_SCAN_ROWS_V1],
        count: 0,
        next: None,
        restart_required: false,
        #[cfg(any(test, feature = "native-linux-supervised-carrier-evidence"))]
        automatic: [false; wobbegong_secure_repository::MAX_OUTBOX_SCAN_ROWS_V1],
    };
    let after = match request.continuation {
        Some((anchor, after)) if request.rolling || anchor == expected => Some(after),
        Some(_) => {
            page.restart_required = true;
            return Ok(page);
        }
        None => None,
    };
    let mut scanned = 0;
    let mut last = None;
    for operation in model
        .outbox_operations_after_v1(expected, after, request.limit)
        .map_err(|_| refused())?
    {
        scanned += 1;
        last = Some(operation);
        if let Some(claim) = model
            .outbox_event_claim_v1(expected, operation)
            .map_err(|_| refused())?
        {
            #[cfg(any(test, feature = "native-linux-supervised-carrier-evidence"))]
            {
                let event = model.event_commit(claim).ok_or_else(refused)?;
                page.automatic[page.count] = automatic_candidate(model, operation)
                    && !model.has_tombstone(event.content_handle())
                    && model.has_content_material(event.content_handle());
            }
            #[cfg(not(any(test, feature = "native-linux-supervised-carrier-evidence")))]
            let _ = claim;
            page.operations[page.count] = Some(operation);
            page.count += 1;
        }
    }
    if scanned == request.limit {
        page.next = last.map(|operation| OutboxDmScanV1 {
            limit: request.limit,
            continuation: Some((expected, operation)),
            rolling: false,
        });
    }
    Ok(page)
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    )
))]
fn automatic_candidate(model: &RepositoryContractModel, operation: CarrierOperationId) -> bool {
    use wobbegong_secure_repository::{AttemptState, CarrierCallPhase};
    // Observations only. A later dispatch reauthenticates source and journal;
    // this never permits takeover, revives erased content or creates failover.
    model.exact_attempt(operation, 2).is_none()
        && matches!(
            model.attempt_state(operation, 1),
            Some(AttemptState::IntentPersisted | AttemptState::Ambiguous)
        )
        && !model
            .carrier_call(operation, 1)
            .is_some_and(|call| matches!(call.phase(), CarrierCallPhase::InFlight { .. }))
}

/// Authenticated model-only source description for a retained outgoing operation.
/// Contains neither a message body nor ciphertext, key material or carrier claim.
/// It is not native custody, live output authority or permission to dispatch.
/// Every later action must reopen its source under current authenticated state.
pub struct OwnedOutboxDmSourceV1 {
    operation: CarrierOperationId,
    conversation: ConversationId,
    event: EventId,
    peer: IdentityRoot,
    anchor: StoreAnchor,
}

impl OwnedOutboxDmSourceV1 {
    /// Original durable operation, not a new operation or retry claim.
    #[must_use]
    pub const fn operation_id(&self) -> CarrierOperationId {
        self.operation
    }
    /// Original authenticated conversation identity.
    #[must_use]
    pub const fn conversation_id(&self) -> ConversationId {
        self.conversation
    }
    /// Original authenticated logical event identity.
    #[must_use]
    pub const fn event_id(&self) -> EventId {
        self.event
    }
    /// Peer from the sealed original context and current pinned history.
    #[must_use]
    pub const fn peer_identity(&self) -> IdentityRoot {
        self.peer
    }
    /// Exact model observation anchor; not independent native authentication.
    #[must_use]
    pub const fn store_anchor(&self) -> StoreAnchor {
        self.anchor
    }
}

impl std::fmt::Debug for OwnedOutboxDmSourceV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedOutboxDmSourceV1([REDACTED])")
    }
}

fn refused() -> EndpointError {
    EndpointError::AuthorizationRejected
}

// This returns an authenticated original, not an invocation grant. The shared
// carrier planner must still check the current attempt and durably claim a call.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn retained_for_dispatch(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: CarrierOperationId,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
) -> Result<super::SealedSubmission, EndpointError> {
    let source = restore(model, expected, operation, keys, owner)?;
    let original = model
        .outbox_intent(source.operation_id())
        .ok_or_else(refused)?
        .submission();
    // restore authenticates the sealed context's canonical-envelope digest and
    // membership. SealedSubmission binds route/lane/expiry to that same envelope.
    // Never reconstruct a body, ratchet, route wrapper or operation identifier.
    if original.durable_operation_id() != operation
        || model.exact_attempt(operation, 1) != Some(original)
    {
        return Err(refused());
    }
    model.verify_anchor(expected).map_err(|_| refused())?;
    Ok(original.clone())
}

pub(super) fn restore(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: CarrierOperationId,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
) -> Result<OwnedOutboxDmSourceV1, EndpointError> {
    let claim = model
        .outbox_event_claim_v1(expected, operation)
        .map_err(|_| refused())?
        .ok_or_else(refused)?;
    let author = owner.history.current_manifest().manifest();
    let local = author.device(owner.device).ok_or_else(refused)?;
    if local.is_revoked()
        || local.credential().keys().authorization_ed25519()
            != owner.authorization.verifying_key().to_bytes()
    {
        return Err(refused());
    }
    // Open only to discover the sealed identities. No descriptor is emitted until
    // ownership, both histories, source membership and the live catalogue verify.
    let discovered = sent_ack_context::open(model, claim, keys)?;
    let peer_identity = discovered.peer_identity();
    let conversation = discovered.conversation;
    drop(discovered);
    let peer = super::device_bound_history::read_pinned_root_history(
        model,
        expected,
        peer_identity,
        keys,
    )?;
    let context = sent_ack_context::authenticate(model, claim, owner, &peer, conversation, keys)?;
    let row = context
        .recipients
        .iter()
        .find(|r| r.operation == operation)
        .ok_or_else(refused)?;
    let recipient = peer
        .current_manifest()
        .manifest()
        .device(row.device)
        .ok_or_else(refused)?;
    if recipient.is_revoked()
        || recipient.credential().keys().olm_curve25519() != row.olm
        || recipient.credential().keys().authorization_ed25519() != row.authorization
    {
        return Err(refused());
    }
    let event = model.event_commit(claim).ok_or_else(refused)?;
    if model.has_tombstone(event.content_handle())
        || !model.has_content_material(event.content_handle())
    {
        return Err(refused());
    }
    let catalogue = model
        .recovery_catalog_record(event.content_handle())
        .ok_or_else(refused)?;
    if catalogue.sealed_metadata().as_bytes().len()
        != 81 + 1 + super::AEAD_NONCE_BYTES + super::AEAD_TAG_BYTES
    {
        return Err(refused());
    }
    sent_ack_context::retained_recovery_bucket(model, claim, owner, &peer, conversation, keys)?;
    // Legacy originals may predate capsules. Present capsules must authenticate;
    // absence never enables failover or reconstructs a missing original frame.
    if model.retained_inner_v1(operation).is_some() {
        drop(retained_inner::open(
            model, claim, &context, operation, keys,
        )?);
    }
    model.verify_anchor(expected).map_err(|_| refused())?;
    Ok(OwnedOutboxDmSourceV1 {
        operation,
        conversation,
        event: context.event,
        peer: peer_identity,
        anchor: expected,
    })
}
