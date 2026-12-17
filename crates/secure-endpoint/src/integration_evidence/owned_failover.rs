//! Explicit model preparation of a fresh outer for an authenticated original event.
//! This supplies neither native durability nor carrier invocation authority.
use super::{
    CarrierOperationId, ContractCommit, ConversationId, DeviceId, Digest, EndpointError, EventId,
    EvidenceStorageKeys, IdentityRoot, OpaqueStateHandle, RepositoryContractModel,
    RepositoryMutation, RepositoryTransaction, SealedSubmission, Sha256, StoreAnchor, Zeroizing,
    owned_dm, owned_routes, retained_inner, sent_ack_context,
};
use crate::{ExpiryBucket, RouteDirection};
use wobbegong_secure_identity::VerifiedContact;
use wobbegong_secure_repository::{AttemptNonce, DeliveryAttempt, StoreGeneration};
#[path = "owned_failover_binding.rs"]
mod binding;

/// Explicit original-operation and prior-attempt intent. Time is evidence only.
/// No route bytes, keys, ratchet state or journal claims are accepted.
#[derive(Clone, Copy)]
pub struct OwnedRouteFailoverRequestV1 {
    peer: IdentityRoot,
    conversation: ConversationId,
    event: EventId,
    operation: CarrierOperationId,
    prior: u32,
    current: ExpiryBucket,
}
impl OwnedRouteFailoverRequestV1 {
    /// Bind an explicit request to a previously verified contact and original event.
    /// # Errors
    /// Refuses an invalid prior attempt. Actual membership is authenticated later.
    pub fn new(
        peer: VerifiedContact,
        conversation: ConversationId,
        event: EventId,
        operation: CarrierOperationId,
        prior: u32,
        current: ExpiryBucket,
    ) -> Result<Self, EndpointError> {
        if !(1..32).contains(&prior) {
            return Err(rejected());
        }
        Ok(Self {
            peer: peer.identity_root(),
            conversation,
            event,
            operation,
            prior,
            current,
        })
    }
}
/// Model-only exact attempt receipt. Does not permit external submission.
pub struct OwnedRouteFailoverOutcomeV1 {
    submission: SealedSubmission,
    sequence: u32,
    commit: Option<ContractCommit>,
}
impl OwnedRouteFailoverOutcomeV1 {
    /// Exact retained outer; same original logical operation ID.
    #[must_use]
    pub const fn submission(&self) -> &SealedSubmission {
        &self.submission
    }
    /// The later attempt sequence, never a caller-provided carrier claim.
    #[must_use]
    pub const fn sequence(&self) -> u32 {
        self.sequence
    }
    /// New model commit; an exact retry has no new commit.
    #[must_use]
    pub const fn contract_commit(&self) -> Option<ContractCommit> {
        self.commit
    }
}
impl std::fmt::Debug for OwnedRouteFailoverRequestV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedRouteFailoverRequestV1([REDACTED])")
    }
}
impl std::fmt::Debug for OwnedRouteFailoverOutcomeV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedRouteFailoverOutcomeV1([REDACTED])")
    }
}
fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}
pub(super) struct Prepared {
    transaction: Option<RepositoryTransaction>,
    expected: StoreAnchor,
    changed: bool,
    outcome: OwnedRouteFailoverOutcomeV1,
}
impl Prepared {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let transaction = self
            .transaction
            .as_ref()
            .map(RepositoryTransaction::backing_bound_v1)
            .transpose()
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .unwrap_or(0);
        size_of::<Self>()
            .checked_add(transaction)
            .and_then(|v| v.checked_add(self.outcome.submission.ciphertext().as_bytes().len()))
            .and_then(|v| v.checked_add(64))
            .ok_or(EndpointError::EnvelopeBounds)
    }

    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
        anchor: StoreAnchor,
    ) -> Result<OwnedRouteFailoverOutcomeV1, EndpointError> {
        if self.transaction.is_some()
            || anchor != self.expected
            || self.changed != commit.is_some()
            || commit.is_some_and(|c| c.anchor() != anchor)
        {
            return Err(rejected());
        }
        Ok(OwnedRouteFailoverOutcomeV1 {
            commit,
            ..self.outcome
        })
    }
}
pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedRouteFailoverRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    route_owner: &owned_routes::RouteOwner<'_>,
) -> Result<Prepared, EndpointError> {
    let (claim, context) = authenticate(model, expected, request, keys, owner, route_owner)?;
    let row = context
        .recipients
        .iter()
        .find(|r| r.operation == request.operation)
        .ok_or_else(rejected)?;
    let inner = retained_inner::open(model, claim, &context, request.operation, keys)?;
    let original = model
        .exact_attempt(request.operation, 1)
        .ok_or_else(rejected)?;
    if original.expiry().is_expired_at(request.current.get()) {
        return Err(rejected());
    }
    let selected = select_route(model, expected, request, row.device, keys, route_owner)?;
    let bundle = selected.bundle();
    if bundle.route().expiry().get() > original.expiry().unix_ms_bucket() {
        return Err(rejected());
    }
    let sequence = request.prior + 1;
    if model
        .exact_attempt(request.operation, sequence + 1)
        .is_some()
    {
        return Err(rejected());
    }
    let make_binding = |sequence, submission| binding::Binding {
        claim,
        context: &context,
        operation: request.operation,
        device: row.device,
        sequence,
        inner: inner.inner(),
        submission,
    };
    let mut previous = None;
    for index in 2..=request.prior {
        let submission = model
            .exact_attempt(request.operation, index)
            .ok_or_else(rejected)?;
        let authenticated = binding::open(model, &make_binding(index, submission), keys)?;
        if previous.is_some_and(|(_, epoch)| authenticated.1 <= epoch) {
            return Err(rejected());
        }
        previous = Some(authenticated);
    }
    let (transaction, submission) =
        if let Some(retained) = model.exact_attempt(request.operation, sequence) {
            let actual = binding::open(model, &make_binding(sequence, retained), keys)?;
            if actual != (bundle.commitment(), bundle.route().route_epoch()) {
                return Err(rejected());
            }
            (None, retained.clone())
        } else {
            if previous.is_some_and(|(commitment, epoch)| {
                commitment == bundle.commitment() || epoch >= bundle.route().route_epoch()
            }) {
                return Err(rejected());
            }
            let submission =
                super::prepare_submission(request.operation, bundle.route(), inner.inner())?;
            let [nonce, binding] = binding::seal(
                model,
                &make_binding(sequence, &submission),
                bundle.commitment(),
                bundle.route().route_epoch(),
                keys,
            )?;
            let attempt = DeliveryAttempt::new(
                request.operation,
                sequence,
                AttemptNonce::from_opaque_bytes(super::random_nonzero::<12>()?)
                    .map_err(|_| rejected())?,
                submission.clone(),
            )
            .map_err(|_| rejected())?;
            let transaction = RepositoryTransaction::new_canonical(
                model.profile(),
                expected,
                vec![
                    RepositoryMutation::PutDeliveryAttempt(attempt),
                    nonce,
                    binding,
                ],
            )
            .map_err(|_| rejected())?;
            (Some(transaction), submission)
        };
    prepared(expected, transaction, submission, sequence)
}

fn prepared(
    expected: StoreAnchor,
    transaction: Option<RepositoryTransaction>,
    submission: SealedSubmission,
    sequence: u32,
) -> Result<Prepared, EndpointError> {
    let next = if let Some(t) = &transaction {
        StoreAnchor::new(
            StoreGeneration::new(
                expected
                    .generation()
                    .get()
                    .checked_add(1)
                    .ok_or_else(rejected)?,
            )
            .map_err(|_| rejected())?,
            expected.writer_epoch(),
            t.new_store_tip(),
        )
    } else {
        expected
    };
    Ok(Prepared {
        changed: transaction.is_some(),
        transaction,
        expected: next,
        outcome: OwnedRouteFailoverOutcomeV1 {
            submission,
            sequence,
            commit: None,
        },
    })
}

fn authenticate(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedRouteFailoverRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    route_owner: &owned_routes::RouteOwner<'_>,
) -> Result<(OpaqueStateHandle, sent_ack_context::Context), EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    let author = owner.history.current_manifest().manifest();
    if route_owner.device != owner.device
        || route_owner
            .history
            .current_manifest()
            .manifest()
            .manifest_hash()
            != author.manifest_hash()
    {
        return Err(rejected());
    }
    let local = author.device(owner.device).ok_or_else(rejected)?;
    if local.is_revoked()
        || local.credential().keys().authorization_ed25519()
            != owner.authorization.verifying_key().to_bytes()
    {
        return Err(rejected());
    }
    let claim = sent_ack_context::event_claim(author.identity_root(), request.event)?;
    let peer =
        super::device_bound_history::read_pinned_root_history(model, expected, request.peer, keys)?;
    let context =
        sent_ack_context::authenticate(model, claim, owner, &peer, request.conversation, keys)?;
    // The registered live catalogue has exactly 81 plaintext bytes plus the
    // version/nonce/tag. Reject opaque oversized records before AEAD allocation.
    let event = model.event_commit(claim).ok_or_else(rejected)?;
    let catalogue = model
        .recovery_catalog_record(event.content_handle())
        .ok_or_else(rejected)?;
    if catalogue.sealed_metadata().as_bytes().len()
        != 81 + 1 + super::AEAD_NONCE_BYTES + super::AEAD_TAG_BYTES
    {
        return Err(rejected());
    }
    // Deleted content is not revived by retained ciphertext.
    sent_ack_context::retained_recovery_bucket(
        model,
        claim,
        owner,
        &peer,
        request.conversation,
        keys,
    )?;
    let row = context
        .recipients
        .iter()
        .find(|r| r.operation == request.operation)
        .ok_or_else(rejected)?;
    let device = peer
        .current_manifest()
        .manifest()
        .device(row.device)
        .ok_or_else(rejected)?;
    if device.is_revoked()
        || device.credential().keys().olm_curve25519() != row.olm
        || device.credential().keys().authorization_ed25519() != row.authorization
    {
        return Err(rejected());
    }
    Ok((claim, context))
}

fn select_route(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedRouteFailoverRequestV1,
    device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
    route_owner: &owned_routes::RouteOwner<'_>,
) -> Result<super::OwnedRouteOutcomeV1, EndpointError> {
    let query = super::OwnedRouteQueryV1::from_pinned_root(
        request.peer,
        device,
        RouteDirection::Outbound,
        request.current,
    )?;
    let mut route = owned_routes::prepare(
        model,
        expected,
        owned_routes::Operation::Select(&query),
        keys,
        route_owner,
    )?;
    if route.take_transaction().is_some() {
        return Err(rejected());
    }
    route.finish(None, expected)
}

/// Private authenticated selection; cannot be constructed from caller ciphertext.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) struct RetainedAttempt {
    submission: SealedSubmission,
    sequence: u32,
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl RetainedAttempt {
    pub(super) fn into_parts(self) -> (SealedSubmission, u32) {
        (self.submission, self.sequence)
    }
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl OwnedRouteFailoverRequestV1 {
    pub(super) fn check_dispatch_time(&self, now_ms: u64) -> Result<(), EndpointError> {
        if self.current.get() != now_ms {
            return Err(rejected());
        }
        Ok(())
    }
}
// This path never calls prepare or constructs a fresh envelope/nonce/transaction.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn retained_for_dispatch(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedRouteFailoverRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    route_owner: &owned_routes::RouteOwner<'_>,
    kind: wobbegong_secure_repository::CarrierCallKind,
) -> Result<RetainedAttempt, EndpointError> {
    let (claim, context) = authenticate(model, expected, request, keys, owner, route_owner)?;
    let row = context
        .recipients
        .iter()
        .find(|r| r.operation == request.operation)
        .ok_or_else(rejected)?;
    let sequence = request.prior + 1;
    if model
        .exact_attempt(request.operation, sequence + 1)
        .is_some()
    {
        return Err(rejected());
    }
    let inner = retained_inner::open(model, claim, &context, request.operation, keys)?;
    let submission = model
        .exact_attempt(request.operation, sequence)
        .ok_or_else(rejected)?;
    let mut previous_epoch = 0;
    let mut last = None;
    for index in 2..=sequence {
        let retained = model
            .exact_attempt(request.operation, index)
            .ok_or_else(rejected)?;
        let actual = binding::open(
            model,
            &binding::Binding {
                claim,
                context: &context,
                operation: request.operation,
                device: row.device,
                sequence: index,
                inner: inner.inner(),
                submission: retained,
            },
            keys,
        )?;
        if actual.1 <= previous_epoch {
            return Err(rejected());
        }
        previous_epoch = actual.1;
        last = Some(actual);
    }
    if kind == wobbegong_secure_repository::CarrierCallKind::Submit {
        let selected = select_route(model, expected, request, row.device, keys, route_owner)?;
        if last
            != Some((
                selected.bundle().commitment(),
                selected.bundle().route().route_epoch(),
            ))
        {
            return Err(rejected());
        }
    }
    Ok(RetainedAttempt {
        submission: submission.clone(),
        sequence,
    })
}
