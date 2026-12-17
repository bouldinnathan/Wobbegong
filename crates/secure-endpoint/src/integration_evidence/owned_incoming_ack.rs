//! Restartable owned ACK queue evidence. No carrier dispatch or ACK-of-ACK.

use super::incoming_ack_context;
use super::owned_dm::{OwnedSender, discover};
use super::{
    CollisionSets, ContractCommit, EndpointError, EvidenceStorageKeys, ExpiryBucket,
    OpaqueStateHandle, RecipientPreparePolicy, RecipientRoute, RepositoryContractModel,
    RepositoryMutation, RepositoryTransaction, RouteDirection, SealedSubmission, StoreAnchor,
    Zeroizing, aead_open, aead_seal, authorize_recipient_device, encode_canonical_device_ack_v1,
    prepare_recipient, read_pinned_contact_history_v2, route_info, sealed_state,
    sealed_value_nonce, state_aead_nonce, validate_sender_account,
};
use sha2::{Digest, Sha256};
use std::fmt::{Debug, Formatter};
use wobbegong_carrier_api::DurableOperationId;
use wobbegong_secure_identity::VerifiedContact;
use wobbegong_secure_repository::{
    IncomingAckQueueBatch, IncomingCommitRecord, QueuedIncomingAck, StoreGeneration,
};

/// This evidence path cannot enable production ACK sending.
pub const PRODUCTION_OWNED_INCOMING_ACK_ENABLED: bool = false;
const REQUEST_DOMAIN: &[u8] = b"wobbegong.secure-v1.incoming-ack-queue-request\0";
const RESULT_DOMAIN: &[u8] = b"wobbegong.secure-v1.incoming-ack-queue-result\0";
const RESULT_MAGIC: &[u8] = b"WBGIAQ01";
const RESULT_MAGIC_V2: &[u8] = b"WBGIAQ02";
const RESULT_V2_BYTES: usize = 104 + 114;

/// One retained incoming obligation and an already authenticated return route.
/// No original carrier bytes, plaintext, private keys or caller signer is used.
/// Exact retries retain the original route; fresh rerouting is separate work.
pub struct OwnedIncomingAckRequestV1<'a> {
    incoming: OpaqueStateHandle,
    peer: VerifiedContact,
    current: ExpiryBucket,
    route: &'a RecipientRoute,
}

impl<'a> OwnedIncomingAckRequestV1<'a> {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(super) fn file_export_source(&self) -> wobbegong_secure_repository::FileExportSourceV1 {
        wobbegong_secure_repository::FileExportSourceV1::IncomingAck(self.incoming)
    }
    // Retained-source authentication binds every field before package sealing.
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(super) fn file_export_route(&self) -> &RecipientRoute {
        self.route
    }

    /// Groups an opaque receipt handle, verified peer and bounded route context.
    /// The route registry and trusted time source are not implemented here.
    ///
    /// # Errors
    /// Rejects expired or unsupported-direction routes; the owner checks the
    /// actual pending sender/device and currently pinned history before use.
    pub fn new(
        incoming: OpaqueStateHandle,
        peer: VerifiedContact,
        current: ExpiryBucket,
        route: &'a RecipientRoute,
    ) -> Result<Self, EndpointError> {
        if route.expiry <= current || route.direction != RouteDirection::Outbound {
            return Err(EndpointError::InvalidRoute);
        }
        Ok(Self {
            incoming,
            peer,
            current,
            route,
        })
    }
}

/// Fixed-size owned intent for the native lifecycle queue. No original carrier
/// input, body, private key, arbitrary callback or caller repository is retained.
/// Its private metadata is never exposed through diagnostics or discovery.
#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct QueuedOwnedIncomingAck {
    incoming: OpaqueStateHandle,
    peer: VerifiedContact,
    current: ExpiryBucket,
    route: RecipientRoute,
}

#[cfg(feature = "native-linux-integration-evidence")]
impl QueuedOwnedIncomingAck {
    pub(super) fn copy_request(request: &OwnedIncomingAckRequestV1<'_>) -> Self {
        Self {
            incoming: request.incoming,
            peer: request.peer,
            current: request.current,
            route: request.route.clone(),
        }
    }

    pub(super) fn borrow(&self) -> OwnedIncomingAckRequestV1<'_> {
        OwnedIncomingAckRequestV1 {
            incoming: self.incoming,
            peer: self.peer,
            current: self.current,
            route: &self.route,
        }
    }
}

/// Exact sealed queued result. This is neither delivery nor `LocalDurable`.
pub struct OwnedIncomingAckOutcomeV1 {
    commit: ContractCommit,
    submission: SealedSubmission,
    duplicate: bool,
}

impl OwnedIncomingAckOutcomeV1 {
    /// Original queue transaction, not the earlier applied-message receipt.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
    /// Borrows the exact Olm-and-HPKE-sealed outbox entry. No dispatch is performed.
    #[must_use]
    pub const fn submission(&self) -> &SealedSubmission {
        &self.submission
    }
    /// An authenticated exact queue retry does not advance the ratchet again.
    #[must_use]
    pub const fn is_duplicate(&self) -> bool {
        self.duplicate
    }
    /// Always false; this reference-model boundary makes no durability claim.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

impl Debug for OwnedIncomingAckOutcomeV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedIncomingAckOutcomeV1([REDACTED])")
    }
}

pub(super) struct PreparedOwnedIncomingAck {
    transaction: Option<RepositoryTransaction>,
    expected_commit: Option<StoreAnchor>,
    retained: Option<ContractCommit>,
    submission: SealedSubmission,
}

impl PreparedOwnedIncomingAck {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn check_native_preparation(&self) -> Result<(), EndpointError> {
        if self.transaction.is_some() == self.retained.is_some()
            || self.transaction.is_some() != self.expected_commit.is_some()
        {
            return Err(rejected());
        }
        let remaining = super::restored_roles::ack_output_limit()
            .map_err(|()| EndpointError::EnvelopeBounds)?
            .checked_sub(std::mem::size_of::<Self>())
            .ok_or(EndpointError::EnvelopeBounds)?;
        // The private canonical-slice ciphertext Vec is retained for publication
        // outside the transaction's separately accounted outbox/attempt copies.
        let remaining = remaining
            .checked_sub(self.submission.ciphertext().as_bytes().len())
            .and_then(|value| value.checked_sub(64))
            .ok_or(EndpointError::EnvelopeBounds)?;
        if let Some(transaction) = &self.transaction {
            transaction
                .check_backing_limit_v1(remaining)
                .map_err(|_| EndpointError::EnvelopeBounds)?;
        }
        Ok(())
    }

    pub(super) fn take_transaction(&mut self) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(super) fn finish(
        self,
        commit: Option<ContractCommit>,
    ) -> Result<OwnedIncomingAckOutcomeV1, EndpointError> {
        if self.transaction.is_some()
            || self.expected_commit != commit.map(ContractCommit::anchor)
            || self.retained.is_some() == commit.is_some()
        {
            return Err(rejected());
        }
        Ok(OwnedIncomingAckOutcomeV1 {
            commit: self.retained.or(commit).ok_or_else(rejected)?,
            submission: self.submission,
            duplicate: self.retained.is_some(),
        })
    }
}

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn retained_for_dispatch(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<SealedSubmission, EndpointError> {
    if repository.queued_incoming_ack(request.incoming).is_none() {
        return Err(rejected());
    }
    // Existing queue context authenticates both the signed ACK and the exact
    // original ciphertext under this owner. No new ACK may be queued here.
    Ok(prepare(repository, expected, request, keys, owner)?
        .finish(None)?
        .submission()
        .clone())
}

// Private retained binding. A restored root is authenticated by the persisted
// pin and sealed receipt; it never creates a VerifiedContact or a new pin.
struct RetainedContext<'a> {
    incoming: OpaqueStateHandle,
    peer: super::IdentityRoot,
    route: &'a RecipientRoute,
}

impl OwnedIncomingAckRequestV1<'_> {
    fn retained_context(&self) -> RetainedContext<'_> {
        RetainedContext {
            incoming: self.incoming,
            peer: self.peer.identity_root(),
            route: self.route,
        }
    }
}

fn request_digest(request: &RetainedContext<'_>) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(REQUEST_DOMAIN);
    hash.update(request.incoming.as_bytes());
    hash.update(request.peer.to_bytes());
    hash.update(route_info(request.route));
    hash.update(request.route.recipient_device.to_bytes());
    hash.update(request.route.route_handle.to_bytes());
    hash.update([request.route.lane as u8]);
    hash.finalize().into()
}

// Queue generation is known before commit. Its own resulting tip is omitted
// to avoid a circular ciphertext/transaction commitment; the original receive
// anchor and exact operation/ratchet version remain authenticated here.
fn result_aad(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    claim: OpaqueStateHandle,
    incoming: &IncomingCommitRecord,
    operation: DurableOperationId,
    version: u64,
    generation: StoreGeneration,
) -> Vec<u8> {
    let mut bytes = RESULT_DOMAIN.to_vec();
    bytes.extend_from_slice(&repository.anchor().writer_epoch().as_bytes());
    bytes.extend_from_slice(
        &owner
            .history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes(),
    );
    bytes.extend_from_slice(&owner.device.to_bytes());
    bytes.extend_from_slice(&claim.as_bytes());
    bytes.extend_from_slice(&incoming.pending_ack().nonce().as_bytes());
    bytes.extend_from_slice(&incoming.contract_commit().generation().get().to_be_bytes());
    bytes.extend_from_slice(&incoming.contract_commit().anchor().tip().as_bytes());
    bytes.extend_from_slice(&incoming.ratchet_handle().as_bytes());
    bytes.extend_from_slice(&operation.as_bytes());
    bytes.extend_from_slice(&version.to_be_bytes());
    bytes.extend_from_slice(&generation.get().to_be_bytes());
    bytes
}

fn result_plain_v1(
    request: &RetainedContext<'_>,
    ack: &[u8],
    submission: &SealedSubmission,
) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(104));
    bytes.extend_from_slice(RESULT_MAGIC);
    bytes.extend_from_slice(&request_digest(request));
    bytes.extend_from_slice(&Sha256::digest(ack));
    bytes.extend_from_slice(&Sha256::digest(submission.ciphertext().as_bytes()));
    bytes
}

// V2 retains the exact original route inside the existing authenticated queue
// result. It does not change the wire frame, operation, ratchet or nonce count.
fn result_plain(
    request: &RetainedContext<'_>,
    ack: &[u8],
    submission: &SealedSubmission,
) -> Zeroizing<Vec<u8>> {
    let mut bytes = result_plain_v1(request, ack, submission);
    bytes[..8].copy_from_slice(RESULT_MAGIC_V2);
    bytes.extend_from_slice(&request.route.recipient_device.to_bytes());
    bytes.extend_from_slice(&request.route.recipient_prekey);
    bytes.extend_from_slice(&request.route.route_epoch.to_be_bytes());
    bytes.push(request.route.direction as u8);
    bytes.extend_from_slice(&request.route.expiry.get().to_be_bytes());
    bytes.extend_from_slice(&request.route.route_handle.to_bytes());
    bytes.push(request.route.lane as u8);
    bytes
}

// Only consume this route after the enclosing result AEAD verifies. A parsed
// route is not current membership, carrier authority or permission to dispatch.
fn result_route(plain: &[u8]) -> Result<RecipientRoute, EndpointError> {
    if plain.len() != RESULT_V2_BYTES || &plain[..8] != RESULT_MAGIC_V2 {
        return Err(rejected());
    }
    let mut reader = super::StateDecoder::new(&plain[104..]);
    let device = reader.array()?;
    if device == [0; 32] {
        return Err(rejected());
    }
    let prekey = reader.array()?;
    let epoch = reader.u64()?;
    if reader.take(1)? != [RouteDirection::Outbound as u8] {
        return Err(rejected());
    }
    let expiry = ExpiryBucket::new(reader.u64()?)?;
    let handle = crate::OpaqueRouteHandle::from_bytes(reader.array()?);
    if reader.take(1)? != [crate::Lane::Standard as u8] || !reader.finished() {
        return Err(rejected());
    }
    RecipientRoute::from_parts(
        super::DeviceId::from_bytes(device),
        prekey,
        epoch,
        RouteDirection::Outbound,
        handle,
        crate::Lane::Standard,
        expiry,
    )
}

fn open_result(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    claim: OpaqueStateHandle,
    incoming: &IncomingCommitRecord,
    queued: &QueuedIncomingAck,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    if !repository.has_state_aead_nonce(queued.result_nonce())
        || sealed_value_nonce(queued.sealed_result())? != queued.result_nonce()
        || ![104 + 29, RESULT_V2_BYTES + 29].contains(&queued.sealed_result().as_bytes().len())
    {
        return Err(rejected());
    }
    Ok(Zeroizing::new(aead_open(
        keys.ratchet,
        queued.sealed_result().as_bytes(),
        &result_aad(
            repository,
            owner,
            claim,
            incoming,
            queued.operation_id(),
            queued.ratchet_version(),
            queued.contract_commit().generation(),
        ),
    )?))
}

// Read-only model restoration: the outcome is the original retained ciphertext,
// not a carrier claim, native output grant or a fresh ACK/ratchet mutation.
pub(super) fn restore_queued(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    claim: OpaqueStateHandle,
    current: ExpiryBucket,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<OwnedIncomingAckOutcomeV1, EndpointError> {
    prepare_restored(repository, expected, claim, current, keys, owner)?.finish(None)
}

pub(super) fn prepare_restored(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    claim: OpaqueStateHandle,
    current: ExpiryBucket,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PreparedOwnedIncomingAck, EndpointError> {
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    validate_sender_account(
        owner.account,
        owner.history.current_manifest().manifest(),
        owner.device,
    )?;
    let queued = repository.queued_incoming_ack(claim).ok_or_else(rejected)?;
    let incoming = repository.incoming_commit(claim).ok_or_else(rejected)?;
    let pending = incoming_ack_context::open_discovered(repository, expected, owner, keys, claim)?;
    let plain = open_result(repository, owner, claim, incoming, queued, keys)?;
    // A legacy result has no route fields. Keep its old exact-request API, but
    // never manufacture missing context or migrate bytes during restoration.
    let route = result_route(&plain)?;
    drop(plain);
    if route.expiry <= current || route.recipient_device != pending.binding.sender {
        return Err(rejected());
    }
    let peer = super::device_bound_history::read_pinned_root_history(
        repository,
        expected,
        pending.binding.peer,
        keys,
    )?;
    let manifest = peer.current_manifest().manifest();
    let recipient = manifest
        .device(pending.binding.sender)
        .ok_or_else(rejected)?;
    authorize_recipient_device(
        manifest,
        pending.binding.sender,
        recipient.credential().keys().olm_curve25519(),
        route.recipient_prekey,
    )
    .map_err(|_| rejected())?;
    let context = RetainedContext {
        incoming: claim,
        peer: pending.binding.peer,
        route: &route,
    };
    let ack = encode_canonical_device_ack_v1(&pending.ack);
    let prepared = retained(
        repository,
        owner,
        &context,
        incoming,
        queued,
        ack.as_bytes(),
        keys,
    )?;
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    Ok(prepared)
}

#[allow(clippy::too_many_arguments)]
fn retained(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    request: &RetainedContext<'_>,
    incoming: &IncomingCommitRecord,
    queued: &QueuedIncomingAck,
    ack: &[u8],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PreparedOwnedIncomingAck, EndpointError> {
    let outbox = repository
        .outbox_intent(queued.operation_id())
        .ok_or_else(rejected)?;
    let submission = outbox.submission();
    if outbox.expected_device_acknowledgements() != 0
        || repository.exact_attempt(queued.operation_id(), 1) != Some(submission)
        || submission.opaque_route_handle().as_bytes() != request.route.route_handle.to_bytes()
        || submission.expiry().unix_ms_bucket() != request.route.expiry.get()
        || submission.lane() as u8 != request.route.lane as u8
        || queued.pending_ack_nonce() != incoming.pending_ack().nonce()
        || queued.ratchet_version() <= incoming.ratchet_version()
        || repository
            .ratchet_version(incoming.ratchet_handle())
            .is_none_or(|v| v < queued.ratchet_version())
    {
        return Err(rejected());
    }
    let plain = open_result(repository, owner, request.incoming, incoming, queued, keys)?;
    if plain.len() == 104 && &plain[..8] == RESULT_MAGIC {
        // Legacy bytes retain their exact caller-request requirement. No upgrade
        // or new route context is written during a retry.
        if plain != result_plain_v1(request, ack, submission) {
            return Err(rejected());
        }
    } else if result_route(&plain)? != *request.route
        || plain != result_plain(request, ack, submission)
    {
        return Err(rejected());
    }
    Ok(PreparedOwnedIncomingAck {
        transaction: None,
        expected_commit: None,
        retained: Some(queued.contract_commit()),
        submission: submission.clone(),
    })
}

pub(super) fn prepare_and_commit(
    repository: &mut RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<OwnedIncomingAckOutcomeV1, EndpointError> {
    let mut prepared = prepare(repository, expected, request, keys, owner)?;
    let commit = prepared
        .take_transaction()
        .map(|tx| repository.transact(tx))
        .transpose()
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    prepared.finish(commit)
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PreparedOwnedIncomingAck, EndpointError> {
    prepare_inner::<false>(repository, expected, request, keys, owner)
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn prepare_native(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PreparedOwnedIncomingAck, EndpointError> {
    prepare_inner::<true>(repository, expected, request, keys, owner)
}

#[allow(clippy::too_many_lines)] // Preserve the original atomic authorization and preparation sequence.
fn prepare_inner<const NATIVE: bool>(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
) -> Result<PreparedOwnedIncomingAck, EndpointError> {
    repository
        .verify_anchor(expected)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    if request.route.expiry <= request.current
        || request.route.direction != RouteDirection::Outbound
    {
        return Err(EndpointError::InvalidRoute);
    }
    let sender = validate_sender_account(
        owner.account,
        owner.history.current_manifest().manifest(),
        owner.device,
    )?;
    let incoming = repository
        .incoming_commit(request.incoming)
        .ok_or_else(rejected)?;
    let pending =
        incoming_ack_context::open_discovered(repository, expected, owner, keys, request.incoming)?;
    if pending.binding.peer != request.peer.identity_root()
        || pending.binding.sender != request.route.recipient_device
    {
        return Err(rejected());
    }
    let peer = read_pinned_contact_history_v2(repository, expected, request.peer, keys)?;
    let manifest = peer.current_manifest().manifest();
    let recipient = manifest
        .device(pending.binding.sender)
        .ok_or_else(rejected)?;
    authorize_recipient_device(
        manifest,
        pending.binding.sender,
        recipient.credential().keys().olm_curve25519(),
        request.route.recipient_prekey,
    )
    .map_err(|_| rejected())?;
    let ack = encode_canonical_device_ack_v1(&pending.ack);
    if let Some(queued) = repository.queued_incoming_ack(request.incoming) {
        return retained(
            repository,
            owner,
            &request.retained_context(),
            incoming,
            queued,
            ack.as_bytes(),
            keys,
        );
    }
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    if NATIVE {
        super::native_incoming_preparation::check(repository, &peer, keys)?;
    }
    let mut endpoint = discover(repository, owner, &peer, keys)?;
    let current = endpoint
        .sessions
        .remove(&pending.binding.sender)
        .ok_or_else(rejected)?;
    drop(endpoint);
    if current.version == 0
        || current.ratchet_handle != incoming.ratchet_handle()
        || current.version < incoming.ratchet_version()
        || current.prekey_expiry <= request.current
    {
        return Err(rejected());
    }
    let prepared = prepare_recipient(
        &current,
        manifest,
        request.route,
        ack.as_bytes(),
        keys,
        RecipientPreparePolicy {
            sender,
            current_expiry_bucket: request.current,
            expected_acknowledgements: 0,
        },
        &mut CollisionSets::default(),
    )?;
    drop(current);
    let version = prepared.session.version;
    drop(prepared.session);
    let submission = prepared.submission;
    let (mut advance, mut nonce, mut outbox, mut attempt) = (None, None, None, None);
    for mutation in prepared.mutations {
        let duplicate = match mutation {
            RepositoryMutation::AdvanceRatchet(value) => advance.replace(value).is_some(),
            RepositoryMutation::ClaimStateAeadNonce(value) => nonce.replace(value).is_some(),
            RepositoryMutation::PutOutboxIntent(value) => outbox.replace(value).is_some(),
            RepositoryMutation::PutDeliveryAttempt(value) => attempt.replace(value).is_some(),
            _ => return Err(rejected()),
        };
        if duplicate {
            return Err(rejected());
        }
    }
    let generation = StoreGeneration::new(
        expected
            .generation()
            .get()
            .checked_add(1)
            .ok_or_else(rejected)?,
    )
    .map_err(|_| rejected())?;
    let result_nonce = state_aead_nonce()?;
    let result = sealed_state(&aead_seal(
        keys.ratchet,
        result_nonce.as_bytes(),
        &result_plain(&request.retained_context(), ack.as_bytes(), &submission),
        &result_aad(
            repository,
            owner,
            request.incoming,
            incoming,
            submission.durable_operation_id(),
            version,
            generation,
        ),
    )?)?;
    let batch = IncomingAckQueueBatch::new(
        request.incoming,
        incoming.pending_ack().nonce(),
        advance.ok_or_else(rejected)?,
        outbox.ok_or_else(rejected)?,
        attempt.ok_or_else(rejected)?,
        result,
        result_nonce,
    )
    .map_err(|_| rejected())?;
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonce.ok_or_else(rejected)?),
            RepositoryMutation::ClaimStateAeadNonce(result_nonce),
            RepositoryMutation::CommitIncomingAckQueue(Box::new(batch)),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let expected_commit = StoreAnchor::new(
        generation,
        expected.writer_epoch(),
        transaction.new_store_tip(),
    );
    Ok(PreparedOwnedIncomingAck {
        transaction: Some(transaction),
        expected_commit: Some(expected_commit),
        retained: None,
        submission,
    })
}
