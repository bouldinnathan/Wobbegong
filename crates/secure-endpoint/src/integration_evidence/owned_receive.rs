//! Owned portable receive evidence. No listener, carrier, ACK sending or durability.

use super::owned_dm::{OwnedSender, discover, historical_manifest};
use super::{
    CarrierOperationId, ContractCommit, ConversationId, Curve25519PublicKey, Debug, Deserializable,
    DeviceId, Digest, DmTextDecodeLimits, DmTextEventV1, EncryptedContentRecord, EndpointError,
    EvidenceStorageKeys, ExpiryBucket, Formatter, KemTrait, MAX_OLM_MESSAGE_FRAME_BYTES_V1,
    MAX_PATH_HPKE_FRAME_BYTES_V1, MAX_SEALED_DELIVERY_BYTES, OpaqueStateHandle, RatchetAdvance,
    RecipientRoute, RepositoryContractModel, RepositoryMutation, RepositoryTransaction, RouteAead,
    RouteDirection, RouteKdf, RouteKem, Serializable, Sha256, StoreAnchor, WireProfileId,
    Zeroizing, authorize_recipient_device, decode_canonical_dm_text_v1,
    decode_canonical_olm_message_frame_v1, decode_canonical_path_hpke_frame_v1,
    dm_text_authorization_statement, event_replay_claim, opaque_state_handle, owned_prekeys,
    read_pinned_contact_history_v2, route_aad, route_info, seal_content, seal_ratchet_state,
    validate_sender_account, verify_device_authorization,
};
use hpke::{OpModeR, single_shot_open};
use vodozemac::olm::OlmMessage;
use wobbegong_secure_identity::VerifiedContact;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{
    IncomingCommitBatch, IncomingCommitRecord, PendingIncomingAck, StoreGeneration,
};
use wobbegong_secure_wire::{CanonicalEnvelope, DecodeLimits, decode_canonical_v1};

/// Portable evidence cannot enable production receiving.
pub const PRODUCTION_OWNED_INCOMING_ENABLED: bool = false;
const REQUEST_DOMAIN: &[u8] = b"wobbegong.secure-v1.incoming-request\0";

/// Bounded sealed input and expected private conversation/route context.
///
/// The caller supplies a previously authenticated expected route, not a route
/// learned from these incoming bytes. The held route private key, current local
/// device, pinned complete peer history, envelope and HPKE context are rechecked.
/// No route registry, trusted clock, carrier dispatch or plaintext API is added.
/// A new message's recovery metadata retains this request's `current` bucket
/// in the same commit. This is a caller-supplied local retention convention,
/// not trusted receipt time or a sender-authenticated timestamp. Exact retries
/// preserve the original metadata, including after a later bucket or deletion;
/// legacy uncatalogued receipts are never implicitly migrated by a retry.
/// This request deliberately has no Debug or Clone implementation.
pub struct OwnedIncomingRequestV1<'a> {
    pub(super) conversation: ConversationId,
    pub(super) peer: VerifiedContact,
    pub(super) sender_device: DeviceId,
    pub(super) current: ExpiryBucket,
    pub(super) route: &'a RecipientRoute,
    pub(super) operation: CarrierOperationId,
    pub(super) carrier: &'a [u8],
}

impl<'a> OwnedIncomingRequestV1<'a> {
    /// Groups fixed expected context and a bounded sealed carrier envelope.
    ///
    /// # Errors
    /// Empty/oversized bytes, expired routes and unsupported direction refuse.
    /// Outbound means endpoint-originated, as in the matching send API; receiving
    /// does not rewrite that cryptographically bound direction to Inbound.
    pub fn new(
        conversation: ConversationId,
        peer: VerifiedContact,
        sender_device: DeviceId,
        current: ExpiryBucket,
        route: &'a RecipientRoute,
        operation_id: CarrierOperationId,
        carrier_bytes: &'a [u8],
    ) -> Result<Self, EndpointError> {
        if carrier_bytes.is_empty() || carrier_bytes.len() > MAX_SEALED_DELIVERY_BYTES {
            return Err(EndpointError::EnvelopeBounds);
        }
        if route.expiry <= current || route.direction != RouteDirection::Outbound {
            return Err(EndpointError::InvalidRoute);
        }
        Ok(Self {
            conversation,
            peer,
            sender_device,
            current,
            route,
            operation: operation_id,
            carrier: carrier_bytes,
        })
    }
}

/// One bounded owned sealed request for the fixed native lifecycle queue.
/// The ciphertext copy is cleared on drop; context never enters diagnostics.
/// No private key, callback, plaintext or caller-provided repository is accepted.
#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct QueuedOwnedIncoming {
    conversation: ConversationId,
    peer: VerifiedContact,
    sender_device: DeviceId,
    current: ExpiryBucket,
    route: RecipientRoute,
    operation: CarrierOperationId,
    carrier: Zeroizing<Vec<u8>>,
}

#[cfg(feature = "native-linux-integration-evidence")]
impl QueuedOwnedIncoming {
    pub(super) fn copy_request(request: &OwnedIncomingRequestV1<'_>) -> Self {
        Self {
            conversation: request.conversation,
            peer: request.peer,
            sender_device: request.sender_device,
            current: request.current,
            route: request.route.clone(),
            operation: request.operation,
            carrier: Zeroizing::new(request.carrier.to_vec()),
        }
    }

    pub(super) fn borrow(&self) -> OwnedIncomingRequestV1<'_> {
        OwnedIncomingRequestV1 {
            conversation: self.conversation,
            peer: self.peer,
            sender_device: self.sender_device,
            current: self.current,
            route: &self.route,
            operation: self.operation,
            carrier: &self.carrier,
        }
    }
}

/// Non-durable applied-message result. No plaintext or ACK-send authority.
pub struct OwnedIncomingOutcomeV1 {
    commit: ContractCommit,
    content: OpaqueStateHandle,
    digest: [u8; 32],
    duplicate: bool,
}
impl OwnedIncomingOutcomeV1 {
    /// Original atomic model commit, including on an exact retained retry.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
    /// Encrypted content handle; an owned deletion may have replaced it with a tombstone.
    #[must_use]
    pub const fn content_handle(&self) -> OpaqueStateHandle {
        self.content
    }
    /// Authenticated canonical logical-event digest, never its body.
    #[must_use]
    pub const fn canonical_event_digest(&self) -> [u8; 32] {
        self.digest
    }
    /// True only for authenticated retained input, without another mutation.
    #[must_use]
    pub const fn is_duplicate(&self) -> bool {
        self.duplicate
    }
    /// Always false for this portable reference-model boundary.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}
impl Debug for OwnedIncomingOutcomeV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedIncomingOutcomeV1([REDACTED])")
    }
}

/// Sealed transaction only: no private account/session or plaintext across a commit.
pub(super) struct PreparedOwnedIncoming {
    transaction: Option<RepositoryTransaction>,
    expected_commit: Option<StoreAnchor>,
    retained: Option<ContractCommit>,
    content: OpaqueStateHandle,
    digest: [u8; 32],
}
impl PreparedOwnedIncoming {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn check_native_preparation(&self) -> Result<(), EndpointError> {
        if self.transaction.is_some() == self.retained.is_some()
            || self.transaction.is_some() != self.expected_commit.is_some()
        {
            return Err(rejected());
        }
        let remaining = super::restored_roles::incoming_output_limit()
            .map_err(|()| EndpointError::EnvelopeBounds)?
            .checked_sub(std::mem::size_of::<Self>())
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
    ) -> Result<OwnedIncomingOutcomeV1, EndpointError> {
        if self.transaction.is_some()
            || self.expected_commit != commit.map(ContractCommit::anchor)
            || self.retained.is_some() == commit.is_some()
        {
            return Err(rejected());
        }
        Ok(OwnedIncomingOutcomeV1 {
            commit: self.retained.or(commit).ok_or_else(rejected)?,
            content: self.content,
            digest: self.digest,
            duplicate: self.retained.is_some(),
        })
    }
}

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

pub(super) fn prepare_and_commit(
    repository: &mut RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<OwnedIncomingOutcomeV1, EndpointError> {
    let mut prepared = prepare(repository, expected, request, keys, owner, route_private)?;
    let commit = prepared
        .take_transaction()
        .map(|tx| repository.transact(tx))
        .transpose()
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    prepared.finish(commit)
}

// Check public context and bounded framing before restoring private roles. The
// authenticated history here is the owner's retained observation; the existing
// post-restoration continuation and contact checks remain mandatory.
pub(super) fn preflight(
    request: &OwnedIncomingRequestV1<'_>,
    device: DeviceId,
    history: &CanonicalIdentityHistoryV2,
) -> Result<CanonicalEnvelope, EndpointError> {
    if request.carrier.is_empty() || request.carrier.len() > MAX_SEALED_DELIVERY_BYTES {
        return Err(EndpointError::EnvelopeBounds);
    }
    let route = request.route;
    let recipient = history
        .current_manifest()
        .manifest()
        .device(device)
        .ok_or_else(rejected)?;
    if route.recipient_device != device
        || recipient.is_revoked()
        || route.recipient_prekey != recipient.credential().keys().route_prekey_x25519()
        || route.expiry <= request.current
        || route.direction != RouteDirection::Outbound
    {
        return Err(rejected());
    }
    let carrier = decode_canonical_v1(request.carrier, DecodeLimits::default())
        .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    let envelope = carrier.envelope();
    if envelope.lane() != route.lane
        || envelope.expiry_bucket() != route.expiry.get()
        || *envelope.opaque_route_handle() != route.route_handle.to_bytes()
        || envelope.profile() != WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM
    {
        return Err(rejected());
    }
    decode_canonical_path_hpke_frame_v1(
        envelope.exact_canonical_ciphertext_bytes(),
        MAX_PATH_HPKE_FRAME_BYTES_V1,
    )
    .map_err(|_| rejected())?;
    Ok(carrier)
}

// HPKE is not a substitute for the current local account or inner sender signature.
pub(super) fn open_path(
    request: &OwnedIncomingRequestV1<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let carrier = preflight(request, owner.device, owner.history)?;
    let route = request.route;
    let public = RouteKem::sk_to_pk(route_private).to_bytes();
    if route.recipient_prekey.as_slice() != public.as_slice() {
        return Err(rejected());
    }
    authorize_recipient_device(
        owner.history.current_manifest().manifest(),
        owner.device,
        owner.account.curve25519_key().to_bytes(),
        route.recipient_prekey,
    )
    .map_err(|_| rejected())?;
    open_wrapped_route(
        request.operation,
        route,
        carrier.envelope().exact_canonical_ciphertext_bytes(),
        route_private,
    )
}

pub(super) fn open_wrapped_route(
    operation: CarrierOperationId,
    route: &RecipientRoute,
    ciphertext: &[u8],
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let path = decode_canonical_path_hpke_frame_v1(ciphertext, MAX_PATH_HPKE_FRAME_BYTES_V1)
        .map_err(|_| rejected())?;
    let encapped = <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key())
        .map_err(|_| rejected())?;
    single_shot_open::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        route_private,
        &encapped,
        &route_info(route),
        path.ciphertext(),
        &route_aad(operation, route),
    )
    .map(Zeroizing::new)
    .map_err(|_| rejected())
}

fn request_digest(
    request: &OwnedIncomingRequestV1<'_>,
    owner: &OwnedSender<'_>,
    inner: &[u8],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(REQUEST_DOMAIN);
    hash.update(
        owner
            .history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes(),
    );
    hash.update(owner.device.to_bytes());
    hash.update(request.peer.identity_root().to_bytes());
    hash.update(request.sender_device.to_bytes());
    hash.update(request.conversation.to_bytes());
    hash.update(inner);
    hash.finalize().into()
}

fn authenticate_event(
    event: &DmTextEventV1,
    request: &OwnedIncomingRequestV1<'_>,
    peer: &CanonicalIdentityHistoryV2,
) -> Result<(), EndpointError> {
    let current = peer.current_manifest().manifest();
    let manifest = historical_manifest(peer, event.author_manifest_generation)?;
    let active = current.device(request.sender_device).ok_or_else(rejected)?;
    let historical = manifest
        .device(request.sender_device)
        .ok_or_else(rejected)?;
    if event.author_identity != request.peer.identity_root()
        || event.author_device != request.sender_device
        || event.conversation_id != request.conversation
        || active.is_revoked()
        || historical.credential().keys() != active.credential().keys()
    {
        return Err(rejected());
    }
    let statement = dm_text_authorization_statement(
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        event.body(),
    )?;
    verify_device_authorization(
        &manifest,
        event.author_device,
        &statement,
        event.authorization_signature,
    )
    .map(|_| ())
    .map_err(|_| rejected())
}

type AckContext = super::incoming_ack_context::AckBinding;

fn request_binding(
    request: &OwnedIncomingRequestV1<'_>,
) -> super::incoming_ack_context::RequestBinding {
    super::incoming_ack_context::RequestBinding {
        peer: request.peer.identity_root(),
        sender: request.sender_device,
        conversation: request.conversation,
    }
}

fn seal_ack(
    repository: &RepositoryContractModel,
    request: &OwnedIncomingRequestV1<'_>,
    owner: &OwnedSender<'_>,
    keys: &EvidenceStorageKeys<'_>,
    context: &AckContext,
    event: &DmTextEventV1,
    digest: [u8; 32],
) -> Result<PendingIncomingAck, EndpointError> {
    super::incoming_ack_context::seal(
        repository,
        request_binding(request),
        owner,
        keys,
        context,
        event,
        digest,
    )
}

#[allow(clippy::too_many_arguments)]
fn retained(
    repository: &RepositoryContractModel,
    request: &OwnedIncomingRequestV1<'_>,
    owner: &OwnedSender<'_>,
    peer: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
    replay: OpaqueStateHandle,
    digest: [u8; 32],
    receipt: &IncomingCommitRecord,
) -> Result<PreparedOwnedIncoming, EndpointError> {
    let ack = super::incoming_ack_context::open(
        repository,
        owner,
        keys,
        replay,
        receipt,
        peer,
        Some((request_binding(request), digest)),
    )?;
    Ok(PreparedOwnedIncoming {
        transaction: None,
        expected_commit: None,
        retained: Some(receipt.contract_commit()),
        content: receipt.content_handle(),
        digest: ack.event_digest,
    })
}

pub(super) fn prepare(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<PreparedOwnedIncoming, EndpointError> {
    prepare_inner::<false>(repository, expected, request, keys, owner, route_private)
}

// Fixed private native entry; neither the request nor a caller supplies a budget.
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn prepare_native(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<PreparedOwnedIncoming, EndpointError> {
    prepare_inner::<true>(repository, expected, request, keys, owner, route_private)
}

#[allow(clippy::too_many_lines)]
fn prepare_inner<const NATIVE: bool>(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedIncomingRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<PreparedOwnedIncoming, EndpointError> {
    // Drop the bounded public decode before acquiring any private working data.
    preflight(request, owner.device, owner.history)?;
    repository
        .verify_anchor(expected)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let local = validate_sender_account(
        owner.account,
        owner.history.current_manifest().manifest(),
        owner.device,
    )?;
    let peer = read_pinned_contact_history_v2(repository, expected, request.peer, keys)?;
    let manifest = peer.current_manifest().manifest();
    let sender = manifest
        .device(request.sender_device)
        .ok_or_else(rejected)?;
    if sender.is_revoked() {
        return Err(rejected());
    }
    let inner = open_path(request, owner, route_private)?;
    let frame = decode_canonical_olm_message_frame_v1(&inner, MAX_OLM_MESSAGE_FRAME_BYTES_V1)
        .map_err(|_| rejected())?;
    let digest = request_digest(request, owner, &inner);
    let mut found = None;
    for replay in repository.incoming_commit_handles() {
        let receipt = repository.incoming_commit(replay).ok_or_else(rejected)?;
        if receipt.matches_request_digest(digest) {
            if found.is_some() {
                return Err(rejected());
            }
            found = Some((replay, receipt));
        }
    }
    if let Some((replay, receipt)) = found {
        return retained(
            repository, request, owner, &peer, keys, replay, digest, receipt,
        );
    }
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    if NATIVE {
        super::native_incoming_preparation::check(repository, &peer, keys)?;
    }
    let message = OlmMessage::from_parts(frame.message_type(), frame.native_bytes())
        .map_err(|_| rejected())?;
    // Discovery restores disposable sessions; invalid remote-ratchet traffic
    // can mutate vodozemac even on decrypt error, never the committed snapshot.
    let mut endpoint = discover(repository, owner, &peer, keys)?;
    let selected = endpoint.sessions.remove(&request.sender_device);
    // Complete authenticating discovery precedes retirement. Private account
    // consumption/decryption never overlaps unused peer-session collections.
    drop(endpoint);
    let (session, plaintext, handle, claim, expiry, version, consumption) =
        if let Some(mut current) = selected {
            if current.prekey_expiry <= request.current {
                return Err(rejected());
            }
            if let OlmMessage::PreKey(prekey) = &message {
                let expected = current.session.session_keys();
                let actual = prekey.session_keys();
                if actual.identity_key != expected.identity_key
                    || actual.base_key != expected.base_key
                    || actual.one_time_key != expected.one_time_key
                {
                    return Err(rejected());
                }
            }
            let plain = Zeroizing::new(current.session.decrypt(&message).map_err(|_| rejected())?);
            (
                current.session,
                plain,
                current.ratchet_handle,
                current.prekey_claim,
                current.prekey_expiry,
                current.version,
                None,
            )
        } else {
            let OlmMessage::PreKey(prekey) = &message else {
                return Err(EndpointError::MissingPairwiseSession);
            };
            let (session, plain, pending) = owned_prekeys::prepare_consumption(
                repository,
                expected,
                keys,
                owner,
                Curve25519PublicKey::from_bytes(sender.credential().keys().olm_curve25519()),
                prekey,
                request.current,
            )?;
            let claim = pending.claim;
            let expiry = pending.expiry;
            (
                session,
                plain,
                opaque_state_handle()?,
                claim,
                expiry,
                0,
                Some(pending),
            )
        };
    let event = decode_canonical_dm_text_v1(&plaintext, DmTextDecodeLimits::default())
        .map_err(|_| rejected())?
        .to_event();
    authenticate_event(&event, request, &peer)?;
    let replay = event_replay_claim(&event)?;
    // A different ciphertext for an already applied logical event is not an
    // exact transport retry. Refuse without advancing private state.
    if repository.incoming_commit(replay).is_some() {
        return Err(rejected());
    }
    let canonical_digest: [u8; 32] = Sha256::digest(plaintext.as_slice()).into();
    let content_handle = opaque_state_handle()?;
    let (sealed_content, wrapped_key, content_nonces) =
        seal_content(content_handle, &plaintext, keys)?;
    let next_version = version.checked_add(1).ok_or_else(rejected)?;
    let (ratchet, ratchet_nonce) = seal_ratchet_state(
        handle,
        claim,
        next_version,
        manifest.generation(),
        manifest.manifest_hash(),
        manifest.identity_root(),
        request.sender_device,
        sender.credential().keys().olm_curve25519(),
        expiry,
        local,
        &session,
        keys,
    )?;
    let context = AckContext {
        replay,
        request: digest,
        content: content_handle,
        ratchet: handle,
        version: next_version,
        first_prekey: consumption.as_ref().map(|p| p.claim),
        account_revision: if consumption.is_some() {
            Some(
                repository
                    .local_olm_account()
                    .ok_or_else(rejected)?
                    .revision()
                    .checked_add(1)
                    .ok_or_else(rejected)?,
            )
        } else {
            None
        },
    };
    let ack = seal_ack(
        repository,
        request,
        owner,
        keys,
        &context,
        &event,
        canonical_digest,
    )?;
    let mut nonces = vec![content_nonces[1], ratchet_nonce, ack.nonce()];
    let account = consumption
        .map(|pending| pending.finish(repository, keys, owner, replay))
        .transpose()?;
    let account = account.map(|(advance, nonce)| {
        nonces.push(nonce);
        advance
    });
    let batch = IncomingCommitBatch::new(
        replay,
        digest,
        EncryptedContentRecord::new(content_handle, sealed_content, wrapped_key),
        content_nonces[1],
        RatchetAdvance::new_coupled(
            handle,
            version,
            next_version,
            ratchet,
            ratchet_nonce,
            context.first_prekey,
        )
        .map_err(|_| rejected())?,
        ack,
        account,
    )
    .map_err(|_| rejected())?;
    let mut mutations: Vec<_> = nonces
        .into_iter()
        .map(RepositoryMutation::ClaimStateAeadNonce)
        .collect();
    mutations.push(RepositoryMutation::CommitIncoming(Box::new(batch)));
    mutations.extend(super::recovery_delete::registered_live_catalog_mutations(
        content_handle,
        request.current.get(),
        plaintext.as_slice(),
        keys,
    )?);
    let tx = RepositoryTransaction::new_canonical(repository.profile(), expected, mutations)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let expected_commit = StoreAnchor::new(
        StoreGeneration::new(
            expected
                .generation()
                .get()
                .checked_add(1)
                .ok_or_else(rejected)?,
        )
        .map_err(|_| rejected())?,
        expected.writer_epoch(),
        tx.new_store_tip(),
    );
    Ok(PreparedOwnedIncoming {
        transaction: Some(tx),
        expected_commit: Some(expected_commit),
        retained: None,
        content: content_handle,
        digest: canonical_digest,
    })
}
