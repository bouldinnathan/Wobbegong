//! Authenticated sender-side ACK application. No listener, content or ACK loop.

use super::owned_dm::{OwnedSender, discover, historical_manifest};
use super::{
    CarrierOperationId, ContractCommit, ConversationId, Debug, DeviceId, Digest, EndpointError,
    EvidenceStorageKeys, ExpiryBucket, Formatter, KemTrait, MAX_DEVICE_ACK_EVENT_BYTES_V1,
    MAX_OLM_MESSAGE_FRAME_BYTES_V1, OpaqueStateHandle, OwnedIncomingRequestV1, RatchetAdvance,
    RecipientRoute, RepositoryContractModel, RepositoryMutation, RepositoryTransaction, RouteKem,
    Sha256, StoreAnchor, Zeroizing, aead_open, aead_seal, decode_canonical_device_ack_v1,
    decode_canonical_olm_message_frame_v1, device_ack_authorization_statement, owned_receive,
    read_pinned_contact_history_v2, seal_ratchet_state, sealed_state, sealed_value_nonce,
    sent_ack_context, state_aead_nonce, validate_sender_account,
};
use crate::DeviceAckEventV1;
use vodozemac::olm::OlmMessage;
use wobbegong_secure_identity::{VerifiedContact, verify_device_authorization};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{
    OpaqueAckClaim, ReceivedDeviceAckBatch, ReceivedDeviceAckRecord, StoreGeneration,
};

/// This evidence path does not authorize production ACK handling or delivery.
pub const PRODUCTION_OWNED_RECEIVED_ACK_ENABLED: bool = false;
const REQUEST_DOMAIN: &[u8] = b"wobbegong.secure-v1.received-ack-request\0";
const REPLAY_DOMAIN: &[u8] = b"wobbegong.secure-v1.received-ack-replay\0";
const CREDIT_DOMAIN: &[u8] = b"wobbegong.secure-v1.received-ack-device-credit\0";
const RESULT_DOMAIN: &[u8] = b"wobbegong.secure-v1.received-ack-result\0";
const RESULT_MAGIC: &[u8] = b"WBGRACK1";
// Reject before AEAD allocates plaintext, using the exact envelope overhead.
const MAX_SEALED_RESULT_BYTES: usize = RESULT_MAGIC.len()
    + MAX_DEVICE_ACK_EVENT_BYTES_V1
    + 1
    + super::AEAD_NONCE_BYTES
    + super::AEAD_TAG_BYTES;

/// Bounded sealed ACK and expected private peer/conversation/route context.
/// Route admission is the same as incoming DM; this separate API only accepts
/// established-session canonical signed schema 11. No caller key or signer.
pub struct OwnedReceivedAckRequestV1<'a>(OwnedIncomingRequestV1<'a>);
impl<'a> OwnedReceivedAckRequestV1<'a> {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(super) const fn sealed_input(&self) -> &OwnedIncomingRequestV1<'a> {
        &self.0
    }

    /// Groups expected authenticated context; parsing input does not authorize it.
    ///
    /// # Errors
    /// Refuses empty/oversized ciphertext, expired routes or wrong direction.
    pub fn new(
        conversation: ConversationId,
        peer: VerifiedContact,
        sender_device: DeviceId,
        current: ExpiryBucket,
        route: &'a RecipientRoute,
        operation_id: CarrierOperationId,
        carrier_bytes: &'a [u8],
    ) -> Result<Self, EndpointError> {
        OwnedIncomingRequestV1::new(
            conversation,
            peer,
            sender_device,
            current,
            route,
            operation_id,
            carrier_bytes,
        )
        .map(Self)
    }
}

/// Reuses the bounded sealed-input owner; ciphertext is cleared when dequeued,
/// refused or dropped. No key, plaintext or diagnostic representation exists.
#[cfg(feature = "native-linux-integration-evidence")]
pub(super) struct QueuedOwnedReceivedAck(owned_receive::QueuedOwnedIncoming);

#[cfg(feature = "native-linux-integration-evidence")]
impl QueuedOwnedReceivedAck {
    pub(super) fn copy_request(request: &OwnedReceivedAckRequestV1<'_>) -> Self {
        Self(owned_receive::QueuedOwnedIncoming::copy_request(&request.0))
    }

    pub(super) fn borrow(&self) -> OwnedReceivedAckRequestV1<'_> {
        OwnedReceivedAckRequestV1(self.0.borrow())
    }
}

/// One authenticated recipient acknowledgement, not transport or durability proof.
pub struct OwnedReceivedAckOutcomeV1 {
    commit: ContractCommit,
    operation: CarrierOperationId,
    digest: [u8; 32],
    duplicate: bool,
}
impl OwnedReceivedAckOutcomeV1 {
    /// Exact original ACK application commit, including on retry.
    #[must_use]
    pub const fn contract_commit(&self) -> ContractCommit {
        self.commit
    }
    /// Original DM recipient operation, not the ACK's carrier operation.
    #[must_use]
    pub const fn operation_id(&self) -> CarrierOperationId {
        self.operation
    }
    /// Digest of the authenticated canonical ACK, never plaintext.
    #[must_use]
    pub const fn canonical_ack_digest(&self) -> [u8; 32] {
        self.digest
    }
    /// True only for authenticated exact retained input with no new mutation.
    #[must_use]
    pub const fn is_duplicate(&self) -> bool {
        self.duplicate
    }
    /// Always false for this reference-model evidence boundary.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}
impl Debug for OwnedReceivedAckOutcomeV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedReceivedAckOutcomeV1([REDACTED])")
    }
}

pub(super) struct PreparedOwnedReceivedAck {
    transaction: Option<RepositoryTransaction>,
    expected_commit: Option<StoreAnchor>,
    retained: Option<ContractCommit>,
    operation: CarrierOperationId,
    digest: [u8; 32],
}
impl PreparedOwnedReceivedAck {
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
    ) -> Result<OwnedReceivedAckOutcomeV1, EndpointError> {
        if self.transaction.is_some()
            || self.expected_commit != commit.map(ContractCommit::anchor)
            || self.retained.is_some() == commit.is_some()
        {
            return Err(rejected());
        }
        Ok(OwnedReceivedAckOutcomeV1 {
            commit: self.retained.or(commit).ok_or_else(rejected)?,
            operation: self.operation,
            digest: self.digest,
            duplicate: self.retained.is_some(),
        })
    }
}

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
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
fn replay(ack: &DeviceAckEventV1) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(REPLAY_DOMAIN);
    hash.update(ack.acknowledging_identity.to_bytes());
    hash.update(ack.ack_event_id.to_bytes());
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).map_err(|_| rejected())
}
fn device_credit(
    ack: &DeviceAckEventV1,
    operation: CarrierOperationId,
) -> Result<OpaqueAckClaim, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(CREDIT_DOMAIN);
    hash.update(operation.as_bytes());
    hash.update(ack.acknowledging_identity.to_bytes());
    hash.update(ack.acknowledging_device.to_bytes());
    OpaqueAckClaim::from_opaque_bytes(hash.finalize().into()).map_err(|_| rejected())
}

// Expected context, not authentication or a new verified-contact capability.
#[derive(Clone, Copy)]
pub(super) struct RetainedAckTarget<'a> {
    pub(super) identity: super::IdentityRoot,
    pub(super) device: DeviceId,
    pub(super) conversation: ConversationId,
    pub(super) history: &'a CanonicalIdentityHistoryV2,
}

impl<'a> RetainedAckTarget<'a> {
    fn from_request(
        request: &OwnedIncomingRequestV1<'_>,
        history: &'a CanonicalIdentityHistoryV2,
    ) -> Self {
        Self {
            identity: request.peer.identity_root(),
            device: request.sender_device,
            conversation: request.conversation,
            history,
        }
    }
}

fn authenticate(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    target: RetainedAckTarget<'_>,
    keys: &EvidenceStorageKeys<'_>,
    ack: &DeviceAckEventV1,
) -> Result<(OpaqueStateHandle, sent_ack_context::Recipient), EndpointError> {
    let peer = target.history;
    let current = peer.current_manifest().manifest();
    let historical = historical_manifest(peer, ack.acknowledging_manifest_generation)?;
    let active = current.device(target.device).ok_or_else(rejected)?;
    let signed = historical.device(target.device).ok_or_else(rejected)?;
    if current.identity_root() != target.identity
        || ack.acknowledging_identity != target.identity
        || ack.acknowledging_device != target.device
        || active.is_revoked()
        || signed.credential().keys() != active.credential().keys()
    {
        return Err(rejected());
    }
    verify_device_authorization(
        &historical,
        ack.acknowledging_device,
        &device_ack_authorization_statement(ack),
        ack.authorization_signature,
    )
    .map_err(|_| rejected())?;
    let event = sent_ack_context::event_claim(
        owner.history.current_manifest().manifest().identity_root(),
        ack.acknowledged_event_id,
    )?;
    let context =
        sent_ack_context::authenticate(repository, event, owner, peer, target.conversation, keys)?;
    if context.event != ack.acknowledged_event_id {
        return Err(rejected());
    }
    let recipient = context
        .recipients
        .into_iter()
        .find(|r| r.device == target.device)
        .ok_or_else(rejected)?;
    if recipient.olm != active.credential().keys().olm_curve25519()
        || recipient.authorization != active.credential().keys().authorization_ed25519()
    {
        return Err(rejected());
    }
    Ok((event, recipient))
}

struct ResultBinding {
    replay: OpaqueStateHandle,
    request: [u8; 32],
    event: OpaqueStateHandle,
    operation: CarrierOperationId,
    credit: OpaqueAckClaim,
    ratchet: OpaqueStateHandle,
    version: u64,
    generation: StoreGeneration,
}
fn aad(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    binding: &ResultBinding,
) -> Result<Vec<u8>, EndpointError> {
    let original = repository
        .event_commit(binding.event)
        .ok_or_else(rejected)?;
    let context = repository
        .sent_event_ack_context(binding.event)
        .ok_or_else(rejected)?;
    let mut bytes = RESULT_DOMAIN.to_vec();
    bytes.extend_from_slice(&repository.profile().schema_version().to_be_bytes());
    bytes.extend_from_slice(&repository.profile().wire_profile().to_be_bytes());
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
    bytes.extend_from_slice(&binding.replay.as_bytes());
    bytes.extend_from_slice(&binding.request);
    bytes.extend_from_slice(&binding.event.as_bytes());
    bytes.extend_from_slice(&context.nonce().as_bytes());
    bytes.extend_from_slice(&original.contract_commit().generation().get().to_be_bytes());
    bytes.extend_from_slice(&original.contract_commit().anchor().tip().as_bytes());
    bytes.extend_from_slice(&binding.operation.as_bytes());
    bytes.extend_from_slice(&binding.credit.as_bytes());
    bytes.extend_from_slice(&binding.ratchet.as_bytes());
    bytes.extend_from_slice(&binding.version.to_be_bytes());
    bytes.extend_from_slice(&binding.generation.get().to_be_bytes());
    Ok(bytes)
}

// Open only the exact retained record. The returned signed payload still needs
// authenticate() against current owner/peer and original event/fanout authority.
// No incoming ciphertext or caller-supplied request digest is needed to open it.
pub(super) fn open_record(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    keys: &EvidenceStorageKeys<'_>,
    claim: OpaqueStateHandle,
    record: &ReceivedDeviceAckRecord,
) -> Result<(DeviceAckEventV1, [u8; 32]), EndpointError> {
    if record.sealed_result().as_bytes().len() > MAX_SEALED_RESULT_BYTES {
        return Err(EndpointError::EnvelopeBounds);
    }
    if repository.received_device_ack(claim) != Some(record)
        || sealed_value_nonce(record.sealed_result())? != record.result_nonce()
        || !repository.has_state_aead_nonce(record.result_nonce())
        || repository.verified_device_ack_count(record.operation_id()) != 1
        || repository
            .ratchet_version(record.ratchet_handle())
            .is_none_or(|v| v < record.ratchet_version())
    {
        return Err(rejected());
    }
    let binding = ResultBinding {
        replay: claim,
        request: record.request_binding_digest(),
        event: record.event_claim(),
        operation: record.operation_id(),
        credit: record.device_claim(),
        ratchet: record.ratchet_handle(),
        version: record.ratchet_version(),
        generation: record.contract_commit().generation(),
    };
    let plain = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed_result().as_bytes(),
        &aad(repository, owner, &binding)?,
    )?);
    if plain.len() < RESULT_MAGIC.len() || &plain[..RESULT_MAGIC.len()] != RESULT_MAGIC {
        return Err(rejected());
    }
    let bytes = &plain[RESULT_MAGIC.len()..];
    let ack = decode_canonical_device_ack_v1(bytes, MAX_DEVICE_ACK_EVENT_BYTES_V1)
        .map_err(|_| rejected())?
        .to_event();
    Ok((ack, Sha256::digest(bytes).into()))
}

#[allow(clippy::too_many_arguments)]
fn retained(
    repository: &RepositoryContractModel,
    request: &OwnedIncomingRequestV1<'_>,
    owner: &OwnedSender<'_>,
    peer: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
    claim: OpaqueStateHandle,
    digest: [u8; 32],
    record: &ReceivedDeviceAckRecord,
) -> Result<PreparedOwnedReceivedAck, EndpointError> {
    // The persisted binding enables opening; it never proves an incoming retry
    // matches. Keep this independent comparison before any retained result.
    if !record.matches_request_digest(digest) {
        return Err(rejected());
    }
    authenticate_record(
        repository,
        owner,
        keys,
        RetainedAckTarget::from_request(request, peer),
        claim,
        record,
        record.operation_id(),
    )
}

// Authenticate a stored receipt without reconstructing the original incoming
// carrier packet. This returns only the original retained result, no mutation.
pub(super) fn authenticate_record(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    keys: &EvidenceStorageKeys<'_>,
    target: RetainedAckTarget<'_>,
    claim: OpaqueStateHandle,
    record: &ReceivedDeviceAckRecord,
    expected_operation: CarrierOperationId,
) -> Result<PreparedOwnedReceivedAck, EndpointError> {
    if record.operation_id() != expected_operation {
        return Err(rejected());
    }
    let (ack, canonical_digest) = open_record(repository, owner, keys, claim, record)?;
    let (event, recipient) = authenticate(repository, owner, target, keys, &ack)?;
    if replay(&ack)? != claim
        || event != record.event_claim()
        || recipient.operation != record.operation_id()
        || device_credit(&ack, recipient.operation)? != record.device_claim()
        || recipient.ratchet != record.ratchet_handle()
        || recipient.version >= record.ratchet_version()
    {
        return Err(rejected());
    }
    Ok(PreparedOwnedReceivedAck {
        transaction: None,
        expected_commit: None,
        retained: Some(record.contract_commit()),
        operation: record.operation_id(),
        digest: canonical_digest,
    })
}

pub(super) fn prepare_and_commit(
    repository: &mut RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedReceivedAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<OwnedReceivedAckOutcomeV1, EndpointError> {
    let mut prepared = prepare(repository, expected, request, keys, owner, route_private)?;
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
    request: &OwnedReceivedAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<PreparedOwnedReceivedAck, EndpointError> {
    prepare_inner::<false>(repository, expected, request, keys, owner, route_private)
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
pub(super) fn prepare_native(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedReceivedAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<PreparedOwnedReceivedAck, EndpointError> {
    prepare_inner::<true>(repository, expected, request, keys, owner, route_private)
}

#[allow(clippy::too_many_lines)] // Preserve the original atomic authorization and preparation sequence.
fn prepare_inner<const NATIVE: bool>(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &OwnedReceivedAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &OwnedSender<'_>,
    route_private: &<RouteKem as KemTrait>::PrivateKey,
) -> Result<PreparedOwnedReceivedAck, EndpointError> {
    repository
        .verify_anchor(expected)
        .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let request = &request.0;
    let local = validate_sender_account(
        owner.account,
        owner.history.current_manifest().manifest(),
        owner.device,
    )?;
    let peer = read_pinned_contact_history_v2(repository, expected, request.peer, keys)?;
    let manifest = peer.current_manifest().manifest();
    let active = manifest
        .device(request.sender_device)
        .ok_or_else(rejected)?;
    if active.is_revoked() {
        return Err(rejected());
    }
    let inner = owned_receive::open_path(request, owner, route_private)?;
    let frame = decode_canonical_olm_message_frame_v1(&inner, MAX_OLM_MESSAGE_FRAME_BYTES_V1)
        .map_err(|_| rejected())?;
    // An ACK must use the already committed reverse session. It never consumes
    // a one-time prekey or installs an attacker-provided initial session.
    if frame.message_type() != 1 {
        return Err(rejected());
    }
    let digest = request_digest(request, owner, &inner);
    let mut found = None;
    for claim in repository.received_device_ack_handles() {
        let record = repository.received_device_ack(claim).ok_or_else(rejected)?;
        if record.matches_request_digest(digest) {
            if found.is_some() {
                return Err(rejected());
            }
            found = Some((claim, record));
        }
    }
    if let Some((claim, record)) = found {
        return retained(
            repository, request, owner, &peer, keys, claim, digest, record,
        );
    }
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    if NATIVE {
        super::native_incoming_preparation::check(repository, &peer, keys)?;
    }
    let mut endpoint = discover(repository, owner, &peer, keys)?;
    let mut current = endpoint
        .sessions
        .remove(&request.sender_device)
        .ok_or_else(rejected)?;
    drop(endpoint);
    if current.version == 0 || current.prekey_expiry <= request.current {
        return Err(rejected());
    }
    let message = OlmMessage::from_parts(frame.message_type(), frame.native_bytes())
        .map_err(|_| rejected())?;
    let plain = Zeroizing::new(current.session.decrypt(&message).map_err(|_| rejected())?);
    let ack = decode_canonical_device_ack_v1(&plain, MAX_DEVICE_ACK_EVENT_BYTES_V1)
        .map_err(|_| rejected())?
        .to_event();
    let (event, recipient) = authenticate(
        repository,
        owner,
        RetainedAckTarget::from_request(request, &peer),
        keys,
        &ack,
    )?;
    let claim = replay(&ack)?;
    let credit = device_credit(&ack, recipient.operation)?;
    if recipient.ratchet != current.ratchet_handle
        || recipient.prekey != current.prekey_claim
        || recipient.version > current.version
        || repository.received_device_ack(claim).is_some()
        || repository.verified_device_ack_count(recipient.operation) != 0
    {
        return Err(rejected());
    }
    let next = current.version.checked_add(1).ok_or_else(rejected)?;
    let (sealed_ratchet, ratchet_nonce) = seal_ratchet_state(
        current.ratchet_handle,
        current.prekey_claim,
        next,
        manifest.generation(),
        manifest.manifest_hash(),
        manifest.identity_root(),
        request.sender_device,
        active.credential().keys().olm_curve25519(),
        current.prekey_expiry,
        local,
        &current.session,
        keys,
    )?;
    let generation = StoreGeneration::new(
        expected
            .generation()
            .get()
            .checked_add(1)
            .ok_or_else(rejected)?,
    )
    .map_err(|_| rejected())?;
    let binding = ResultBinding {
        replay: claim,
        request: digest,
        event,
        operation: recipient.operation,
        credit,
        ratchet: current.ratchet_handle,
        version: next,
        generation,
    };
    let mut result_plain = Zeroizing::new(Vec::with_capacity(RESULT_MAGIC.len() + plain.len()));
    result_plain.extend_from_slice(RESULT_MAGIC);
    result_plain.extend_from_slice(&plain);
    let result_nonce = state_aead_nonce()?;
    let result = sealed_state(&aead_seal(
        keys.ratchet,
        result_nonce.as_bytes(),
        &result_plain,
        &aad(repository, owner, &binding)?,
    )?)?;
    let advance = RatchetAdvance::new_coupled(
        current.ratchet_handle,
        current.version,
        next,
        sealed_ratchet,
        ratchet_nonce,
        None,
    )
    .map_err(|_| rejected())?;
    let batch = ReceivedDeviceAckBatch::new(
        claim,
        digest,
        event,
        recipient.operation,
        credit,
        advance,
        result,
        result_nonce,
    )
    .map_err(|_| rejected())?;
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        expected,
        vec![
            RepositoryMutation::ClaimStateAeadNonce(ratchet_nonce),
            RepositoryMutation::ClaimStateAeadNonce(result_nonce),
            RepositoryMutation::CommitReceivedDeviceAck(Box::new(batch)),
        ],
    )
    .map_err(|_| EndpointError::RepositoryCommitFailure)?;
    let expected_commit = StoreAnchor::new(
        generation,
        expected.writer_epoch(),
        transaction.new_store_tip(),
    );
    Ok(PreparedOwnedReceivedAck {
        transaction: Some(transaction),
        expected_commit: Some(expected_commit),
        retained: None,
        operation: recipient.operation,
        digest: Sha256::digest(plain.as_slice()).into(),
    })
}
