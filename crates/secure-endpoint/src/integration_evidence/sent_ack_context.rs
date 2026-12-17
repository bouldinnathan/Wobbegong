//! Encrypted immutable original-event recipient authority for future ACKs.
//! No message body, private key or newly inferred legacy authority is retained.

use super::{
    AtomicDmEvidenceRequest, BTreeSet, CarrierOperationId, ConversationId, DeviceId, Digest,
    EVENT_REPLAY_DOMAIN, EndpointError, EventId, EvidenceStorageKeys, IdentityRoot,
    MAX_RECIPIENT_DEVICES, ManifestHash, OpaqueStateHandle, PairwiseSessionRecord,
    RepositoryContractModel, RepositoryMutation, SealedSubmission, Sha256, Zeroizing, aead_open,
    aead_seal, owned_dm, sealed_state, sealed_value_nonce, state_aead_nonce,
};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{SentEventAckContext, StoreGeneration};

const MAGIC: &[u8] = b"WBGSACK1";
const DOMAIN: &[u8] = b"wobbegong.secure-v1.sent-event-ack-context\0";
const HEADER: usize = 8 + 32 * 9 + 8 * 2 + 2;
const ROW: usize = 32 * 7 + 8;
const MAX_SEALED_CONTEXT_BYTES: usize =
    HEADER + ROW * MAX_RECIPIENT_DEVICES + 1 + super::AEAD_NONCE_BYTES + super::AEAD_TAG_BYTES;

// Fixed metadata from the actual advanced session, with no Olm state or heap
// allocation. This projection cannot create a ratchet, commit or ACK authority.
pub(super) struct SessionCommitment {
    recipient_identity: IdentityRoot,
    recipient_device: DeviceId,
    recipient_olm_identity_key: [u8; 32],
    ratchet_handle: OpaqueStateHandle,
    prekey_claim: OpaqueStateHandle,
    version: u64,
}

impl SessionCommitment {
    pub(super) fn from_session(session: &PairwiseSessionRecord) -> Self {
        Self {
            recipient_identity: session.recipient_identity,
            recipient_device: session.recipient_device,
            recipient_olm_identity_key: session.recipient_olm_identity_key,
            ratchet_handle: session.ratchet_handle,
            prekey_claim: session.prekey_claim,
            version: session.version,
        }
    }
}

pub(super) struct Recipient {
    pub(super) device: DeviceId,
    pub(super) olm: [u8; 32],
    pub(super) authorization: [u8; 32],
    pub(super) ratchet: OpaqueStateHandle,
    pub(super) prekey: OpaqueStateHandle,
    pub(super) version: u64,
    pub(super) operation: CarrierOperationId,
    outer_digest: [u8; 32],
}

pub(super) struct Context {
    pub(super) event: EventId,
    pub(super) conversation: ConversationId,
    author: IdentityRoot,
    author_device: DeviceId,
    author_generation: u64,
    author_manifest: ManifestHash,
    pub(super) event_digest: [u8; 32],
    request_digest: [u8; 32],
    peer: IdentityRoot,
    peer_generation: u64,
    peer_manifest: ManifestHash,
    pub(super) recipients: Vec<Recipient>,
}

impl Context {
    pub(super) const fn peer_identity(&self) -> IdentityRoot {
        self.peer
    }
}

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

pub(super) fn event_claim(
    identity: IdentityRoot,
    event: EventId,
) -> Result<OpaqueStateHandle, EndpointError> {
    let mut hash = Sha256::new();
    hash.update(EVENT_REPLAY_DOMAIN);
    hash.update(identity.to_bytes());
    hash.update(event.to_bytes());
    OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).map_err(|_| rejected())
}

fn aad(
    repository: &RepositoryContractModel,
    event: OpaqueStateHandle,
    content: OpaqueStateHandle,
    generation: StoreGeneration,
) -> Vec<u8> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend_from_slice(&repository.profile().schema_version().to_be_bytes());
    bytes.extend_from_slice(&repository.profile().wire_profile().to_be_bytes());
    bytes.extend_from_slice(&repository.anchor().writer_epoch().as_bytes());
    bytes.extend_from_slice(&event.as_bytes());
    bytes.extend_from_slice(&content.as_bytes());
    bytes.extend_from_slice(&generation.get().to_be_bytes());
    bytes
}

pub(super) fn mutations(
    repository: &RepositoryContractModel,
    request: &AtomicDmEvidenceRequest<'_>,
    content: OpaqueStateHandle,
    request_digest: [u8; 32],
    event_digest: [u8; 32],
    sessions: &[(DeviceId, SessionCommitment)],
    submissions: &[SealedSubmission],
) -> Result<[RepositoryMutation; 2], EndpointError> {
    if sessions.len() != submissions.len()
        || sessions.is_empty()
        || sessions.len() > MAX_RECIPIENT_DEVICES
    {
        return Err(rejected());
    }
    let event = request.event;
    let peer = request.recipient_manifest;
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER + ROW * sessions.len()));
    bytes.extend_from_slice(MAGIC);
    for value in [
        event.event_id.to_bytes(),
        event.conversation_id.to_bytes(),
        event.author_identity.to_bytes(),
        event.author_device.to_bytes(),
    ] {
        bytes.extend_from_slice(&value);
    }
    bytes.extend_from_slice(&event.author_manifest_generation.to_be_bytes());
    bytes.extend_from_slice(&request.author_manifest.manifest_hash().to_bytes());
    bytes.extend_from_slice(&event_digest);
    bytes.extend_from_slice(&request_digest);
    bytes.extend_from_slice(&peer.identity_root().to_bytes());
    bytes.extend_from_slice(&peer.generation().to_be_bytes());
    bytes.extend_from_slice(&peer.manifest_hash().to_bytes());
    bytes.extend_from_slice(
        &u16::try_from(sessions.len())
            .map_err(|_| rejected())?
            .to_be_bytes(),
    );
    let mut ordered: Vec<_> = sessions.iter().zip(submissions).collect();
    ordered.sort_unstable_by_key(|((device, _), _)| device.to_bytes());
    for ((device, session), submission) in ordered {
        let active = peer.device(*device).ok_or_else(rejected)?;
        if session.recipient_device != *device
            || session.recipient_identity != peer.identity_root()
            || session.version == 0
        {
            return Err(rejected());
        }
        for value in [
            device.to_bytes(),
            session.recipient_olm_identity_key,
            active.credential().keys().authorization_ed25519(),
            session.ratchet_handle.as_bytes(),
            session.prekey_claim.as_bytes(),
        ] {
            bytes.extend_from_slice(&value);
        }
        bytes.extend_from_slice(&session.version.to_be_bytes());
        bytes.extend_from_slice(&submission.durable_operation_id().as_bytes());
        bytes.extend_from_slice(&Sha256::digest(submission.ciphertext().as_bytes()));
    }
    let claim = event_claim(event.author_identity, event.event_id)?;
    let generation = StoreGeneration::new(
        repository
            .anchor()
            .generation()
            .get()
            .checked_add(1)
            .ok_or_else(rejected)?,
    )
    .map_err(|_| rejected())?;
    let nonce = state_aead_nonce()?;
    let sealed = sealed_state(&aead_seal(
        request.keys.ratchet,
        nonce.as_bytes(),
        &bytes,
        &aad(repository, claim, content, generation),
    )?)?;
    let binding = SentEventAckContext::new(claim, nonce, sealed).map_err(|_| rejected())?;
    Ok([
        RepositoryMutation::ClaimStateAeadNonce(nonce),
        RepositoryMutation::RecordSentEventAckContext(binding),
    ])
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl Reader<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], EndpointError> {
        let end = self.at.checked_add(N).ok_or_else(rejected)?;
        let out = self
            .bytes
            .get(self.at..end)
            .ok_or_else(rejected)?
            .try_into()
            .map_err(|_| rejected())?;
        self.at = end;
        Ok(out)
    }
    fn u64(&mut self) -> Result<u64, EndpointError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

fn parse(bytes: &[u8]) -> Result<Context, EndpointError> {
    if bytes.len() < HEADER || bytes.len() > HEADER + ROW * MAX_RECIPIENT_DEVICES {
        return Err(rejected());
    }
    let mut r = Reader { bytes, at: 0 };
    if r.array::<8>()? != MAGIC {
        return Err(rejected());
    }
    let event = EventId::from_bytes(r.array()?);
    let conversation = ConversationId::from_bytes(r.array()?);
    let author = IdentityRoot::from_bytes(r.array()?).map_err(|_| rejected())?;
    let author_device = DeviceId::from_bytes(r.array()?);
    let author_generation = r.u64()?;
    let author_manifest = ManifestHash::from_bytes(r.array()?);
    let event_digest = r.array()?;
    let request_digest = r.array()?;
    let peer = IdentityRoot::from_bytes(r.array()?).map_err(|_| rejected())?;
    let peer_generation = r.u64()?;
    let peer_manifest = ManifestHash::from_bytes(r.array()?);
    let count = usize::from(u16::from_be_bytes(r.array()?));
    if count == 0
        || count > MAX_RECIPIENT_DEVICES
        || bytes.len() != HEADER + ROW * count
        || author_generation == 0
        || peer_generation == 0
    {
        return Err(rejected());
    }
    let mut recipients: Vec<Recipient> = Vec::with_capacity(count);
    let mut operations = BTreeSet::new();
    let mut handles = BTreeSet::new();
    for _ in 0..count {
        let device = DeviceId::from_bytes(r.array()?);
        let olm = r.array()?;
        let authorization = r.array()?;
        let ratchet = OpaqueStateHandle::from_opaque_bytes(r.array()?).map_err(|_| rejected())?;
        let prekey = OpaqueStateHandle::from_opaque_bytes(r.array()?).map_err(|_| rejected())?;
        let version = r.u64()?;
        let operation =
            CarrierOperationId::from_opaque_bytes(r.array()?).map_err(|_| rejected())?;
        let outer_digest = r.array()?;
        if version == 0
            || olm == [0; 32]
            || authorization == [0; 32]
            || !operations.insert(operation)
            || !handles.insert(ratchet)
            || recipients
                .last()
                .is_some_and(|old| old.device.to_bytes() >= device.to_bytes())
        {
            return Err(rejected());
        }
        recipients.push(Recipient {
            device,
            olm,
            authorization,
            ratchet,
            prekey,
            version,
            operation,
            outer_digest,
        });
    }
    if r.at != bytes.len() {
        return Err(rejected());
    }
    Ok(Context {
        event,
        conversation,
        author,
        author_device,
        author_generation,
        author_manifest,
        event_digest,
        request_digest,
        peer,
        peer_generation,
        peer_manifest,
        recipients,
    })
}

pub(super) fn open(
    repository: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Context, EndpointError> {
    let event = repository.event_commit(claim).ok_or_else(rejected)?;
    let context = repository
        .sent_event_ack_context(claim)
        .ok_or_else(rejected)?;
    // Generic repository sealed-state bounds are wider than this format. Check
    // before AEAD allocates any plaintext for an untrusted persisted value.
    if context.sealed_context().as_bytes().len() > MAX_SEALED_CONTEXT_BYTES {
        return Err(EndpointError::EnvelopeBounds);
    }
    if sealed_value_nonce(context.sealed_context())? != context.nonce()
        || !repository.has_state_aead_nonce(context.nonce())
    {
        return Err(rejected());
    }
    let plain = Zeroizing::new(aead_open(
        keys.ratchet,
        context.sealed_context().as_bytes(),
        &aad(
            repository,
            claim,
            event.content_handle(),
            event.contract_commit().generation(),
        ),
    )?);
    let parsed = parse(&plain)?;
    if event_claim(parsed.author, parsed.event)? != claim
        || !event.matches_request_digest(parsed.request_digest)
        || parsed.recipients.len() != event.operation_ids().len()
        || parsed
            .recipients
            .iter()
            .any(|row| !event.operation_ids().contains(&row.operation))
    {
        return Err(rejected());
    }
    for row in &parsed.recipients {
        let outbox = repository
            .outbox_intent(row.operation)
            .ok_or_else(rejected)?;
        if outbox.expected_device_acknowledgements() != 1
            || repository.exact_attempt(row.operation, 1) != Some(outbox.submission())
            || Sha256::digest(outbox.submission().ciphertext().as_bytes()).as_slice()
                != row.outer_digest
            || repository
                .ratchet_version(row.ratchet)
                .is_none_or(|v| v < row.version)
            || !repository.has_prekey_claim(row.prekey)
        {
            return Err(rejected());
        }
    }
    Ok(parsed)
}

pub(super) fn authenticate(
    repository: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    owner: &owned_dm::OwnedSender<'_>,
    peer: &CanonicalIdentityHistoryV2,
    conversation: ConversationId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Context, EndpointError> {
    let context = open(repository, claim, keys)?;
    let author = owned_dm::historical_manifest(owner.history, context.author_generation)?;
    let original_peer = owned_dm::historical_manifest(peer, context.peer_generation)?;
    if context.author != owner.history.current_manifest().manifest().identity_root()
        || context.author_device != owner.device
        || context.conversation != conversation
        || author.manifest_hash() != context.author_manifest
        || context.peer != peer.current_manifest().manifest().identity_root()
        || original_peer.manifest_hash() != context.peer_manifest
        || author.device(owner.device).is_none_or(|d| {
            d.is_revoked()
                || d.credential().keys().authorization_ed25519()
                    != owner.authorization.verifying_key().to_bytes()
        })
    {
        return Err(rejected());
    }
    for row in &context.recipients {
        let device = original_peer.device(row.device).ok_or_else(rejected)?;
        if device.is_revoked()
            || device.credential().keys().olm_curve25519() != row.olm
            || device.credential().keys().authorization_ed25519() != row.authorization
        {
            return Err(rejected());
        }
    }
    Ok(context)
}

// Recover immutable retention only through the original authenticated event and
// sealed live catalogue. The caller must still perform exact retry matching;
// this lookup is not permission to return an operation or regenerate ciphertext.
pub(super) fn retained_recovery_bucket(
    repository: &RepositoryContractModel,
    claim: OpaqueStateHandle,
    owner: &owned_dm::OwnedSender<'_>,
    peer: &CanonicalIdentityHistoryV2,
    conversation: ConversationId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<u64, EndpointError> {
    let context = authenticate(repository, claim, owner, peer, conversation, keys)?;
    let event = repository.event_commit(claim).ok_or_else(rejected)?;
    let catalog = repository
        .recovery_catalog_record(event.content_handle())
        .ok_or_else(rejected)?;
    if !repository.has_state_aead_nonce(catalog.metadata_nonce()) {
        return Err(rejected());
    }
    match super::recovery_delete::open_registered_catalog_record(catalog, keys)? {
        super::recovery_delete::OpenedRegisteredCatalog::Live {
            target,
            timestamp_bucket,
            event_digest,
        } if target == event.content_handle() && event_digest == context.event_digest => {
            Ok(timestamp_bucket)
        }
        _ => Err(rejected()),
    }
}

pub(super) fn verify_retry(
    repository: &RepositoryContractModel,
    request: &AtomicDmEvidenceRequest<'_>,
    claim: OpaqueStateHandle,
    event_digest: [u8; 32],
) -> Result<(), EndpointError> {
    if repository.sent_event_ack_context(claim).is_none() {
        return Ok(());
    }
    let context = open(repository, claim, request.keys)?;
    if context.author != request.event.author_identity
        || context.author_device != request.event.author_device
        || context.conversation != request.event.conversation_id
        || context.event_digest != event_digest
        || context.peer != request.recipient_manifest.identity_root()
    {
        return Err(rejected());
    }
    for row in &context.recipients {
        let current = request
            .recipient_manifest
            .device(row.device)
            .ok_or_else(rejected)?;
        if current.is_revoked()
            || current.credential().keys().olm_curve25519() != row.olm
            || current.credential().keys().authorization_ed25519() != row.authorization
        {
            return Err(rejected());
        }
        if repository.retained_inner_v1(row.operation).is_some() {
            // New sends retain this capsule; old exact retries remain readable.
            // Opening verifies all bindings against the authenticated context.
            super::retained_inner::open(repository, claim, &context, row.operation, request.keys)?;
        }
    }
    Ok(())
}
