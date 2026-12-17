//! Sealed restart context for a pending ACK; not a wire schema or send capability.

use super::owned_dm::{OwnedSender, historical_manifest};
use super::{
    ConversationId, DeviceId, DmTextEventV1, EndpointError, EventId, EvidenceStorageKeys,
    IdentityRoot, MAX_DEVICE_ACK_EVENT_BYTES_V1, OpaqueStateHandle, RepositoryContractModel,
    StateDecoder, Zeroizing, aead_open, aead_seal, decode_canonical_device_ack_v1,
    device_ack_authorization_statement, encode_canonical_device_ack_v1, random_nonzero,
    sealed_state, sealed_value_nonce, state_aead_nonce, verify_device_authorization,
};
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{IncomingCommitRecord, PendingIncomingAck};

const DOMAIN_V1: &[u8] = b"wobbegong.secure-v1.pending-incoming-ack\0";
const DOMAIN_V2: &[u8] = b"wobbegong.secure-v1.restartable-incoming-ack\0";
const MAGIC_V1: &[u8] = b"WBGIACK1";
const MAGIC_V2: &[u8] = b"WBGIACK2";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct RequestBinding {
    pub(super) peer: IdentityRoot,
    pub(super) sender: DeviceId,
    pub(super) conversation: ConversationId,
}

pub(super) struct AckBinding {
    pub(super) replay: OpaqueStateHandle,
    pub(super) request: [u8; 32],
    pub(super) content: OpaqueStateHandle,
    pub(super) ratchet: OpaqueStateHandle,
    pub(super) version: u64,
    pub(super) first_prekey: Option<OpaqueStateHandle>,
    pub(super) account_revision: Option<u64>,
}

impl AckBinding {
    fn retained(replay: OpaqueStateHandle, receipt: &IncomingCommitRecord) -> Self {
        Self {
            replay,
            // V2 authenticates this separately inside the sealed payload. A V1
            // caller must provide the original exact request digest explicitly.
            request: [0; 32],
            content: receipt.content_handle(),
            ratchet: receipt.ratchet_handle(),
            version: receipt.ratchet_version(),
            first_prekey: receipt.first_use_prekey_claim(),
            account_revision: receipt.local_account_revision(),
        }
    }
}

pub(super) struct AuthenticatedAck {
    pub(super) binding: RequestBinding,
    pub(super) event_digest: [u8; 32],
    pub(super) ack: crate::DeviceAckEventV1,
}

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

// V1 byte order is immutable. V2 moves the missing request binding into its
// authenticated plaintext; its AAD is reconstructible from the receipt alone.
fn aad(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    context: &AckBinding,
    legacy_request: Option<RequestBinding>,
) -> Vec<u8> {
    let mut bytes = if legacy_request.is_some() {
        DOMAIN_V1
    } else {
        DOMAIN_V2
    }
    .to_vec();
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
    if let Some(request) = legacy_request {
        bytes.extend_from_slice(&request.peer.to_bytes());
        bytes.extend_from_slice(&request.sender.to_bytes());
        bytes.extend_from_slice(&request.conversation.to_bytes());
    }
    bytes.extend_from_slice(&context.replay.as_bytes());
    if legacy_request.is_some() {
        bytes.extend_from_slice(&context.request);
    }
    bytes.extend_from_slice(&context.content.as_bytes());
    bytes.extend_from_slice(&context.ratchet.as_bytes());
    bytes.extend_from_slice(&context.version.to_be_bytes());
    bytes.push(u8::from(context.first_prekey.is_some()));
    if let Some(claim) = context.first_prekey {
        bytes.extend_from_slice(&claim.as_bytes());
    }
    bytes.push(u8::from(context.account_revision.is_some()));
    if let Some(revision) = context.account_revision {
        bytes.extend_from_slice(&revision.to_be_bytes());
    }
    bytes
}

pub(super) fn seal(
    repository: &RepositoryContractModel,
    request: RequestBinding,
    owner: &OwnedSender<'_>,
    keys: &EvidenceStorageKeys<'_>,
    context: &AckBinding,
    event: &DmTextEventV1,
    digest: [u8; 32],
) -> Result<PendingIncomingAck, EndpointError> {
    let manifest = owner.history.current_manifest().manifest();
    let mut ack = crate::DeviceAckEventV1 {
        ack_event_id: EventId::from_bytes(random_nonzero::<32>()?),
        acknowledged_event_id: event.event_id,
        acknowledging_identity: manifest.identity_root(),
        acknowledging_device: owner.device,
        acknowledging_manifest_generation: manifest.generation(),
        authorization_signature: [0; 64],
    };
    ack.authorization_signature = owner
        .authorization
        .sign(&device_ack_authorization_statement(&ack))
        .to_bytes();
    let encoded = encode_canonical_device_ack_v1(&ack);
    let mut plain = Zeroizing::new(Vec::with_capacity(180 + encoded.as_bytes().len()));
    plain.extend_from_slice(MAGIC_V2);
    plain.extend_from_slice(&request.peer.to_bytes());
    plain.extend_from_slice(&request.sender.to_bytes());
    plain.extend_from_slice(&request.conversation.to_bytes());
    plain.extend_from_slice(&context.request);
    plain.extend_from_slice(&digest);
    plain.extend_from_slice(&event.author_manifest_generation.to_be_bytes());
    plain.extend_from_slice(
        &u32::try_from(encoded.as_bytes().len())
            .map_err(|_| rejected())?
            .to_be_bytes(),
    );
    plain.extend_from_slice(encoded.as_bytes());
    let nonce = state_aead_nonce()?;
    PendingIncomingAck::new(
        nonce,
        sealed_state(&aead_seal(
            keys.ratchet,
            nonce.as_bytes(),
            &plain,
            &aad(repository, owner, context, None),
        )?)?,
    )
    .map_err(|_| rejected())
}

// Discover only the sealed V2 peer, then authenticate the complete original
// receipt and ACK against its current pinned history. No caller peer, route,
// plaintext request, mutation or dispatch authority is accepted or returned.
pub(super) fn open_discovered(
    repository: &RepositoryContractModel,
    expected: super::StoreAnchor,
    owner: &OwnedSender<'_>,
    keys: &EvidenceStorageKeys<'_>,
    replay: OpaqueStateHandle,
) -> Result<AuthenticatedAck, EndpointError> {
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    let receipt = repository.incoming_commit(replay).ok_or_else(rejected)?;
    let pending = receipt.pending_ack();
    // V2 fixed fields occupy 180 bytes; the rest is one bounded canonical ACK.
    // Bound before AEAD allocation. V1 requires its original request and cannot
    // silently acquire restart authority through this V2-only entry point.
    if pending.sealed_state().as_bytes().len()
        > 180 + MAX_DEVICE_ACK_EVENT_BYTES_V1 + 1 + super::AEAD_NONCE_BYTES + super::AEAD_TAG_BYTES
        || !repository.has_state_aead_nonce(pending.nonce())
        || sealed_value_nonce(pending.sealed_state())? != pending.nonce()
    {
        return Err(rejected());
    }
    let context = AckBinding::retained(replay, receipt);
    let plain = Zeroizing::new(aead_open(
        keys.ratchet,
        pending.sealed_state().as_bytes(),
        &aad(repository, owner, &context, None),
    )?);
    let mut reader = StateDecoder::new(&plain);
    if reader.take(8)? != MAGIC_V2 {
        return Err(rejected());
    }
    let identity = IdentityRoot::from_bytes(reader.array()?).map_err(|_| rejected())?;
    drop(plain);
    let peer = super::device_bound_history::read_pinned_root_history(
        repository, expected, identity, keys,
    )?;
    let authenticated = open(repository, owner, keys, replay, receipt, &peer, None)?;
    repository.verify_anchor(expected).map_err(|_| rejected())?;
    Ok(authenticated)
}

/// V1 is read only when the caller already has the exact original request.
/// No implicit upgrade, re-signing or unverified parsing can authorize draining.
#[allow(clippy::too_many_lines)] // Keep decryption, bounded parsing and authority checks together.
pub(super) fn open(
    repository: &RepositoryContractModel,
    owner: &OwnedSender<'_>,
    keys: &EvidenceStorageKeys<'_>,
    replay: OpaqueStateHandle,
    receipt: &IncomingCommitRecord,
    peer: &CanonicalIdentityHistoryV2,
    expected: Option<(RequestBinding, [u8; 32])>,
) -> Result<AuthenticatedAck, EndpointError> {
    let pending = receipt.pending_ack();
    if !repository.has_state_aead_nonce(pending.nonce())
        || sealed_value_nonce(pending.sealed_state())? != pending.nonce()
    {
        return Err(rejected());
    }
    let mut context = AckBinding::retained(replay, receipt);
    let (plain, legacy) = if let Ok(bytes) = aead_open(
        keys.ratchet,
        pending.sealed_state().as_bytes(),
        &aad(repository, owner, &context, None),
    ) {
        (Zeroizing::new(bytes), false)
    } else {
        let (request, digest) = expected.ok_or_else(rejected)?;
        context.request = digest;
        (
            Zeroizing::new(aead_open(
                keys.ratchet,
                pending.sealed_state().as_bytes(),
                &aad(repository, owner, &context, Some(request)),
            )?),
            true,
        )
    };
    let mut reader = StateDecoder::new(&plain);
    let (binding, request_digest) = if legacy {
        if reader.take(8)? != MAGIC_V1 {
            return Err(rejected());
        }
        expected.ok_or_else(rejected)?
    } else {
        if reader.take(8)? != MAGIC_V2 {
            return Err(rejected());
        }
        let peer = IdentityRoot::from_bytes(reader.array()?).map_err(|_| rejected())?;
        let sender = reader.array()?;
        let conversation = reader.array()?;
        if sender == [0; 32] {
            return Err(rejected());
        }
        (
            RequestBinding {
                peer,
                sender: DeviceId::from_bytes(sender),
                conversation: ConversationId::from_bytes(conversation),
            },
            reader.array()?,
        )
    };
    if !receipt.matches_request_digest(request_digest)
        || binding.peer != peer.current_manifest().manifest().identity_root()
        || expected.is_some_and(|(request, digest)| request != binding || digest != request_digest)
    {
        return Err(rejected());
    }
    let event_digest = reader.array()?;
    let author_generation = reader.u64()?;
    let length = usize::try_from(u32::from_be_bytes(reader.array()?)).map_err(|_| rejected())?;
    if length > MAX_DEVICE_ACK_EVENT_BYTES_V1 {
        return Err(rejected());
    }
    let ack = decode_canonical_device_ack_v1(reader.take(length)?, MAX_DEVICE_ACK_EVENT_BYTES_V1)
        .map_err(|_| rejected())?
        .to_event();
    if !reader.finished() {
        return Err(rejected());
    }
    let local = historical_manifest(owner.history, ack.acknowledging_manifest_generation)?;
    let author = historical_manifest(peer, author_generation)?;
    let device = author.device(binding.sender).ok_or_else(rejected)?;
    let active = peer
        .current_manifest()
        .manifest()
        .device(binding.sender)
        .ok_or_else(rejected)?;
    let local_device = local.device(owner.device).ok_or_else(rejected)?;
    let current_local = owner
        .history
        .current_manifest()
        .manifest()
        .device(owner.device)
        .ok_or_else(rejected)?;
    if device.is_revoked()
        || active.is_revoked()
        || device.credential().keys() != active.credential().keys()
        || local_device.is_revoked()
        || current_local.is_revoked()
        || local_device.credential().keys() != current_local.credential().keys()
        || ack.acknowledging_identity != local.identity_root()
        || ack.acknowledging_device != owner.device
    {
        return Err(rejected());
    }
    verify_device_authorization(
        &local,
        owner.device,
        &device_ack_authorization_statement(&ack),
        ack.authorization_signature,
    )
    .map_err(|_| rejected())?;
    let mut hash = Sha256::new();
    hash.update(super::EVENT_REPLAY_DOMAIN);
    hash.update(binding.peer.to_bytes());
    hash.update(ack.acknowledged_event_id.to_bytes());
    if <[u8; 32]>::from(hash.finalize()) != replay.as_bytes() {
        return Err(rejected());
    }
    Ok(AuthenticatedAck {
        binding,
        event_digest,
        ack,
    })
}
