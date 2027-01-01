//! `OverlayPacket` wire payloads: unidirectional `AppMessage` push and correlated `AppCall`/`AppReply` RPC.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::envelope::{decode_cbor, encode_cbor, fill_random};
use crate::error::Result;
use crate::onion::{PrivateRoute, RouteHop};

/// Last observed result for a specific pair of routers. No identity or
/// destination information is included in the status itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardingStatus {
    Available,
    ApprovalRequired,
    UpdateLocal,
    UpdateRemote,
    NoRoute,
    Timeout,
}

/// Unidirectional sealed push messages delivered to endpoint nodes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMessage {
    /// One-shot invitation handshake notification bound to a DHT `record_id`.
    InviteHandshake {
        /// Opaque 32-byte DHT record identifier.
        record_id: [u8; 32],
        /// Sealed X3DH handshake payload.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// 1:1 Double Ratchet encrypted message frame.
    DmRatchetFrame {
        /// Sender `AccountId` bytes.
        sender_id: [u8; 32],
        /// Recipient `AccountId` bytes.
        recipient_id: [u8; 32],
        /// Client-generated message identifier.
        msg_id: String,
        /// Serialized `RatchetMessage` ciphertext.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// Pair-scoped, signed and expiring relay information for a verified contact.
    DmRouteUpdate {
        sender_id: [u8; 32],
        #[serde(with = "crate::byte_serde")]
        signed_record: Vec<u8>,
    },
    /// Cryptographic DM delivery or read receipt acknowledgement.
    DmReceiptAck {
        /// Sender `AccountId` acknowledging the message.
        sender_id: [u8; 32],
        /// Target message identifier.
        msg_id: String,
        /// Receipt state code (`2 = DeliveredToRecipient`, `3 = ReadByRecipient`).
        state: u8,
        /// Proof derived from the receipt key carried inside the original DM.
        #[serde(
            default,
            with = "crate::byte_serde",
            skip_serializing_if = "Vec::is_empty"
        )]
        proof: Vec<u8>,
    },
    /// Sealed Space invitation envelope.
    SpaceInviteFrame {
        /// Encrypted Space invite capability payload.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// Group channel `SenderKey` encrypted message frame.
    ChannelSenderKeyFrame {
        /// Space identifier.
        space_id: String,
        /// Channel identifier.
        channel_id: String,
        /// Active Space key epoch.
        epoch: u64,
        /// Message identifier.
        msg_id: String,
        /// Signed `ChannelCiphertext` bytes.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// Signed emoji reaction add/remove frame.
    ReactionFrame {
        /// `"dm"` or `"channel"`.
        scope_kind: String,
        /// Contact ID or channel ID.
        scope_id: String,
        /// Target message identifier.
        msg_id: String,
        /// Author `AccountId` bytes.
        sender_id: [u8; 32],
        /// Reaction emoji string.
        emoji: String,
        /// `true` to remove reaction, `false` to add.
        remove: bool,
        /// `Ed25519` author signature over reaction fields.
        #[serde(with = "crate::byte_serde")]
        sig: Vec<u8>,
    },
    /// Signed cryptographic deletion tombstone frame.
    DeleteTombstoneFrame {
        /// `"dm"` or `"channel"`.
        scope_kind: String,
        /// Contact ID or channel ID.
        scope_id: String,
        /// Deleted message identifier.
        msg_id: String,
        /// Author `AccountId` bytes.
        sender_id: [u8; 32],
        /// `Ed25519` signature authorizing deletion.
        #[serde(with = "crate::byte_serde")]
        sig: Vec<u8>,
    },
    /// Ephemeral typing / presence indicator inside an E2EE scope.
    PresenceTypingFrame {
        /// Contact or channel scope identifier.
        scope_id: String,
        /// Sender `AccountId` bytes.
        sender_id: [u8; 32],
        /// Whether the sender is actively typing.
        typing: bool,
    },
    /// SFrame-style epoch-encrypted voice or screen-share media frame.
    VoiceCallFrame {
        /// Voice/screen room identifier.
        room_id: String,
        /// Space/room key epoch.
        epoch: u64,
        /// Sender `AccountId` bytes.
        sender_id: [u8; 32],
        /// Stream kind (`"audio"` or `"screen"`).
        kind: String,
        /// Per-sender monotonic frame sequence number.
        seq: u64,
        /// Epoch-AEAD encrypted media frame bytes.
        #[serde(with = "crate::byte_serde")]
        encrypted_frame: Vec<u8>,
    },
    /// Padded device-session envelope for a dedicated private tunnel.
    DeviceText {
        /// Opaque sealed wire bytes, including for delivery receipts.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// Sealed device conversation copy or receipt for the original account.
    DeviceSync {
        /// The relay never sees accounts, message IDs or text.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// A sealed one-use history pull or owner-signed encrypted response.
    DeviceHistory {
        /// Opaque envelope only. No public contact or device metadata.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
    /// Live playback signal sealed to a single channel participant.
    ChannelWatch {
        /// Active channel membership context, checked again at handoff.
        space_id: String,
        /// Channel containing the selected post.
        channel_id: String,
        /// Current Space epoch.
        epoch: u64,
        /// Signed, recipient-sealed control. Never part of channel history.
        #[serde(with = "crate::byte_serde")]
        payload: Vec<u8>,
    },
}

impl AppMessage {
    /// Returns a static non-sensitive label for the variant kind.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::InviteHandshake { .. } => "InviteHandshake",
            Self::DmRatchetFrame { .. } => "DmRatchetFrame",
            Self::DmRouteUpdate { .. } => "DmRouteUpdate",
            Self::DmReceiptAck { .. } => "DmReceiptAck",
            Self::SpaceInviteFrame { .. } => "SpaceInviteFrame",
            Self::ChannelSenderKeyFrame { .. } => "ChannelSenderKeyFrame",
            Self::ReactionFrame { .. } => "ReactionFrame",
            Self::DeleteTombstoneFrame { .. } => "DeleteTombstoneFrame",
            Self::PresenceTypingFrame { .. } => "PresenceTypingFrame",
            Self::VoiceCallFrame { .. } => "VoiceCallFrame",
            Self::DeviceText { .. } => "DeviceText",
            Self::DeviceSync { .. } => "DeviceSync",
            Self::DeviceHistory { .. } => "DeviceHistory",
            Self::ChannelWatch { .. } => "ChannelWatch",
        }
    }
}

impl fmt::Debug for AppMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppMessage")
            .field("kind", &self.kind_name())
            .field("contents", &"[REDACTED]")
            .finish()
    }
}

/// The relay's coarse reason for refusing an encrypted replica chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicaStageRefusal {
    /// The full replica would exceed the relay's encrypted block quota.
    StorageQuota,
    /// The relay could not accept this chunk.
    Rejected,
}

/// The relay's last-known state for an opaque replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplicaAvailability {
    /// All expected chunks are present according to the relay's index.
    Complete,
    /// Some ciphertext is present, but it does not match the requested extent.
    Partial,
    /// The configured retention period elapsed.
    Expired,
    /// The relay has no copy or recent expiry notice.
    Missing,
}

/// Operations available to a separately authorized router controller.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouterAction {
    /// Read aggregate service status.
    Status,
    /// Pause new replica uploads.
    Pause,
    /// Allow new replica uploads within the operator's policy.
    Resume,
    /// Revoke this controller.
    Unlink,
    /// Read the operator's current opt-in activity window.
    Traffic,
}

/// Service counters since the router operator enabled sharing. No history,
/// mailbox contents, identities, endpoints or credit information.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedRouterTraffic {
    /// Successful envelope writes, including retries.
    pub forwarded: u64,
    /// Bytes of sealed envelopes written.
    pub forwarded_bytes: u64,
    /// Mailbox entries removed after client acknowledgment.
    pub mailbox_collected: u64,
    /// New complete encrypted replicas.
    pub replicas_stored: u64,
    /// Encrypted bytes in newly committed replicas.
    pub replica_bytes_stored: u64,
    /// Parts returned to remote readers, including repeat reads.
    pub replica_chunks_read: u64,
    /// Encrypted bytes read for those requests.
    pub replica_bytes_read: u64,
}

impl fmt::Debug for SharedRouterTraffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedRouterTraffic([REDACTED])")
    }
}

/// A private control request. The daemon verifies the controller and
/// consumes the single-use token or challenge before granting any authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RouterRequest {
    /// Ask the operator to approve a new link.
    Claim {
        /// Owner-issued, short-lived invitation.
        token: [u8; 32],
        /// Dedicated controller verification key.
        controller: [u8; 32],
        /// Proof of possession for this invitation.
        #[serde(with = "router_signature")]
        signature: Vec<u8>,
    },
    /// Request a fresh single-use challenge.
    Challenge {
        /// Linked controller verification key.
        controller: [u8; 32],
    },
    /// Authorize a single action.
    Authorize {
        /// Linked controller verification key.
        controller: [u8; 32],
        /// Challenge issued by this router.
        challenge: [u8; 32],
        /// Requested operation.
        action: RouterAction,
        /// Controller signature for this challenge and action.
        #[serde(with = "router_signature")]
        signature: Vec<u8>,
    },
}

/// Router control response, returned only on the requesting stream.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RouterResponse {
    /// The operator must still confirm this claim.
    Pending,
    /// The operation was not authorized.
    Denied,
    /// Single-use authorization challenge.
    Challenge {
        /// Fresh router nonce.
        challenge: [u8; 32],
    },
    /// Aggregate status without identities or traffic details.
    Status {
        /// Whether the owner paused new replica uploads.
        uploads_paused: bool,
        /// Whether the router is draining.
        draining: bool,
        /// Seconds since the router started.
        uptime_seconds: u64,
    },
    /// The controller no longer has access.
    Unlinked,
    /// A live, operator-authorized summary for the current controller only.
    Traffic {
        /// Seconds since this sharing window opened.
        elapsed_seconds: u64,
        /// Aggregate observations by this router.
        traffic: SharedRouterTraffic,
    },
}

impl fmt::Debug for RouterAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RouterAction([REDACTED])")
    }
}

impl fmt::Debug for RouterRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RouterRequest([REDACTED])")
    }
}

impl fmt::Debug for RouterResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RouterResponse([REDACTED])")
    }
}

mod router_signature {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if bytes.len() != 64 {
            return Err(serde::ser::Error::custom(
                "invalid controller signature length",
            ));
        }
        crate::byte_serde::serialize(bytes, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let bytes = crate::byte_serde::deserialize(deserializer)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom(
                "invalid controller signature length",
            ));
        }
        Ok(bytes)
    }
}

/// Correlated request payloads sent inside `OverlayPacket::Call`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppCall {
    /// Register a zero-knowledge DHT record schema on a storage/relay node.
    DhtRegister {
        /// Record owner `Ed25519` public key.
        owner_pk: [u8; 32],
        /// Canonical CBOR-encoded `DhtSchema`.
        #[serde(with = "crate::byte_serde")]
        schema_cbor: Vec<u8>,
    },
    /// Publish a signed encrypted subkey update (`seq > existing_seq`).
    DhtPut {
        /// Opaque 32-byte DHT record identifier.
        record_id: [u8; 32],
        /// Subkey slot index.
        subkey: u16,
        /// Monotonic subkey sequence number.
        seq: u64,
        /// Serialized `SignedSubkey` CBOR bytes.
        #[serde(with = "crate::byte_serde")]
        signed_subkey_cbor: Vec<u8>,
    },
    /// Fetch a single DHT subkey (and record schema descriptor if present).
    DhtGet {
        /// Opaque 32-byte DHT record identifier.
        record_id: [u8; 32],
        /// Subkey slot index.
        subkey: u16,
    },
    /// Fetch all DHT subkeys on `record_id` whose `seq > since_seq`.
    DhtGetSince {
        /// Opaque 32-byte DHT record identifier.
        record_id: [u8; 32],
        /// Exclusive sequence lower bound.
        since_seq: u64,
    },
    /// Subscribe to reactive subkey updates for `record_id`.
    DhtWatch {
        /// Opaque 32-byte DHT record identifier.
        record_id: [u8; 32],
    },
    /// Legacy digest-addressed block store request.
    BlockPutChunk {
        /// Content-addressed ciphertext digest (`BLAKE3`).
        blob_cid: [u8; 32],
        /// Zero-based chunk index.
        chunk_index: u32,
        /// Opaque `XChaCha20-Poly1305` encrypted chunk bytes (e.g. 64 KiB + 16B tag).
        #[serde(with = "crate::byte_serde")]
        data: Vec<u8>,
    },
    /// Legacy digest-addressed block read request.
    BlockGetChunk {
        /// Content-addressed ciphertext digest (`BLAKE3`).
        blob_cid: [u8; 32],
        /// Zero-based chunk index.
        chunk_index: u32,
    },
    /// Legacy immediate chunk write. Current relays refuse this operation.
    ReplicaPutChunk {
        /// Attachment-scoped bearer handle derived by its endpoints.
        handle: [u8; 32],
        /// Zero-based chunk index.
        chunk_index: u32,
        /// Opaque encrypted chunk bytes.
        #[serde(with = "crate::byte_serde")]
        data: Vec<u8>,
    },
    /// Read a chunk in the relay replica namespace.
    ReplicaGetChunk {
        /// The handle used to store this replica.
        handle: [u8; 32],
        /// Zero-based chunk index.
        chunk_index: u32,
    },
    /// Fetch a published encrypted route descriptor blob by opaque target ID.
    RouteDescriptorFetch {
        /// Opaque target lookup key.
        target_id: [u8; 32],
    },
    /// Sealed liveness and round-trip verification probe.
    Ping {
        /// Random probe correlation value echoed in `AppReply::Pong`.
        nonce: u64,
    },
    /// Stage a chunk for an atomic encrypted replica write.
    ReplicaStageChunk {
        /// Attachment-scoped bearer handle derived by its endpoints.
        handle: [u8; 32],
        /// Zero-based index. Start at zero and send sequentially unless the
        /// relay acknowledges verified staging for this upload.
        chunk_index: u32,
        /// Total encrypted byte count, including all AEAD tags.
        ciphertext_bytes: u64,
        /// The sender accepts a relay copy with a disclosed expiry.
        #[serde(default)]
        accept_expiring: bool,
        /// Opaque encrypted chunk bytes.
        #[serde(with = "crate::byte_serde")]
        data: Vec<u8>,
        /// Chunk zero may supply one packed 32-byte BLAKE3 digest per encrypted
        /// chunk, in index order. Leave empty for sequential uploads and all
        /// subsequent chunks.
        #[serde(
            default,
            with = "crate::byte_serde",
            skip_serializing_if = "Vec::is_empty"
        )]
        part_hashes: Vec<u8>,
    },
    /// Check an opaque replica's extent without retrieving ciphertext.
    ReplicaProbe {
        /// Attachment-scoped bearer handle derived by its endpoints.
        handle: [u8; 32],
        /// Expected encrypted byte count, including all AEAD tags.
        ciphertext_bytes: u64,
    },
    /// Check whether a relay has a live forwarding link to this exact next hop.
    RelayForwardCheck {
        /// Proposed downstream relay endpoint and hop key.
        next_hop: RouteHop,
        /// Allow one bounded wait for this route to become available.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        wait: bool,
    },
    /// A direct, independently authorized router operation.
    RouterControl {
        /// Private request body.
        request: RouterRequest,
    },
}

impl AppCall {
    /// Returns a static non-sensitive label for the RPC call kind.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::DhtRegister { .. } => "DhtRegister",
            Self::DhtPut { .. } => "DhtPut",
            Self::DhtGet { .. } => "DhtGet",
            Self::DhtGetSince { .. } => "DhtGetSince",
            Self::DhtWatch { .. } => "DhtWatch",
            Self::BlockPutChunk { .. } => "BlockPutChunk",
            Self::BlockGetChunk { .. } => "BlockGetChunk",
            Self::ReplicaPutChunk { .. } => "ReplicaPutChunk",
            Self::ReplicaStageChunk { .. } => "ReplicaStageChunk",
            Self::ReplicaGetChunk { .. } => "ReplicaGetChunk",
            Self::ReplicaProbe { .. } => "ReplicaProbe",
            Self::RouteDescriptorFetch { .. } => "RouteDescriptorFetch",
            Self::RelayForwardCheck { .. } => "RelayForwardCheck",
            Self::RouterControl { .. } => "RouterControl",
            Self::Ping { .. } => "Ping",
        }
    }
}

impl fmt::Debug for AppCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppCall")
            .field("kind", &self.kind_name())
            .field("params", &"[REDACTED]")
            .finish()
    }
}

/// Correlated response payloads returned inside `OverlayPacket::Reply`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppReply {
    /// Response to [`AppCall::DhtRegister`].
    DhtRegistered {
        /// Derived or confirmed `OpaqueRecordId`.
        record_id: [u8; 32],
        /// Optional rejection reason if registration failed.
        error: Option<String>,
    },
    /// Response to [`AppCall::DhtPut`].
    DhtPutAck {
        /// Whether the subkey write was accepted.
        accepted: bool,
        /// Optional rejection error (e.g. rollback rejected).
        error: Option<String>,
    },
    /// Response to [`AppCall::DhtGet`].
    DhtGetResult {
        /// Queried `OpaqueRecordId`.
        record_id: [u8; 32],
        /// Queried subkey index.
        subkey: u16,
        /// Serialized `SignedSubkey` CBOR if present.
        #[serde(with = "crate::byte_serde::option")]
        signed_subkey_cbor: Option<Vec<u8>>,
        /// Optional serialized `(owner_pk, DhtSchema)` descriptor CBOR.
        #[serde(with = "crate::byte_serde::option")]
        descriptor_cbor: Option<Vec<u8>>,
    },
    /// Response to [`AppCall::DhtGetSince`].
    DhtGetSinceResult {
        /// Queried `OpaqueRecordId`.
        record_id: [u8; 32],
        /// Matching serialized `SignedSubkey` CBOR entries.
        #[serde(with = "crate::byte_serde::vec_of_bytes")]
        entries_cbor: Vec<Vec<u8>>,
    },
    /// Response to [`AppCall::DhtWatch`].
    DhtWatchAck {
        /// Whether watch subscription succeeded.
        subscribed: bool,
    },
    /// Response to [`AppCall::BlockPutChunk`].
    BlockPutChunkAck {
        /// Stored chunk `BlobCid`.
        blob_cid: [u8; 32],
        /// Stored chunk index.
        chunk_index: u32,
        /// Whether storage succeeded within quota.
        stored: bool,
        /// Optional quota or size rejection message.
        error: Option<String>,
    },
    /// Response to [`AppCall::BlockGetChunk`].
    BlockGetChunkResult {
        /// Queried `BlobCid`.
        blob_cid: [u8; 32],
        /// Queried chunk index.
        chunk_index: u32,
        /// Opaque encrypted chunk bytes if found.
        #[serde(with = "crate::byte_serde::option")]
        data: Option<Vec<u8>>,
    },
    /// Response to [`AppCall::ReplicaPutChunk`].
    ReplicaPutChunkAck {
        /// Whether the encrypted chunk was retained within quota.
        stored: bool,
    },
    /// Response to [`AppCall::ReplicaGetChunk`].
    ReplicaGetChunkResult {
        /// Requested zero-based chunk index.
        chunk_index: u32,
        /// Opaque encrypted bytes if the hosting relay found the replica.
        #[serde(with = "crate::byte_serde::option")]
        data: Option<Vec<u8>>,
    },
    /// Response to [`AppCall::RouteDescriptorFetch`].
    RouteDescriptorResult {
        /// Queried target identifier.
        target_id: [u8; 32],
        /// Encrypted route descriptor bytes if available.
        #[serde(with = "crate::byte_serde::option")]
        route_blob: Option<Vec<u8>>,
    },
    /// Response to [`AppCall::Ping`].
    Pong {
        /// Echoed ping nonce.
        nonce: u64,
        /// Responder's blind relay capability flag.
        relay_capable: bool,
    },
    /// Generic application or handler error reply.
    Error {
        /// Non-sensitive error summary.
        message: String,
    },
    /// Acknowledges a staged chunk or completion of the entire replica.
    ReplicaStageChunkAck {
        /// The chunk was accepted or an identical upload retry was recognized.
        accepted: bool,
        /// Older relays omit the reason. No identifiers or usage figures are included.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refusal: Option<ReplicaStageRefusal>,
        /// A generic refusal occurred because the host paused new uploads.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        uploads_paused: bool,
        /// The stated expiry of a committed copy. Pending uploads have no deadline yet.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
        /// For a verified upload, false means staged and true means committed.
        /// Legacy replies and retries of an already stored copy omit this field.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verified_complete: Option<bool>,
    },
    /// Response to [`AppCall::ReplicaProbe`].
    ReplicaProbeResult {
        /// State reported by this relay for the requested extent.
        availability: ReplicaAvailability,
        /// Optional scheduling hint for a partial copy. Bit `i % 8` in byte
        /// `i / 8` indicates an indexed part. An empty map provides no hint.
        #[serde(
            default,
            with = "crate::byte_serde",
            skip_serializing_if = "Vec::is_empty"
        )]
        present: Vec<u8>,
        /// Advisory Unix time in milliseconds for a complete, timed copy.
        /// An omitted deadline does not promise permanent retention.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at_ms: Option<u64>,
        /// The router is winding down and this complete copy may be
        /// withdrawn early. Absence makes no promise about retention.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        draining: bool,
    },
    /// Result of checking a relay forwarding link.
    RelayForwardStatus {
        /// The relay has an active, authenticated connection to the requested hop.
        available: bool,
        /// A legacy relay only returns the availability bit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<ForwardingStatus>,
    },
    /// Same-stream reply to a direct router control request.
    RouterControl {
        /// Private response body.
        response: RouterResponse,
    },
}

impl AppReply {
    /// Returns a static non-sensitive label for the RPC reply kind.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::DhtRegistered { .. } => "DhtRegistered",
            Self::DhtPutAck { .. } => "DhtPutAck",
            Self::DhtGetResult { .. } => "DhtGetResult",
            Self::DhtGetSinceResult { .. } => "DhtGetSinceResult",
            Self::DhtWatchAck { .. } => "DhtWatchAck",
            Self::BlockPutChunkAck { .. } => "BlockPutChunkAck",
            Self::BlockGetChunkResult { .. } => "BlockGetChunkResult",
            Self::ReplicaPutChunkAck { .. } => "ReplicaPutChunkAck",
            Self::ReplicaStageChunkAck { .. } => "ReplicaStageChunkAck",
            Self::ReplicaGetChunkResult { .. } => "ReplicaGetChunkResult",
            Self::ReplicaProbeResult { .. } => "ReplicaProbeResult",
            Self::RouteDescriptorResult { .. } => "RouteDescriptorResult",
            Self::RelayForwardStatus { .. } => "RelayForwardStatus",
            Self::RouterControl { .. } => "RouterControl",
            Self::Pong { .. } => "Pong",
            Self::Error { .. } => "Error",
        }
    }
}

impl fmt::Debug for AppReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppReply")
            .field("kind", &self.kind_name())
            .field("body", &"[REDACTED]")
            .finish()
    }
}

/// Sealed return routing path attached to an `AppCall` (or optional return hint on `AppMessage`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplyRoute {
    /// Reply inline on the active bidirectional TCP/QUIC stream sealed to `reply_pk`.
    StreamEphemeral {
        /// One-shot ephemeral `X25519` public key generated by the caller for this RPC.
        reply_pk: [u8; 32],
    },
    /// Send a 1-hop `SealedEnvelope` directly to the caller's `RouteHop`.
    Direct(RouteHop),
    /// Route a multi-hop concentric onion `SealedEnvelope` back through the caller's `PrivateRoute`.
    Private(PrivateRoute),
}

impl fmt::Debug for ReplyRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self {
            Self::StreamEphemeral { .. } => "StreamEphemeral",
            Self::Direct(_) => "Direct",
            Self::Private(_) => "Private",
        };
        f.debug_struct("ReplyRoute")
            .field("mode", &mode)
            .field("target", &"[REDACTED]")
            .finish()
    }
}

/// Top-level application frame carried inside the terminal `DeliverLocal` layer of an onion route.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverlayPacket {
    /// Sealed check for an existing, approved onward router session.
    TransitCheck {
        /// Expected public key of the next router.
        next_key: [u8; 32],
        /// Single-use identifier for the reply on this stream.
        ticket: [u8; 16],
        /// Random value to return only when both links are authorized.
        confirmation: [u8; 32],
    },
    /// A one-use mailbox reply, carried only over the submitting stream.
    StorageResult {
        /// Opaque correlation identifier, fresh on each send.
        ticket: [u8; 16],
        /// The sender's one-time value after a disk write, random padding otherwise.
        confirmation: [u8; 32],
    },
    /// Unidirectional `AppMessage` push.
    Message {
        /// Optional sealed return route.
        return_route: Option<ReplyRoute>,
        /// Inner application push frame.
        message: AppMessage,
    },
    /// Correlated `AppCall` RPC request.
    Call {
        /// Random 64-bit correlation identifier.
        call_id: u64,
        /// Sealed return path for delivering `OverlayPacket::Reply`.
        reply_to: Option<ReplyRoute>,
        /// RPC request payload.
        request: AppCall,
    },
    /// Correlated `AppReply` RPC response.
    Reply {
        /// Echoed 64-bit correlation identifier from `OverlayPacket::Call`.
        call_id: u64,
        /// RPC response payload.
        response: AppReply,
    },
    /// Bounded multi-hop envelope fragment used only when concentric multi-hop headers
    /// plus a maximum-sized chunk exceed `ENVELOPE_BUCKETS`'s 128 KiB ceiling.
    Fragment {
        /// Random 16-byte transfer identifier.
        transfer_id: [u8; 16],
        /// Zero-based fragment index.
        fragment_index: u16,
        /// Total fragment count (`2..=MAX_PACKET_FRAGMENTS`).
        total_fragments: u16,
        /// Serialized `OverlayPacket` slice.
        #[serde(with = "crate::byte_serde")]
        chunk: Vec<u8>,
    },
}

impl OverlayPacket {
    /// Generates a fresh random 64-bit `call_id` from OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`crate::OverlayError::Csprng`] if random generation fails.
    pub fn random_call_id() -> Result<u64> {
        let mut bytes = [0u8; 8];
        fill_random(&mut bytes)?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// Encodes this `OverlayPacket` as canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::OverlayError::Serialization`] if CBOR encoding fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_cbor(self)
    }

    /// Decodes an `OverlayPacket` from CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::OverlayError::Serialization`] if CBOR decoding fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        decode_cbor(bytes)
    }
}

impl fmt::Debug for OverlayPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::TransitCheck { .. } => "TransitCheck",
            Self::StorageResult { .. } => "StorageResult",
            Self::Message { .. } => "Message",
            Self::Call { .. } => "Call",
            Self::Reply { .. } => "Reply",
            Self::Fragment { .. } => "Fragment",
        };
        f.debug_struct("OverlayPacket")
            .field("kind", &kind)
            .field("contents", &"[REDACTED]")
            .finish()
    }
}
