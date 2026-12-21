//! Typed persistence records and state enums for `VaultDb`.
//!
//! All records carrying secret keys, ratchet states, capabilities, or private route
//! material zeroize sensitive buffers on drop and redact them in [`fmt::Debug`].

use crate::error::{Result, VaultError};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Persisted local pseudonymous endpoint account record (`local_account` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LocalAccountRecord {
    /// Self-certifying `"WBG0:<b64url>"` account identifier.
    #[zeroize(skip)]
    pub account_id: String,
    /// User-chosen local display alias (petname).
    #[zeroize(skip)]
    pub alias: String,
    /// Serialized identity seed or keypair bundle (secret material).
    pub identity_seed_or_keys_blob: Vec<u8>,
    /// Serialized inbound route secret material.
    pub route_secret_blob: Vec<u8>,
    /// Monotonic sequence/nonce baseline floor (`+= 10_000` across backup restores).
    #[zeroize(skip)]
    pub local_seq_floor: u64,
    /// Creation timestamp in Unix epoch milliseconds.
    #[zeroize(skip)]
    pub created_at_ms: u64,
}

impl fmt::Debug for LocalAccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAccountRecord")
            .field("account_id", &self.account_id)
            .field("alias", &self.alias)
            .field("identity_seed_or_keys_blob", &"[REDACTED]")
            .field("route_secret_blob", &"[REDACTED]")
            .field("local_seq_floor", &self.local_seq_floor)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Discriminator for X3DH prekey records stored in `prekeys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreKeyKind {
    /// Medium-term `Ed25519`-signed `X25519` prekey (`"signed"`).
    Signed,
    /// Single-use `X25519` prekey consumed atomically on X3DH respond (`"one_time"`).
    OneTime,
}

impl PreKeyKind {
    /// Canonical SQL / wire string representation (`"signed"` or `"one_time"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::OneTime => "one_time",
        }
    }
}

impl fmt::Display for PreKeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PreKeyKind {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "signed" => Ok(Self::Signed),
            "one_time" => Ok(Self::OneTime),
            other => Err(VaultError::InvalidInput(format!(
                "unknown PreKeyKind: {other}"
            ))),
        }
    }
}

/// Persisted X3DH prekey record (`prekeys` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PreKeyRecord {
    /// Numeric prekey identifier within its [`PreKeyKind`] namespace.
    #[zeroize(skip)]
    pub prekey_id: u32,
    /// Signed vs one-time prekey kind.
    #[zeroize(skip)]
    pub kind: PreKeyKind,
    /// Raw `X25519` secret key bytes.
    pub secret_bytes: Vec<u8>,
    /// Raw `X25519` public key bytes.
    #[zeroize(skip)]
    pub public_bytes: Vec<u8>,
    /// `Ed25519` signature bytes (64 bytes for `Signed`, empty for `OneTime`).
    #[zeroize(skip)]
    pub sig_bytes: Vec<u8>,
    /// Whether this prekey has already been consumed.
    #[zeroize(skip)]
    pub consumed: bool,
}

impl fmt::Debug for PreKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreKeyRecord")
            .field("prekey_id", &self.prekey_id)
            .field("kind", &self.kind)
            .field("secret_bytes", &"[REDACTED]")
            .field("public_bytes_len", &self.public_bytes.len())
            .field("sig_bytes_len", &self.sig_bytes.len())
            .field("consumed", &self.consumed)
            .finish()
    }
}

/// Persisted peer contact record (`contacts` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ContactRecord {
    /// Peer `AccountId` (`"WBG0:<b64url>"`).
    #[zeroize(skip)]
    pub contact_id: String,
    /// Local petname alias assigned to this contact.
    #[zeroize(skip)]
    pub alias: String,
    /// Verified self-certifying `IdentityDescriptor` CBOR bytes.
    #[zeroize(skip)]
    pub descriptor_cbor: Vec<u8>,
    /// Canonical 60-digit out-of-band safety code (`"12345-67890-..."`).
    #[zeroize(skip)]
    pub safety_code: String,
    /// Whether the user has verified `safety_code` out-of-band.
    #[zeroize(skip)]
    pub verified: bool,
    /// Latest compiled inbound `PrivateRoute` blob for reaching this contact.
    pub route_blob: Vec<u8>,
    /// Optional serialized DHT `RecordCapability` for contact mailbox/presence updates.
    pub dht_record_cap_opt: Option<Vec<u8>>,
    /// Last modification timestamp in Unix epoch milliseconds.
    #[zeroize(skip)]
    pub updated_at_ms: u64,
}

impl fmt::Debug for ContactRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactRecord")
            .field("contact_id", &self.contact_id)
            .field("alias", &self.alias)
            .field("descriptor_cbor_len", &self.descriptor_cbor.len())
            .field("verified", &self.verified)
            .field("route_blob", &"[REDACTED]")
            .field(
                "dht_record_cap_opt",
                &self.dht_record_cap_opt.as_ref().map(|_| "[REDACTED]"),
            )
            .field("updated_at_ms", &self.updated_at_ms)
            .finish_non_exhaustive()
    }
}

/// Persisted 1:1 Double Ratchet session record (`dm_sessions` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DmSessionRecord {
    /// Peer contact account identifier.
    #[zeroize(skip)]
    pub contact_id: String,
    /// Serialized `DoubleRatchetSession` state bytes (contains chain & skipped keys).
    pub ratchet_state_bytes: Vec<u8>,
    /// Last ratchet state persistence timestamp in Unix epoch milliseconds.
    #[zeroize(skip)]
    pub updated_at_ms: u64,
}

impl fmt::Debug for DmSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DmSessionRecord")
            .field("contact_id", &self.contact_id)
            .field("ratchet_state_bytes", &"[REDACTED]")
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Persisted serverless Space record (`spaces` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SpaceRecord {
    /// Unique Space identifier.
    #[zeroize(skip)]
    pub space_id: String,
    /// Human-readable Space name.
    #[zeroize(skip)]
    pub name: String,
    /// Creator/owner `AccountId`.
    #[zeroize(skip)]
    pub owner_id: String,
    /// Current cryptographic membership epoch (`0, 1, 2, ...`).
    #[zeroize(skip)]
    pub epoch: u64,
    /// Current 32-byte `SpaceEpochKey` material for this epoch.
    pub epoch_key_bytes: Vec<u8>,
    /// Serialized DHT `RecordCapability` for the Space manifest record.
    pub dht_cap: Vec<u8>,
    /// JSON array of active authorized member `AccountId` strings.
    #[zeroize(skip)]
    pub member_ids_json: String,
    /// JSON array of revoked former member `AccountId` strings.
    #[zeroize(skip)]
    pub revoked_ids_json: String,
    /// Space creation timestamp in Unix epoch milliseconds.
    #[zeroize(skip)]
    pub created_at_ms: u64,
    /// Immutable owner terms for an active Space. Legacy Spaces have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub house_rules_v1: Option<String>,
}

impl SpaceRecord {
    pub(crate) fn valid_house_rules(&self) -> bool {
        self.house_rules_v1
            .as_deref()
            .is_none_or(|text| text.len() <= 2048 && !text.trim().is_empty())
    }

    /// Parses `member_ids_json` into a typed `Vec<String>`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Json`] if `member_ids_json` is not a valid JSON string array.
    pub fn member_ids(&self) -> Result<Vec<String>> {
        Ok(serde_json::from_str(&self.member_ids_json)?)
    }

    /// Parses `revoked_ids_json` into a typed `Vec<String>`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Json`] if `revoked_ids_json` is not a valid JSON string array.
    pub fn revoked_ids(&self) -> Result<Vec<String>> {
        Ok(serde_json::from_str(&self.revoked_ids_json)?)
    }
}

impl fmt::Debug for SpaceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceRecord")
            .field("space_id", &self.space_id)
            .field("name", &self.name)
            .field("owner_id", &self.owner_id)
            .field("epoch", &self.epoch)
            .field("epoch_key_bytes", &"[REDACTED]")
            .field("dht_cap", &"[REDACTED]")
            .field("house_rules_v1", &"[REDACTED]")
            .field("created_at_ms", &self.created_at_ms)
            .finish_non_exhaustive()
    }
}

/// Channel modality discriminator (`"text" | "media" | "voice"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    /// Text & threads channel (`"text"`).
    Text,
    /// Rich encrypted media gallery channel (`"media"`).
    Media,
    /// Encrypted real-time voice / screen-share room (`"voice"`).
    Voice,
}

impl ChannelKind {
    /// Canonical string representation (`"text"`, `"media"`, or `"voice"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Media => "media",
            Self::Voice => "voice",
        }
    }
}

impl fmt::Display for ChannelKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ChannelKind {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "text" => Ok(Self::Text),
            "media" => Ok(Self::Media),
            "voice" => Ok(Self::Voice),
            other => Err(VaultError::InvalidInput(format!(
                "unknown ChannelKind: {other}"
            ))),
        }
    }
}

/// Persisted Channel record within a Space (`channels` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRecord {
    /// Unique channel identifier.
    pub channel_id: String,
    /// Parent Space identifier.
    pub space_id: String,
    /// Channel display name (e.g. `"general"`).
    pub name: String,
    /// Channel kind (`"text" | "media" | "voice"`).
    pub kind: ChannelKind,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
}

/// Persisted `SenderKey` state for `(space_id, channel_id, epoch, author_id)` (`sender_keys` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SenderKeyRecord {
    /// Space identifier.
    #[zeroize(skip)]
    pub space_id: String,
    /// Channel identifier.
    #[zeroize(skip)]
    pub channel_id: String,
    /// Space membership epoch.
    #[zeroize(skip)]
    pub epoch: u64,
    /// Sender `AccountId`.
    #[zeroize(skip)]
    pub author_id: String,
    /// Serialized `SenderKeyState` or `SenderKeyRecipientState` bytes.
    pub state_bytes: Vec<u8>,
    /// Last update timestamp in Unix epoch milliseconds.
    #[zeroize(skip)]
    pub updated_at_ms: u64,
}

impl fmt::Debug for SenderKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyRecord")
            .field("space_id", &self.space_id)
            .field("channel_id", &self.channel_id)
            .field("epoch", &self.epoch)
            .field("author_id", &self.author_id)
            .field("state_bytes", &"[REDACTED]")
            .field("updated_at_ms", &self.updated_at_ms)
            .finish()
    }
}

/// Scope discriminator for messages (`"dm" | "channel"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageScopeKind {
    /// 1:1 Direct Message conversation (`scope_id == contact_id`).
    Dm,
    /// Space Channel conversation (`scope_id == channel_id`).
    Channel,
}

impl MessageScopeKind {
    /// Canonical string representation (`"dm"` or `"channel"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dm => "dm",
            Self::Channel => "channel",
        }
    }
}

impl fmt::Display for MessageScopeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MessageScopeKind {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "dm" => Ok(Self::Dm),
            "channel" => Ok(Self::Channel),
            other => Err(VaultError::InvalidInput(format!(
                "unknown MessageScopeKind: {other}"
            ))),
        }
    }
}

/// Honest 4-stage message delivery/read receipt state.
///
/// Carrier/relay acceptance (`AcceptedByCarrier`) is strictly distinguished from
/// authenticated recipient decryption (`DeliveredToRecipient`) and recipient read
/// confirmation (`ReadByRecipient`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    /// Staged locally in `VaultDb` / `outbox_journal`; not yet accepted by any carrier.
    QueuedLocal = 0,
    /// Opaque `SealedEnvelope` accepted by an outbound carrier/relay; recipient has NOT confirmed decryption.
    AcceptedByCarrier = 1,
    /// Recipient endpoint authenticated and decrypted the E2EE payload (`DmReceiptAck`).
    DeliveredToRecipient = 2,
    /// Recipient endpoint explicitly marked the decrypted message as read (`DmReceiptAck`).
    ReadByRecipient = 3,
}

impl ReceiptState {
    /// Canonical string representation stored in `SQLCipher` and JSON IPC.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueuedLocal => "queued_local",
            Self::AcceptedByCarrier => "accepted_by_carrier",
            Self::DeliveredToRecipient => "delivered_to_recipient",
            Self::ReadByRecipient => "read_by_recipient",
        }
    }

    /// Monotonic ordinal rank (`0..=3`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Returns `true` iff a recipient endpoint has cryptographically confirmed decryption.
    ///
    /// Strictly `false` for `QueuedLocal` and `AcceptedByCarrier`.
    #[must_use]
    pub const fn is_recipient_confirmed(self) -> bool {
        matches!(self, Self::DeliveredToRecipient | Self::ReadByRecipient)
    }

    /// Returns `true` iff `next` is a valid non-regressing state transition from `self`.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        (next as u8) >= (self as u8)
    }
}

impl fmt::Display for ReceiptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReceiptState {
    type Err = VaultError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "queued_local" => Ok(Self::QueuedLocal),
            "accepted_by_carrier" => Ok(Self::AcceptedByCarrier),
            "delivered_to_recipient" => Ok(Self::DeliveredToRecipient),
            "read_by_recipient" => Ok(Self::ReadByRecipient),
            other => Err(VaultError::InvalidInput(format!(
                "unknown ReceiptState: {other}"
            ))),
        }
    }
}

/// A short search result from a saved direct message.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct DmSearchMatch {
    /// Stable message identifier for jumping to the result.
    pub message_id: String,
    /// Conversation to open for this message.
    pub contact_id: String,
    /// Account that sent the message.
    pub sender_id: String,
    /// Sender's display alias at the time of writing.
    pub sender_alias: String,
    /// Bounded body preview.
    pub excerpt: String,
    /// Creation time in Unix epoch milliseconds.
    pub created_at_ms: u64,
}

/// An exclusive timestamp and message-ID boundary for paging through saved history.
pub struct DmSearchCursor {
    /// Creation time in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// Stable message sort key for messages with the same timestamp.
    pub message_id: String,
}

/// Delivery metadata for an outgoing DM awaiting a recipient receipt.
#[derive(Serialize)]
pub struct PendingDm {
    /// Message to pass to the owner retry command.
    pub message_id: String,
    /// Intended recipient contact.
    pub contact_id: String,
    /// Current sender-side receipt state.
    pub receipt_state: ReceiptState,
    /// Local creation time in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// The metadata of the saved retry packet, when one exists.
    pub retry: Option<PendingDmRetry>,
}

/// Scheduling metadata from the outbox.
#[derive(Serialize)]
pub struct PendingDmRetry {
    /// Number of recorded attempts.
    pub attempts: u32,
    /// Earliest scheduled retry time in Unix epoch milliseconds.
    pub next_retry_ms: u64,
}

/// A consented offline save. Its staging key stays inside the vault and worker.
#[derive(Clone)]
pub struct OfflineSaveJob {
    /// Local identifier that is never reused after cancellation.
    pub id: i64,
    /// Message carrying the authorized attachment.
    pub message_id: String,
    /// Zero-based position in the message's attachment list.
    pub attachment_index: usize,
    /// Stable identifier used to deduplicate requests for this attachment.
    pub attachment_handle: [u8; 32],
    /// Private identifier for this job's unfinished ciphertext.
    pub stage_key: [u8; 32],
    /// Number of bytes saved so far.
    pub saved_bytes: u64,
    /// Most recent worker state.
    pub status: String,
    /// Earliest retry time in Unix milliseconds, or zero for immediate work.
    pub next_attempt_ms: u64,
}

/// Owner-approved background maintenance for one relay copy of a saved attachment.
#[derive(Serialize)]
pub struct RelayRepairJob {
    /// Local identifier used to cancel this schedule.
    pub id: i64,
    /// Message carrying the authorized attachment.
    pub message_id: String,
    /// Zero-based position in the message's attachment list.
    pub attachment_index: usize,
    /// Exact connected relay address and key.
    pub relay_spec: String,
    /// Private binding to the original attachment capability.
    #[serde(skip)]
    pub attachment_handle: Vec<u8>,
    /// Earliest time for the next check, in Unix epoch milliseconds.
    pub next_check_ms: u64,
    /// Last locally observed check or repair outcome.
    pub last_result: String,
    /// Last reported deadline for a complete copy, in Unix milliseconds.
    /// A deadline is neither a retention guarantee nor evidence of loss.
    pub expires_at_ms: Option<u64>,
    /// Exact replacement pin for a confirmed withdrawal, if approved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standby_relay: Option<String>,
    /// Kept after withdrawal so a cancelled approval cannot be replayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standby_revision: Option<i64>,
    /// Last result of trying that specific standby.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standby_result: Option<String>,
}

/// A short search result in a selected saved conversation.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct SavedMessageMatch {
    /// Stable message identifier for jumping to the result.
    pub message_id: String,
    /// Original thread for a matching reply.
    pub thread_root_id: Option<String>,
    /// Account that sent the message.
    pub sender_id: String,
    /// Sender's display alias at the time of writing.
    pub sender_alias: String,
    /// Bounded body preview.
    pub excerpt: String,
    /// Creation time in Unix epoch milliseconds.
    pub created_at_ms: u64,
}

/// A saved message match with the channel needed to open it from Space search.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct SpaceSearchMatch {
    /// Channel containing the matching message.
    pub channel_id: String,
    /// Message and thread details.
    #[serde(flatten)]
    pub message: SavedMessageMatch,
}

/// A bounded set of matching saved messages.
pub struct SavedMessageSearchPage<Match> {
    /// Matches in descending timestamp and message-ID order.
    pub matches: Vec<Match>,
    /// The next boundary, present only if there is another match.
    pub next: Option<DmSearchCursor>,
}

/// A bounded set of matching saved direct messages.
pub type DmSearchPage = SavedMessageSearchPage<DmSearchMatch>;

/// Persisted decrypted message record (`messages` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MessageRecord {
    /// Globally unique message identifier.
    #[zeroize(skip)]
    pub message_id: String,
    /// Conversation kind (`"dm"` or `"channel"`).
    #[zeroize(skip)]
    pub scope_kind: MessageScopeKind,
    /// `contact_id` for DMs or `channel_id` for Channels.
    #[zeroize(skip)]
    pub scope_id: String,
    /// Optional root message ID when part of a thread.
    #[zeroize(skip)]
    pub thread_root_id: Option<String>,
    /// Optional parent message ID being replied to.
    #[zeroize(skip)]
    pub reply_to_id: Option<String>,
    /// Author `AccountId`.
    #[zeroize(skip)]
    pub sender_id: String,
    /// Author display alias at message send time.
    #[zeroize(skip)]
    pub sender_alias: String,
    /// Decrypted plaintext body (redacted to `""` when tombstoned).
    pub body: String,
    /// JSON array of `AttachmentRef` capabilities (redacted to `"[]"` when tombstoned).
    pub attachments_json: String,
    /// JSON object of sender-unfurled link embed metadata (redacted to `""` when tombstoned).
    pub embed_json: String,
    /// Honest 4-stage receipt progression.
    #[zeroize(skip)]
    pub receipt_state: ReceiptState,
    /// `true` once redacted by a tombstone.
    #[zeroize(skip)]
    pub deleted: bool,
    /// Optional timestamp (Unix epoch milliseconds) of the latest verified author edit.
    #[serde(default)]
    #[zeroize(skip)]
    pub edited_at_ms: Option<u64>,
    /// Creation timestamp in Unix epoch milliseconds.
    #[zeroize(skip)]
    pub created_at_ms: u64,
}

impl fmt::Debug for MessageRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageRecord")
            .field("message_id", &self.message_id)
            .field("scope_kind", &self.scope_kind)
            .field("scope_id", &self.scope_id)
            .field("thread_root_id", &self.thread_root_id)
            .field("reply_to_id", &self.reply_to_id)
            .field("sender_id", &self.sender_id)
            .field("body", &"[REDACTED]")
            .field("attachments_json", &"[REDACTED]")
            .field("receipt_state", &self.receipt_state)
            .field("deleted", &self.deleted)
            .field("edited_at_ms", &self.edited_at_ms)
            .field("created_at_ms", &self.created_at_ms)
            .finish_non_exhaustive()
    }
}

/// Aggregated per-emoji reaction count and reactor list for a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionSummary {
    /// Emoji glyph or shortcode.
    pub emoji: String,
    /// Number of distinct senders who reacted with `emoji`.
    pub count: usize,
    /// Deterministic sorted list of reacting `sender_id`s.
    pub sender_ids: Vec<String>,
}

/// Persisted message deletion tombstone (`tombstones` table).
///
/// Tombstones redact message plaintext/attachments/embeds and permanently block
/// resurrection if an out-of-order sync replays the deleted message later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    /// Deleted message identifier.
    pub message_id: String,
    /// `AccountId` of the actor who issued the deletion tombstone.
    pub deleted_by: String,
    /// Deletion timestamp in Unix epoch milliseconds.
    pub deleted_at_ms: u64,
}

/// Retryable outbound sealed-packet journal entry (`outbox_journal` table).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    /// Unique outbox journal entry identifier.
    pub entry_id: String,
    /// Logical destination (`contact_id`, `space_id`, or relay target).
    pub target_id: String,
    /// Opaque serialized outbound packet / `SealedEnvelope` bytes.
    pub packet_bytes: Vec<u8>,
    /// Number of transmission attempts already performed.
    pub attempts: u32,
    /// Earliest Unix timestamp (ms) at which the next retry is eligible.
    pub next_retry_ms: u64,
    /// Journal insertion timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
}

impl fmt::Debug for OutboxEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboxEntry")
            .field("entry_id", &self.entry_id)
            .field("target_id", &self.target_id)
            .field("packet_bytes_len", &self.packet_bytes.len())
            .field("attempts", &self.attempts)
            .field("next_retry_ms", &self.next_retry_ms)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Cached DHT record descriptor (`dht_records` table) for daemon restart survival.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhtRecordHeader {
    /// Lowercase 64-character hex encoding of `OpaqueRecordId([u8; 32])`.
    pub record_id_hex: String,
    /// 32-byte `Ed25519` owner public key.
    pub owner_pk: [u8; 32],
    /// Canonical CBOR-serialized `DhtSchema`.
    pub schema_cbor: Vec<u8>,
}

/// Cached signed DHT subkey entry (`dht_subkeys` table) for daemon restart survival.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhtSubkeyEntry {
    /// Lowercase 64-character hex encoding of `OpaqueRecordId([u8; 32])`.
    pub record_id_hex: String,
    /// Subkey slot index (`0..subkey_count`).
    pub subkey: u16,
    /// Strictly monotonic sequence number (`seq`).
    pub seq: u64,
    /// Canonical CBOR-serialized `SignedSubkey`.
    pub signed_subkey_cbor: Vec<u8>,
}
