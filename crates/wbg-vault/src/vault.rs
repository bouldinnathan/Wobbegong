//! Headless `SQLCipher` 4 endpoint vault (`VaultDb`) and typed CRUD operations.

use crate::error::{Result, VaultError};
use crate::kdf::{
    DERIVED_KEY_LEN, VAULT_SALT_LEN, derive_vault_key, format_sqlcipher_raw_key, generate_salt,
};
use crate::models::{
    ChannelKind, ChannelRecord, ContactRecord, DhtRecordHeader, DhtSubkeyEntry, DmSearchCursor,
    DmSearchMatch, DmSearchPage, DmSessionRecord, LocalAccountRecord, MessageRecord,
    MessageScopeKind, OfflineSaveJob, OutboxEntry, PendingDm, PendingDmRetry, PreKeyKind,
    PreKeyRecord, ReactionSummary, ReceiptState, RelayRepairJob, SavedMessageMatch,
    SavedMessageSearchPage, SenderKeyRecord, SpaceRecord, SpaceSearchMatch, TombstoneRecord,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[path = "request_limits.rs"]
mod request_limits;

#[path = "local_device.rs"]
mod local_device;

#[path = "device_link.rs"]
pub mod device_link;

/// Default filename for the `SQLCipher` 4 database inside a vault directory.
pub const VAULT_DB_FILENAME: &str = "vault.db";

/// Default filename for the 16-byte `Argon2id` salt inside a vault directory.
pub const VAULT_SALT_FILENAME: &str = "vault.salt";

/// Recognized by Linux offline verification only. Its presence prevents live use.
pub const SNAPSHOT_SALT_FILENAME: &str = "snapshot.salt";

/// Maximum saved Discord channels in one vault.
pub const DISCORD_ARCHIVE_CHANNEL_LIMIT: i64 = 32;
/// Maximum combined serialized payload bytes for saved Discord channels.
pub const DISCORD_ARCHIVE_STORAGE_LIMIT: i64 = 64 * 1024 * 1024;

const SETUP_SALT_FILENAME: &str = ".vault-setup-salt";
const VAULT_PAGE_BYTES: u32 = 4096;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
// Earlier clients counted from 1 in RAM. Keep persisted call sequences well
// above those counters and within the browser's exact integer range.
const FIRST_DURABLE_CALL_SEQ: u64 = 1 << 48;
const MAX_CALL_SEQ: u64 = (1 << 53) - 1;
const MAX_RELAY_STORAGE_GROUP_ENTRIES: usize = 128;
const PENDING_DM_EDIT_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const CALL_SEQ_RESERVATION: u64 = 256;

/// What the vault files look like before authenticating them with a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultFiles {
    /// Account setup can start or resume before the database is published.
    Missing,
    /// Both files have the expected basic format.
    Found,
    /// One or both vault files are incomplete, unreadable, linked, or plaintext.
    Invalid,
}

/// One attachment reference from a retained message, in local insertion order.
pub struct AttachmentInventoryRow {
    /// Local SQLite row identifier used for paging.
    pub row_id: i64,
    /// Position of the attachment within its message.
    pub index: u32,
    /// Message identifier.
    pub message_id: String,
    /// Conversation kind.
    pub scope_kind: MessageScopeKind,
    /// Conversation identifier.
    pub scope_id: String,
    /// Encoded ciphertext digest, excluding the media key.
    pub blob_cid: String,
    /// Filename display label.
    pub filename: String,
    /// Declared content type.
    pub mime: String,
    /// Declared plaintext size, or a negative value for invalid metadata.
    pub plaintext_bytes: i64,
}

/// Optional filters for finding saved attachments.
pub enum AttachmentInventoryFilter<'a> {
    /// Search saved conversation attachments by filename.
    Filename {
        /// Filename substring.
        query: &'a str,
    },
    /// Search attachment names in authorized direct conversations.
    Dm {
        /// Restrict the search to this contact when provided.
        contact_id: Option<&'a str>,
        /// Local account, which may also have sent attachments in this DM.
        account_id: &'a str,
        /// Optional filename substring.
        query: Option<&'a str>,
    },
    /// Look up GIFs by filename.
    Gif {
        /// Filename substring.
        query: &'a str,
        /// Exclude this DM when searching only other conversations.
        exclude_contact_id: Option<&'a str>,
    },
    /// Look up playable video attachments in authorized DMs by filename.
    Video {
        /// Filename substring.
        query: &'a str,
        /// Exclude this DM when searching only other conversations.
        exclude_contact_id: Option<&'a str>,
        /// Local account, which may also have sent videos in these DMs.
        account_id: &'a str,
    },
    /// Look up still image attachments in authorized DMs by filename.
    Image {
        /// Filename substring.
        query: &'a str,
        /// Exclude this DM when searching only other conversations.
        exclude_contact_id: Option<&'a str>,
        /// Local account, which may also have sent images in these DMs.
        account_id: &'a str,
    },
    /// Look up attachments carrying a given Commons file page.
    Commons {
        /// Canonical file page URL.
        page_url: &'a str,
        /// Expected GIF or WebM attachment type.
        mime: &'a str,
        /// Search this DM only.
        contact_id: Option<&'a str>,
        /// Exclude this DM from the search.
        exclude_contact_id: Option<&'a str>,
    },
    /// Look up an exact Commons revision in direct messages.
    CommonsRevision {
        /// Wikimedia Commons page identifier.
        page_id: i64,
        /// Lowercase revision digest.
        revision: &'a str,
        /// Expected attachment type.
        mime: &'a str,
    },
}

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS local_account (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    account_id TEXT NOT NULL,
    alias TEXT NOT NULL,
    identity_seed_or_keys_blob BLOB NOT NULL,
    route_secret_blob BLOB NOT NULL,
    local_seq_floor INTEGER NOT NULL CHECK (local_seq_floor >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0)
);

-- A local namespace for browser preferences, independent of account credentials.
CREATE TABLE IF NOT EXISTS media_preference_scope (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    label BLOB NOT NULL CHECK (typeof(label) = 'blob' AND length(label) = 16)
);
INSERT INTO media_preference_scope (singleton, label)
SELECT 1, randomblob(16) WHERE NOT EXISTS (SELECT 1 FROM media_preference_scope);

-- One local UI policy per encrypted vault. Site grants stay in the browser.
CREATE TABLE IF NOT EXISTS device_privacy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    profile BLOB NOT NULL CHECK (typeof(profile) = 'blob' AND length(profile) BETWEEN 1 AND 1024)
);

CREATE TABLE IF NOT EXISTS linked_routers (
    router_pk BLOB PRIMARY KEY NOT NULL CHECK (length(router_pk) = 32),
    controller_pk BLOB UNIQUE NOT NULL CHECK (length(controller_pk) = 32),
    controller_seed BLOB NOT NULL CHECK (length(controller_seed) = 32),
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
    label TEXT CHECK (length(label) BETWEEN 1 AND 40)
);

CREATE TABLE IF NOT EXISTS call_sequence_reservations (
    room_key BLOB PRIMARY KEY CHECK (length(room_key) = 32),
    reserved_through INTEGER NOT NULL CHECK (reserved_through >= 0)
);

CREATE TABLE IF NOT EXISTS prekeys (
    kind TEXT NOT NULL CHECK (kind IN ('signed', 'one_time')),
    prekey_id INTEGER NOT NULL CHECK (prekey_id >= 0),
    secret_bytes BLOB NOT NULL,
    public_bytes BLOB NOT NULL,
    sig_bytes BLOB NOT NULL,
    consumed INTEGER NOT NULL CHECK (consumed IN (0, 1)),
    PRIMARY KEY (kind, prekey_id)
);

CREATE TABLE IF NOT EXISTS contacts (
    contact_id TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    descriptor_cbor BLOB NOT NULL,
    safety_code TEXT NOT NULL,
    verified INTEGER NOT NULL CHECK (verified IN (0, 1)),
    route_blob BLOB NOT NULL,
    dht_record_cap_opt BLOB,
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
);

-- Private labels are separate from the alias used by peer endpoint records.
CREATE TABLE IF NOT EXISTS contact_display_names (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64)
);

CREATE TABLE IF NOT EXISTS dm_sessions (
    contact_id TEXT PRIMARY KEY,
    ratchet_state_bytes BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0)
);

CREATE TABLE IF NOT EXISTS muted_dm_alerts (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS blocked_dm_contacts (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE
);

-- Authenticated edits can overtake offline originals. They are not messages
-- and must stay out of history, search, notification and receipt queries.
CREATE TABLE IF NOT EXISTS pending_dm_edits (
    sender_id TEXT NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    message_id TEXT NOT NULL,
    body TEXT NOT NULL,
    edited_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (sender_id, message_id)
);
DELETE FROM pending_dm_edits WHERE expires_at_ms <= unixepoch() * 1000;

CREATE TABLE IF NOT EXISTS removed_dm_contacts (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES blocked_dm_contacts(contact_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS relay_copy_goals (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    copies INTEGER NOT NULL CHECK (copies BETWEEN 1 AND 32)
);

-- Local-only history settings. A delayed browser request must still
-- match the revision the user reviewed, including across vault unlocks.
CREATE TABLE IF NOT EXISTS dm_retention_revision (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision INTEGER NOT NULL CHECK (revision >= 0)
);
INSERT OR IGNORE INTO dm_retention_revision (singleton, revision) VALUES (1, 0);
CREATE TABLE IF NOT EXISTS dm_retention (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    days INTEGER NOT NULL CHECK (days IN (1, 7, 30))
);

-- No row uses the device defaults. An empty list keeps new uploads local.
CREATE TABLE IF NOT EXISTS relay_placements (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    router_keys BLOB NOT NULL CHECK (
        typeof(router_keys) = 'blob' AND length(router_keys) <= 1024 AND length(router_keys) % 32 = 0
    )
);

-- Independent of the ordered destination list. Older placement edits must
-- never clear separation, even when switching to automatic destinations.
CREATE TABLE IF NOT EXISTS relay_separate_contacts (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE
);

-- Local hints about routers that may fail together. These grant no access.
CREATE TABLE IF NOT EXISTS relay_storage_groups (
    router_key BLOB PRIMARY KEY NOT NULL CHECK (typeof(router_key) = 'blob' AND length(router_key) = 32),
    group_number INTEGER NOT NULL CHECK (typeof(group_number) = 'integer' AND group_number BETWEEN 1 AND 32)
);

CREATE TABLE IF NOT EXISTS dm_verification_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    require_verified INTEGER NOT NULL CHECK (require_verified IN (0, 1))
);

CREATE TABLE IF NOT EXISTS public_handle_policy (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    withdrawn INTEGER NOT NULL CHECK (withdrawn IN (0, 1))
);

CREATE TABLE IF NOT EXISTS public_handle_targets (
    address TEXT NOT NULL,
    peer_spec TEXT NOT NULL,
    PRIMARY KEY (address, peer_spec)
);

CREATE TABLE IF NOT EXISTS request_limits (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    hourly INTEGER NOT NULL CHECK (hourly BETWEEN 0 AND 1000),
    daily INTEGER NOT NULL CHECK (daily BETWEEN 0 AND 1000)
);

CREATE TABLE IF NOT EXISTS blocked_request_senders (
    account_id TEXT PRIMARY KEY NOT NULL
);

CREATE TABLE IF NOT EXISTS request_counts (
    received_at_s INTEGER PRIMARY KEY,
    accepted INTEGER NOT NULL CHECK (accepted BETWEEN 1 AND 1000)
);
DELETE FROM request_counts WHERE received_at_s <= unixepoch() - 86400;

CREATE TABLE IF NOT EXISTS verified_dm_routes (
    contact_id TEXT PRIMARY KEY NOT NULL REFERENCES contacts(contact_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL CHECK (seq > 0),
    signed_announcement BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS accepted_contact_invites (
    record_id BLOB PRIMARY KEY CHECK (length(record_id) = 32),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= 0)
);

CREATE TABLE IF NOT EXISTS spaces (
    space_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    epoch_key_bytes BLOB NOT NULL,
    dht_cap BLOB NOT NULL,
    member_ids_json TEXT NOT NULL,
    revoked_ids_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    house_rules_v1 TEXT
);

-- An offer holds the original sealed invitation, never an opened Space key.
-- Absence from spaces also keeps a first offer out of history and DHT sync.
CREATE TABLE IF NOT EXISTS pending_space_offers (
    space_id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    payload BLOB NOT NULL,
    expires_at_s INTEGER NOT NULL
);
DELETE FROM pending_space_offers WHERE expires_at_s <= unixepoch();

-- A voluntary exit need not advance the owner's epoch. Remember the
-- local change so old reviews cannot restore a membership after restart.
CREATE TABLE IF NOT EXISTS space_access_revisions (
    space_id TEXT PRIMARY KEY REFERENCES spaces(space_id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0)
);

CREATE TABLE IF NOT EXISTS accepted_space_rules (
    account_id TEXT NOT NULL,
    space_id TEXT NOT NULL REFERENCES spaces(space_id),
    owner_id TEXT NOT NULL,
    rules_version INTEGER NOT NULL CHECK (rules_version > 0),
    accepted_at_ms INTEGER NOT NULL CHECK (accepted_at_ms >= 0),
    house_rules_v1_digest BLOB CHECK (length(house_rules_v1_digest) = 32),
    PRIMARY KEY (account_id, space_id, owner_id, rules_version)
);

CREATE TABLE IF NOT EXISTS channels (
    channel_id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('text', 'media', 'voice')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_channels_space ON channels(space_id, created_at_ms);

CREATE TABLE IF NOT EXISTS revoked_space_media (
    handle BLOB PRIMARY KEY NOT NULL CHECK (length(handle) = 32)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS sender_keys (
    space_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    author_id TEXT NOT NULL,
    state_bytes BLOB NOT NULL,
    updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= 0),
    PRIMARY KEY (space_id, channel_id, epoch, author_id)
);

CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    scope_kind TEXT NOT NULL CHECK (scope_kind IN ('dm', 'channel')),
    scope_id TEXT NOT NULL,
    thread_root_id TEXT,
    reply_to_id TEXT,
    sender_id TEXT NOT NULL,
    sender_alias TEXT NOT NULL,
    body TEXT NOT NULL,
    attachments_json TEXT NOT NULL,
    embed_json TEXT NOT NULL,
    receipt_state TEXT NOT NULL CHECK (
        receipt_state IN (
            'queued_local',
            'accepted_by_carrier',
            'delivered_to_recipient',
            'read_by_recipient'
        )
    ),
    deleted INTEGER NOT NULL CHECK (deleted IN (0, 1)),
    edited_at_ms INTEGER CHECK (edited_at_ms IS NULL OR edited_at_ms >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_messages_scope ON messages(scope_kind, scope_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_live_attachment_scopes ON messages(scope_kind, scope_id)
    WHERE deleted = 0 AND attachments_json NOT IN ('', '[]');
CREATE INDEX IF NOT EXISTS idx_messages_dm_history
    ON messages(scope_id, created_at_ms DESC, message_id DESC) WHERE scope_kind = 'dm';
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(scope_id, thread_root_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_messages_dm_search_time ON messages(created_at_ms DESC, message_id DESC)
    WHERE scope_kind = 'dm' AND deleted = 0 AND body <> '';
CREATE INDEX IF NOT EXISTS idx_messages_channel_search
    ON messages(scope_id, created_at_ms DESC, message_id DESC)
    WHERE scope_kind = 'channel' AND deleted = 0 AND body <> '';
CREATE INDEX IF NOT EXISTS idx_channel_posts_by_sender
    ON messages(sender_id, created_at_ms, message_id)
    WHERE scope_kind = 'channel' AND deleted = 0 AND body <> '';
-- A sender ID in a synchronized snapshot cannot establish local origin.
-- Existing messages deliberately receive no marker during migration.
CREATE TABLE IF NOT EXISTS local_channel_posts (
    message_id TEXT PRIMARY KEY NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE
) WITHOUT ROWID;
-- Original authorship evidence is independent of local origin and edits.
-- Never copy the original body, attachment references or digest here.
CREATE TABLE IF NOT EXISTS channel_post_proofs (
    message_id TEXT PRIMARY KEY NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
    proof BLOB NOT NULL CHECK (length(proof) BETWEEN 1 AND 16384)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_channel_post_proofs_channel ON channel_post_proofs(channel_id);
CREATE TRIGGER IF NOT EXISTS invalidate_moved_channel_post_proofs
AFTER UPDATE OF space_id ON channels WHEN NEW.space_id IS NOT OLD.space_id
BEGIN
    DELETE FROM channel_post_proofs WHERE channel_id = OLD.channel_id;
END;
-- Only the current edit can have evidence. Removing the channel must also
-- remove it even on paths that do not delete the message row itself.
CREATE TABLE IF NOT EXISTS channel_edit_proofs (
    message_id TEXT PRIMARY KEY NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    channel_id TEXT NOT NULL REFERENCES channels(channel_id) ON DELETE CASCADE,
    proof BLOB NOT NULL CHECK (length(proof) BETWEEN 1 AND 16384)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_channel_edit_proofs_channel ON channel_edit_proofs(channel_id);
CREATE TRIGGER IF NOT EXISTS invalidate_moved_channel_proofs
AFTER UPDATE OF space_id ON channels WHEN NEW.space_id IS NOT OLD.space_id
BEGIN
    DELETE FROM channel_edit_proofs WHERE channel_id = OLD.channel_id;
END;
CREATE INDEX IF NOT EXISTS idx_messages_pending_dm
    ON messages(sender_id, created_at_ms DESC, message_id DESC)
    WHERE scope_kind = 'dm' AND deleted = 0 AND receipt_state IN ('queued_local', 'accepted_by_carrier');
CREATE INDEX IF NOT EXISTS idx_messages_confirmed_outbound_dm
    ON messages(sender_id, receipt_state, message_id)
    WHERE scope_kind = 'dm' AND deleted = 0 AND sender_id <> scope_id
      AND receipt_state IN ('delivered_to_recipient', 'read_by_recipient');
CREATE INDEX IF NOT EXISTS idx_messages_unread_dm_by_time
    ON messages(scope_id, created_at_ms, message_id)
    WHERE scope_kind = 'dm' AND sender_id = scope_id AND deleted = 0
      AND receipt_state <> 'read_by_recipient';
DROP INDEX IF EXISTS idx_messages_unread_dm;

CREATE TABLE IF NOT EXISTS dm_expirations (
    message_id TEXT PRIMARY KEY NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms > 0)
);
CREATE INDEX IF NOT EXISTS idx_dm_expirations_due ON dm_expirations(expires_at_ms);
-- Use this device's save time, rounded up to the next second. Sender
-- timestamps, retries, reactions and later edits cannot move a deadline.
CREATE TRIGGER IF NOT EXISTS schedule_new_dm_expiration
AFTER INSERT ON messages WHEN NEW.scope_kind = 'dm' AND NEW.deleted = 0
BEGIN
    INSERT INTO dm_expirations (message_id, expires_at_ms)
    SELECT NEW.message_id, (CAST(strftime('%s', 'now') AS INTEGER) + days * 86400 + 1) * 1000
    FROM dm_retention WHERE contact_id = NEW.scope_id;
END;
CREATE TRIGGER IF NOT EXISTS cancel_deleted_dm_expiration
AFTER UPDATE OF deleted ON messages WHEN NEW.scope_kind = 'dm' AND NEW.deleted = 1
BEGIN
    DELETE FROM dm_expirations WHERE message_id = NEW.message_id;
END;

-- Keep the staging key until the worker can discard unfinished ciphertext,
-- even when the source message is removed in the meantime.
CREATE TABLE IF NOT EXISTS offline_saves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL,
    attachment_index INTEGER NOT NULL CHECK (attachment_index >= 0),
    attachment_handle BLOB NOT NULL UNIQUE CHECK (length(attachment_handle) = 32),
    stage_key BLOB NOT NULL UNIQUE CHECK (length(stage_key) = 32),
    saved_bytes INTEGER NOT NULL DEFAULT 0 CHECK (saved_bytes >= 0),
    status TEXT NOT NULL DEFAULT 'queued',
    next_attempt_ms INTEGER NOT NULL DEFAULT 0 CHECK (next_attempt_ms >= 0)
);

CREATE TABLE IF NOT EXISTS relay_repairs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    attachment_index INTEGER NOT NULL CHECK (attachment_index >= 0),
    relay_spec TEXT NOT NULL,
    attachment_handle BLOB NOT NULL CHECK (length(attachment_handle) = 32),
    next_check_ms INTEGER NOT NULL CHECK (next_check_ms >= 0),
    last_result TEXT NOT NULL,
    expires_at_ms INTEGER CHECK (expires_at_ms > 0),
    UNIQUE(message_id, attachment_index, relay_spec, attachment_handle)
);

-- A disabled row keeps the revision only, so removing and restoring the
-- same pin never reauthorizes an earlier browser request or pending send.
CREATE TABLE IF NOT EXISTS relay_repair_standbys (
    job_id INTEGER PRIMARY KEY REFERENCES relay_repairs(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    relay_spec TEXT,
    last_result TEXT,
    CHECK ((relay_spec IS NULL) = (last_result IS NULL))
);
CREATE TRIGGER IF NOT EXISTS revoke_blocked_dm_standbys
AFTER INSERT ON blocked_dm_contacts
BEGIN
    UPDATE relay_repair_standbys SET revision = revision + 1, relay_spec = NULL, last_result = NULL
    WHERE relay_spec IS NOT NULL AND job_id IN (
        SELECT r.id FROM relay_repairs r JOIN messages m ON m.message_id = r.message_id
        WHERE m.scope_kind = 'dm' AND m.scope_id = NEW.contact_id
    );
END;

CREATE TRIGGER IF NOT EXISTS delete_tombstoned_relay_repairs
AFTER UPDATE OF deleted ON messages WHEN NEW.deleted = 1
BEGIN
    DELETE FROM relay_repairs WHERE message_id = NEW.message_id;
END;

CREATE TABLE IF NOT EXISTS dm_receipt_keys (
    message_id TEXT PRIMARY KEY,
    receipt_key BLOB NOT NULL CHECK (length(receipt_key) = 32),
    FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE
);

-- A local read affects unread counts, but does not necessarily authorize a
-- read acknowledgment. Keep this decision for retries across vault reopens.
CREATE TABLE IF NOT EXISTS dm_private_reads (
    message_id TEXT PRIMARY KEY NOT NULL,
    FOREIGN KEY (message_id) REFERENCES messages(message_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dm_send_operations (
    operation_id BLOB PRIMARY KEY NOT NULL CHECK (length(operation_id) = 16),
    message_id TEXT NOT NULL UNIQUE,
    request_digest BLOB CHECK (length(request_digest) = 32)
);

CREATE TABLE IF NOT EXISTS reactions (
    message_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    emoji TEXT NOT NULL,
    PRIMARY KEY (message_id, sender_id, emoji)
);
CREATE INDEX IF NOT EXISTS idx_reactions_message ON reactions(message_id);

CREATE TABLE IF NOT EXISTS tombstones (
    message_id TEXT PRIMARY KEY,
    deleted_by TEXT NOT NULL,
    deleted_at_ms INTEGER NOT NULL CHECK (deleted_at_ms >= 0)
);

CREATE TABLE IF NOT EXISTS outbox_journal (
    entry_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    packet_bytes BLOB NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    next_retry_ms INTEGER NOT NULL CHECK (next_retry_ms >= 0),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox_journal(next_retry_ms, created_at_ms);

CREATE TABLE IF NOT EXISTS dm_storage_acks (
    entry_id TEXT PRIMARY KEY NOT NULL REFERENCES outbox_journal(entry_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dm_router_storage_acks (
    entry_id TEXT NOT NULL REFERENCES outbox_journal(entry_id) ON DELETE CASCADE,
    router_tag BLOB NOT NULL CHECK (length(router_tag) = 32),
    stored_at_ms INTEGER NOT NULL CHECK (stored_at_ms >= 0),
    PRIMARY KEY (entry_id, router_tag)
);

-- Keep at most one signed route set per pending message, even as pins change.
CREATE TRIGGER IF NOT EXISTS limit_dm_router_storage_acks
AFTER INSERT ON dm_router_storage_acks
BEGIN
    DELETE FROM dm_router_storage_acks WHERE rowid IN (
        SELECT rowid FROM dm_router_storage_acks WHERE entry_id = NEW.entry_id
        ORDER BY stored_at_ms DESC, rowid DESC LIMIT -1 OFFSET 4
    );
END;

CREATE TRIGGER IF NOT EXISTS clear_replaced_dm_router_storage_acks
AFTER UPDATE OF target_id, packet_bytes ON outbox_journal
WHEN OLD.target_id <> NEW.target_id OR OLD.packet_bytes <> NEW.packet_bytes
BEGIN
    DELETE FROM dm_router_storage_acks WHERE entry_id = OLD.entry_id;
END;

CREATE TRIGGER IF NOT EXISTS clear_replaced_dm_storage_ack
AFTER UPDATE OF target_id, packet_bytes ON outbox_journal
WHEN OLD.target_id <> NEW.target_id OR OLD.packet_bytes <> NEW.packet_bytes
BEGIN
    DELETE FROM dm_storage_acks WHERE entry_id = OLD.entry_id;
END;

CREATE VIEW IF NOT EXISTS unconfirmed_forwarded_dms AS
    SELECT m.message_id, o.entry_id
    FROM messages m
    JOIN local_account a ON a.account_id = m.sender_id
    JOIN outbox_journal o ON o.entry_id = 'dm:' || m.message_id AND o.target_id = m.scope_id
    WHERE m.scope_kind = 'dm' AND m.sender_id <> m.scope_id AND m.deleted = 0
      AND m.receipt_state = 'accepted_by_carrier';

CREATE TABLE IF NOT EXISTS dht_records (
    record_id_hex TEXT PRIMARY KEY,
    owner_pk BLOB NOT NULL CHECK (length(owner_pk) = 32),
    schema_cbor BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS dht_subkeys (
    record_id_hex TEXT NOT NULL,
    subkey INTEGER NOT NULL CHECK (subkey >= 0 AND subkey <= 65535),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    signed_subkey_cbor BLOB NOT NULL,
    PRIMARY KEY (record_id_hex, subkey),
    FOREIGN KEY (record_id_hex) REFERENCES dht_records(record_id_hex) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS contact_invite_revocations (
    record_id_hex TEXT PRIMARY KEY NOT NULL REFERENCES dht_records(record_id_hex) ON DELETE CASCADE,
    seq INTEGER NOT NULL CHECK (seq >= 0),
    expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms >= 0)
);
DELETE FROM contact_invite_revocations WHERE expires_at_ms <= unixepoch() * 1000;

CREATE TABLE IF NOT EXISTS discord_archives (
    guild_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    label TEXT NOT NULL,
    archive BLOB NOT NULL,
    PRIMARY KEY (guild_id, channel_id)
);

CREATE TABLE IF NOT EXISTS discord_archive_erasures (
    guild_id TEXT NOT NULL,
    channel_id TEXT NOT NULL,
    message_marker BLOB NOT NULL CHECK (length(message_marker) = 32),
    PRIMARY KEY (guild_id, channel_id, message_marker)
);

-- One private retry buffer per vault. Each record is a 32-byte fact digest
-- followed by its 64-byte local signature. Never stage a second transcript.
CREATE TABLE IF NOT EXISTS discord_import_progress (
    slot INTEGER PRIMARY KEY CHECK(slot = 1),
    selection BLOB NOT NULL CHECK(length(selection) = 32),
    observed_ms INTEGER NOT NULL CHECK(observed_ms >= 0),
    proofs BLOB NOT NULL CHECK(length(proofs) <= 1920000 AND length(proofs) % 96 = 0)
);
DELETE FROM discord_import_progress WHERE observed_ms < (unixepoch() - 86400) * 1000;
";

/// Headless-safe `SQLCipher` 4 endpoint state database.
///
/// Requires zero desktop secret-service / GNOME Keyring daemons: keys are derived
/// directly from a passphrase and 16-byte `vault.salt` via `Argon2id` and applied
/// via `PRAGMA key = "x'<64-hex>'"` prior to any schema read or write.
pub struct VaultDb {
    conn: Mutex<Connection>,
    vault_dir: Option<PathBuf>,
    permission_store: Option<device_link::PermissionStore>,
    passphrase_check: PassphraseCheck,
}

enum SavedMessageScope<'a> {
    Dms(Option<&'a str>),
    Channel(&'a str),
    Space(&'a str),
}

struct PassphraseCheck {
    salt: [u8; VAULT_SALT_LEN],
    verifier: Zeroizing<[u8; 32]>,
}

fn passphrase_verifier(key: &[u8; DERIVED_KEY_LEN]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        "wbg.v0.vault-session-passphrase-check",
        key,
    ))
}

// Process each saved attachment independently. A malformed legacy entry must
// neither grant access nor interrupt revocation of the other attachments.
fn media_handles(
    attachments: &str,
    normalize: &impl Fn(&str, &str) -> Option<[u8; 32]>,
) -> impl Iterator<Item = [u8; 32]> {
    serde_json::from_str::<Vec<serde_json::Value>>(attachments)
        .unwrap_or_default()
        .into_iter()
        .filter_map(move |entry| {
            normalize(
                entry.get("blob_cid")?.as_str()?,
                entry.get("media_key")?.as_str()?,
            )
        })
}

// Record opaque handles before their last stored attachment references are
// redacted. The same transaction must commit both changes or neither.
fn revoke_media_handles(
    tx: &rusqlite::Transaction<'_>,
    mut saved: rusqlite::Rows<'_>,
    normalize: &impl Fn(&str, &str) -> Option<[u8; 32]>,
) -> Result<()> {
    let mut mark = tx.prepare(
        "INSERT INTO revoked_space_media(handle) VALUES (?1)
         ON CONFLICT(handle) DO NOTHING",
    )?;
    while let Some(row) = saved.next()? {
        let raw = row.get_ref(0)?.as_str().unwrap_or_default();
        for id in media_handles(raw, normalize) {
            mark.execute([id.as_slice()])?;
        }
    }
    Ok(())
}

impl fmt::Debug for VaultDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultDb")
            .field("in_memory", &self.vault_dir.is_none())
            .finish_non_exhaustive()
    }
}

/// History settings for this vault. Unlisted contacts have no local expiry.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DmRetention {
    /// Durable change counter used to reject stale reviews.
    pub revision: u64,
    /// Whole-second vault clock used to distinguish due and future timers.
    #[serde(default)]
    pub as_of_ms: u64,
    /// Lifetime of newly saved messages, in 24-hour days, by contact ID.
    pub days: BTreeMap<String, u8>,
}

impl VaultDb {
    fn require_live_directory(dir: &Path) -> Result<()> {
        if vault_file_metadata(&dir.join(SNAPSHOT_SALT_FILENAME))?.is_some() {
            return Err(VaultError::CorruptVault(
                "a stopped snapshot cannot be used as a live vault".into(),
            ));
        }
        Ok(())
    }

    /// Checks the named vault files and setup marker without opening a database.
    #[must_use]
    pub fn inspect_files(dir: &Path) -> VaultFiles {
        if Self::require_live_directory(dir).is_err() {
            return VaultFiles::Invalid;
        }
        let db = dir.join(VAULT_DB_FILENAME);
        let salt = dir.join(VAULT_SALT_FILENAME);
        let (db, salt) = match (open_vault_reader(&db), open_vault_reader(&salt)) {
            (Ok(None), Ok(None)) => {
                return if read_setup_salt(dir).is_ok() {
                    VaultFiles::Missing
                } else {
                    VaultFiles::Invalid
                };
            }
            (Ok(Some(db)), Ok(Some(salt))) => (db, salt),
            (Ok(None), Ok(Some(salt))) => {
                return match (read_setup_salt(dir), read_salt(salt)) {
                    (Ok(Some(expected)), Ok(actual)) if expected == actual => VaultFiles::Missing,
                    _ => VaultFiles::Invalid,
                };
            }
            _ => return VaultFiles::Invalid,
        };
        if Self::plausible_database(db) && read_salt(salt).is_ok() {
            VaultFiles::Found
        } else {
            VaultFiles::Invalid
        }
    }

    fn plausible_database(mut db: fs::File) -> bool {
        let page_bytes = u64::from(VAULT_PAGE_BYTES);
        let mut header = [0; 16];
        db.metadata().is_ok_and(|metadata| {
            metadata.len() >= page_bytes && metadata.len().is_multiple_of(page_bytes)
        }) && db.read_exact(&mut header).is_ok()
            && &header != b"SQLite format 3\0"
            && header != [0; 16]
    }

    /// Returns `true` if both live vault files exist and there is no snapshot salt.
    #[must_use]
    pub fn exists(dir: &Path) -> bool {
        Self::require_live_directory(dir).is_ok()
            && dir.join(VAULT_DB_FILENAME).is_file()
            && dir.join(VAULT_SALT_FILENAME).is_file()
    }

    /// Opens an existing `SQLCipher` vault in `dir` or initializes a new one if
    /// `vault.db` does not yet exist.
    ///
    /// Supplying the wrong `passphrase` for an existing `vault.db` fails cleanly
    /// with [`VaultError::InvalidPassphrase`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidPassphrase`] if unlocking fails,
    /// [`VaultError::CorruptVault`] if `vault.salt` is missing/malformed for an
    /// existing `vault.db`, or I/O / `SQLCipher` errors.
    pub fn open(dir: &Path, passphrase: &[u8]) -> Result<Self> {
        Self::require_live_directory(dir)?;
        fs::create_dir_all(dir)?;
        set_dir_permissions_0700(dir)?;

        let db_path = dir.join(VAULT_DB_FILENAME);
        let salt_path = dir.join(VAULT_SALT_FILENAME);
        let db_exists_non_empty = vault_file_metadata(&db_path)?.is_some_and(|file| file.len() > 0);
        let salt_exists = vault_file_metadata(&salt_path)?.is_some();

        let salt = if db_exists_non_empty || salt_exists {
            read_exact_salt(&salt_path)?
        } else {
            let fresh_salt = generate_salt()?;
            write_atomic_0600(&salt_path, &fresh_salt)?;
            fresh_salt
        };

        let (conn, passphrase_check) =
            open_and_unlock_file(&db_path, passphrase, salt, OpenFlags::default())?;
        Ok(Self {
            conn: Mutex::new(conn),
            vault_dir: Some(dir.to_path_buf()),
            permission_store: device_link::PermissionStore::configured(),
            passphrase_check,
        })
    }

    /// Creates a brand-new `SQLCipher` vault in `dir`, failing if either vault file exists.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::AlreadyExists`] if either vault file already exists, or
    /// crypto / I/O / `SQLCipher` errors.
    pub fn create_new(dir: &Path, passphrase: &[u8]) -> Result<Self> {
        let db_path = dir.join(VAULT_DB_FILENAME);
        if Self::inspect_files(dir) != VaultFiles::Missing
            || vault_file_metadata(&dir.join(SETUP_SALT_FILENAME))?.is_some()
        {
            return Err(VaultError::AlreadyExists);
        }
        fs::create_dir_all(dir)?;
        set_dir_permissions_0700(dir)?;

        let salt_path = dir.join(VAULT_SALT_FILENAME);
        let fresh_salt = generate_salt()?;
        write_atomic_0600(&salt_path, &fresh_salt)?;

        let (conn, passphrase_check) =
            open_and_unlock_file(&db_path, passphrase, fresh_salt, OpenFlags::default())?;
        Ok(Self {
            conn: Mutex::new(conn),
            vault_dir: Some(dir.to_path_buf()),
            permission_store: device_link::PermissionStore::configured(),
            passphrase_check,
        })
    }

    /// Publishes a newly initialized vault for an owner holding the directory lease.
    /// Before the database is published, setup can be retried using its saved salt.
    ///
    /// # Errors
    /// Returns an error for existing vault data, an invalid setup marker, or a
    /// failure to initialize or publish the files.
    pub fn create_initialized(
        dir: &Path,
        passphrase: &[u8],
        account: &LocalAccountRecord,
        initial_prekeys: &[PreKeyRecord],
    ) -> Result<Self> {
        Self::create_initialized_with_device(dir, passphrase, account, initial_prekeys, None)
    }

    /// With a verified account signer, stage its first local device before publication.
    /// Passing no signer preserves the legacy account-only creation path.
    ///
    /// # Errors
    /// Fails on an account mismatch, key generation or storage failure, or any
    /// of the setup errors described by [`Self::create_initialized`].
    pub fn create_initialized_with_device(
        dir: &Path,
        passphrase: &[u8],
        account: &LocalAccountRecord,
        initial_prekeys: &[PreKeyRecord],
        signer: Option<&wbg_crypto::IdentityKeyPair>,
    ) -> Result<Self> {
        if Self::inspect_files(dir) != VaultFiles::Missing {
            return Err(VaultError::AlreadyExists);
        }
        fs::create_dir_all(dir)?;
        set_dir_permissions_0700(dir)?;
        let salt = match read_setup_salt(dir)? {
            Some(salt) => salt,
            None => {
                let salt = generate_salt()?;
                write_new_setup_file(dir, SETUP_SALT_FILENAME, &salt)?;
                salt
            }
        };
        sync_setup_directory(dir)?;

        let derived = derive_vault_key(passphrase, &salt)?;
        let raw_key = format_sqlcipher_raw_key(&derived);
        let staged = tempfile::Builder::new()
            .prefix(".vault-setup-db-")
            .tempfile_in(dir)?
            .into_temp_path();
        let mut conn = open_vault_file(&staged, raw_key.as_str(), OpenFlags::default())?;
        Self::initialize_local_account(&mut conn, account, initial_prekeys, signer)?;
        conn.close().map_err(|(_, error)| error)?;
        fs::OpenOptions::new()
            .write(true)
            .open(&staged)?
            .sync_all()?;

        let salt_path = dir.join(VAULT_SALT_FILENAME);
        if vault_file_metadata(&salt_path)?.is_none() {
            write_new_setup_file(dir, VAULT_SALT_FILENAME, &salt)?;
        } else if read_exact_salt(&salt_path)? != salt {
            return Err(VaultError::AlreadyExists);
        }
        sync_setup_directory(dir)?;
        let db_path = dir.join(VAULT_DB_FILENAME);
        staged
            .persist_noclobber(&db_path)
            .map_err(|error| error.error)?;
        sync_setup_directory(dir)?;

        if vault_file_metadata(&db_path)?.is_none() {
            return Err(VaultError::NotInitialized);
        }
        let flags = OpenFlags::default() & !OpenFlags::SQLITE_OPEN_CREATE;
        let conn = open_vault_file(&db_path, raw_key.as_str(), flags)?;
        clear_setup_salt(dir, salt);
        Ok(Self {
            conn: Mutex::new(conn),
            vault_dir: Some(dir.to_path_buf()),
            permission_store: device_link::PermissionStore::configured(),
            passphrase_check: PassphraseCheck {
                salt,
                verifier: passphrase_verifier(&derived),
            },
        })
    }

    /// Opens an existing `SQLCipher` vault in `dir` after checking its account schema.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotInitialized`] when neither vault file exists,
    /// [`VaultError::CorruptVault`] if the files or account schema are invalid, or
    /// [`VaultError::InvalidPassphrase`] if SQLCipher cannot authenticate the key.
    pub fn open_existing(dir: &Path, passphrase: &[u8]) -> Result<Self> {
        Self::require_existing_files(dir)?;
        let db_path = dir.join(VAULT_DB_FILENAME);
        let salt_path = dir.join(VAULT_SALT_FILENAME);
        let salt = read_exact_salt(&salt_path)?;
        let flags = OpenFlags::default() & !OpenFlags::SQLITE_OPEN_CREATE;
        let (conn, passphrase_check) = open_and_unlock_file(&db_path, passphrase, salt, flags)?;
        clear_setup_salt(dir, salt);
        Ok(Self {
            conn: Mutex::new(conn),
            vault_dir: Some(dir.to_path_buf()),
            permission_store: device_link::PermissionStore::configured(),
            passphrase_check,
        })
    }

    fn require_existing_files(dir: &Path) -> Result<()> {
        match Self::inspect_files(dir) {
            VaultFiles::Missing => Err(VaultError::NotInitialized),
            VaultFiles::Invalid => Err(VaultError::CorruptVault(
                "vault.db and vault.salt are incomplete or invalid".into(),
            )),
            VaultFiles::Found => Ok(()),
        }
    }

    /// Identifies the single salt for an offline copy after basic file checks.
    /// This does not authenticate the account or check for pending journals.
    ///
    /// # Errors
    /// Rejects linked paths, missing or malformed files and mixed salt names.
    #[cfg(target_os = "linux")]
    pub fn offline_salt_filename(dir: &Path) -> Result<&'static str> {
        Self::offline_salt(dir).map(|(name, _)| name)
    }

    #[cfg(target_os = "linux")]
    fn offline_salt(dir: &Path) -> Result<(&'static str, [u8; VAULT_SALT_LEN])> {
        use std::os::unix::fs::MetadataExt;

        let invalid = || VaultError::CorruptVault("incomplete or invalid offline vault".into());
        if dir.as_os_str().is_empty() {
            return Err(invalid());
        }
        let mut path = PathBuf::new();
        for part in std::path::absolute(dir)?.components() {
            path.push(part);
            if !fs::symlink_metadata(&path)?.is_dir() {
                return Err(invalid());
            }
        }
        let db = open_vault_reader(&path.join(VAULT_DB_FILENAME))?;
        let live = open_vault_reader(&path.join(VAULT_SALT_FILENAME))?;
        let snapshot = open_vault_reader(&path.join(SNAPSHOT_SALT_FILENAME))?;
        let (name, salt) = match (live, snapshot) {
            (Some(salt), None) => (VAULT_SALT_FILENAME, salt),
            (None, Some(salt)) => (SNAPSHOT_SALT_FILENAME, salt),
            (None, None) if db.is_none() => return Err(VaultError::NotInitialized),
            _ => return Err(invalid()),
        };
        if salt.metadata()?.nlink() != 1 || !db.is_some_and(Self::plausible_database) {
            return Err(invalid());
        }
        Ok((name, read_salt(salt)?))
    }

    /// Checks a stopped vault's account record and database integrity without
    /// migrating, repairing or activating it. The caller must hold the exclusive
    /// daemon directory lease with all live connections closed throughout.
    /// This cannot establish freshness or verify separately stored media.
    ///
    /// # Errors
    /// Fails on incomplete files, a pending journal, authentication failure,
    /// a missing account or a failed database integrity check.
    #[cfg(target_os = "linux")]
    pub fn verify_offline(dir: &Path, passphrase: &[u8]) -> Result<()> {
        Self::verify_offline_with_account(dir, passphrase, None)
    }

    /// Performs [`Self::verify_offline`] under the same exclusive lease and
    /// optionally checks the exact canonical account ID on that connection.
    ///
    /// # Errors
    /// Also fails if the account record does not match the expected account.
    #[cfg(target_os = "linux")]
    pub fn verify_offline_with_account(
        dir: &Path,
        passphrase: &[u8],
        expected: Option<&wbg_crypto::AccountId>,
    ) -> Result<()> {
        let conn = Self::open_verified_offline(dir, passphrase, expected)?;
        conn.close().map_err(|(_, err)| err.into())
    }

    /// Checks a stopped vault as in [`Self::verify_offline_with_account`], then
    /// visits active DM attachment references on that same read-only connection.
    /// Hold the exclusive daemon directory lease throughout. The callback must
    /// validate each borrowed JSON object and keep its media keys private.
    /// Returns true if more references exist beyond the limit.
    ///
    /// # Errors
    /// Fails on verification errors, an unsupported or unreadable attachment
    /// inventory, or a callback error. No migration or repair is attempted.
    #[cfg(target_os = "linux")]
    pub fn verify_offline_dm_attachments(
        dir: &Path,
        passphrase: &[u8],
        expected: Option<&wbg_crypto::AccountId>,
        limit: u32,
        visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<bool> {
        let conn = Self::open_verified_offline(dir, passphrase, expected)?;
        let truncated = Self::visit_dm_attachments_on(&conn, None, limit, visit)?;
        conn.close().map_err(|(_, err)| err)?;
        Ok(truncated)
    }

    /// Check a stopped profile under the caller's exclusive directory lease.
    /// The application validates its identity encoding against the recorded
    /// account ID before any attachment visitor runs. Both callbacks borrow
    /// sensitive values from the same read-only connection. Never log them.
    /// With no attachment limit the inventory is skipped. Otherwise returns
    /// true if the inventory exceeded the limit.
    ///
    /// # Errors
    /// Fails on verification, identity or inventory errors without migration.
    #[cfg(target_os = "linux")]
    pub fn verify_offline_profile(
        dir: &Path,
        passphrase: &[u8],
        expected: Option<&wbg_crypto::AccountId>,
        check_identity: impl FnOnce(&str, &[u8]) -> bool,
        attachment_limit: Option<u32>,
        visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<bool> {
        let conn = Self::open_verified_offline(dir, passphrase, expected)?;
        let valid = conn.query_row(LOCAL_ACCOUNT_SELECT, [], |row| {
            Ok(check_identity(
                row.get_ref(0)?.as_str()?,
                row.get_ref(2)?.as_blob()?,
            ))
        })?;
        if !valid {
            return Err(VaultError::InvalidInput(
                "invalid stored account identity".into(),
            ));
        }
        let truncated = match attachment_limit {
            Some(limit) => Self::visit_dm_attachments_on(&conn, None, limit, visit)?,
            None => false,
        };
        conn.close().map_err(|(_, err)| err)?;
        Ok(truncated)
    }

    #[cfg(target_os = "linux")]
    fn open_verified_offline(
        dir: &Path,
        passphrase: &[u8],
        expected: Option<&wbg_crypto::AccountId>,
    ) -> Result<Connection> {
        let (_, salt) = Self::offline_salt(dir)?;
        let dir = fs::canonicalize(dir)?;
        require_no_sidecars(&dir)?;
        let key = format_sqlcipher_raw_key(&*derive_vault_key(passphrase, &salt)?);
        let conn = open_offline_connection(
            &dir.join(VAULT_DB_FILENAME),
            &key,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let account = offline_account_id(&conn)?;
        if account.trim().is_empty() {
            return Err(VaultError::NoLocalAccount);
        }
        verify_offline_pages(&conn)?;
        if expected.is_some_and(|id| id.to_wbg0_string() != account) {
            return Err(VaultError::InvalidInput("vault account mismatch".into()));
        }
        local_device::read(&conn, &account)?;
        Ok(conn)
    }

    /// Re-encrypts an existing vault without changing its identity or salt.
    /// The caller must hold the exclusive daemon directory lease with all
    /// live connections closed for the entire operation.
    ///
    /// # Errors
    /// Fails before replacement on authentication, staging or verification
    /// errors. [`VaultError::PassphraseSync`] indicates a post-rename failure.
    #[cfg(target_os = "linux")]
    pub fn change_passphrase_offline(dir: &Path, current: &[u8], new: &[u8]) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        if current.is_empty() || new.is_empty() || bool::from(current.ct_eq(new)) {
            return Err(VaultError::InvalidInput("choose a new passphrase".into()));
        }
        let dir = fs::canonicalize(dir)?;
        Self::require_live_directory(&dir)?;
        let db = dir.join(VAULT_DB_FILENAME);
        let salt_path = dir.join(VAULT_SALT_FILENAME);
        let salt = read_exact_salt(&salt_path)?;
        let old_key = format_sqlcipher_raw_key(&*derive_vault_key(current, &salt)?);
        let mut source = open_vault_reader(&db)?.ok_or(VaultError::NotInitialized)?;
        let before = source.metadata()?;
        require_no_sidecars(&dir)?;
        // Avoid schema migrations and cleanup on the original. A failed
        // change must leave the previous database and salt untouched.
        let original = open_offline_connection(&db, &old_key, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let account = offline_account_id(&original)?;
        original.close().map_err(|(_, err)| err)?;

        let work = tempfile::Builder::new()
            .prefix(".vault-rotation-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(&dir)?;
        let staged = work.path().join(VAULT_DB_FILENAME);
        let mut output = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&staged)?;
        if std::io::copy(&mut source, &mut output)? != before.len() {
            return Err(VaultError::CorruptVault("incomplete vault snapshot".into()));
        }
        output.sync_all()?;
        drop(output);

        let new_key = format_sqlcipher_raw_key(&*derive_vault_key(new, &salt)?);
        let copy = open_offline_connection(&staged, &old_key, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        copy.pragma_update(None, "synchronous", "FULL")?;
        copy.pragma_update(None, "rekey", new_key.as_str())?;
        copy.close().map_err(|(_, err)| err)?;
        // A successful rekey call is not proof that all pages were committed.
        // Open the staged bytes independently before replacing anything.
        require_no_sidecars(work.path())?;
        let checked = open_offline_connection(&staged, &new_key, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|_| VaultError::CorruptVault("cannot reopen re-encrypted vault".into()))?;
        if offline_account_id(&checked)? != account {
            return Err(VaultError::CorruptVault("vault verification failed".into()));
        }
        verify_offline_pages(&checked)?;
        checked.close().map_err(|(_, err)| err)?;
        fs::File::open(&staged)?.sync_all()?;
        Self::require_live_directory(&dir)?;
        require_no_sidecars(&dir)?;
        let after = vault_file_metadata(&db)?.ok_or(VaultError::NotInitialized)?;
        if (
            before.dev(),
            before.ino(),
            before.len(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.len(),
            after.ctime(),
            after.ctime_nsec(),
        ) || read_exact_salt(&salt_path)? != salt
        {
            return Err(VaultError::InvalidInput(
                "vault changed during rotation".into(),
            ));
        }
        fs::rename(&staged, &db)?;
        sync_setup_directory(&dir).map_err(|_| VaultError::PassphraseSync)
    }

    /// Opens an ephemeral in-memory `SQLCipher` vault unlocked via `Argon2id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] if `Argon2id` derivation or `SQLCipher` initialization fails.
    pub fn open_in_memory(passphrase: &[u8]) -> Result<Self> {
        let salt = generate_salt()?;
        let derived = derive_vault_key(passphrase, &salt)?;
        let raw_key = format_sqlcipher_raw_key(&derived);
        let mut conn = Connection::open_in_memory()?;
        unlock_connection(&conn, raw_key.as_str())?;
        initialize_connection(&mut conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            vault_dir: None,
            permission_store: None,
            passphrase_check: PassphraseCheck {
                salt,
                verifier: passphrase_verifier(&derived),
            },
        })
    }

    /// Checks the passphrase against this open connection's authenticated vault key.
    ///
    /// # Errors
    /// Returns an error if key derivation fails or the passphrase does not match.
    pub fn verify_passphrase(&self, passphrase: &[u8]) -> Result<()> {
        let derived = derive_vault_key(passphrase, &self.passphrase_check.salt)?;
        let candidate = passphrase_verifier(&derived);
        if bool::from(
            candidate
                .as_slice()
                .ct_eq(self.passphrase_check.verifier.as_slice()),
        ) {
            Ok(())
        } else {
            Err(VaultError::InvalidPassphrase)
        }
    }

    /// Queries the active `SQLCipher` library version string on this vault connection.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] if the mutex is poisoned or the pragma query fails.
    pub fn cipher_version(&self) -> Result<String> {
        let conn = self.lock_conn()?;
        let version: String = conn.pragma_query_value(None, "cipher_version", |row| row.get(0))?;
        Ok(version)
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn.lock().map_err(|_| VaultError::LockPoisoned)
    }

    /// Reads this vault's nonsecret label for local media preferences.
    /// The label grants no access and is unrelated to account or device keys.
    ///
    /// # Errors
    /// Fails if the label is missing, malformed or unreadable.
    pub fn media_preference_scope(&self) -> Result<[u8; 16]> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT label FROM media_preference_scope WHERE singleton = 1",
            [],
            |row| row.get::<_, [u8; 16]>(0),
        )?)
    }

    /// Return the local privacy policy, or no value for a new profile.
    ///
    /// # Errors
    /// Fails if the saved record cannot be read.
    pub fn device_privacy(&self) -> Result<Option<Vec<u8>>> {
        Ok(self
            .lock_conn()?
            .query_row(
                "SELECT substr(profile, 1, 1025) FROM device_privacy WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Atomically replace the daemon's validated, local-only privacy policy.
    ///
    /// # Errors
    /// Fails on an empty, oversized or unwritable record.
    pub fn set_device_privacy(&self, profile: &[u8]) -> Result<()> {
        self.lock_conn()?.execute(
            "INSERT INTO device_privacy (singleton, profile) VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE SET profile = excluded.profile",
            [profile],
        )?;
        Ok(())
    }

    /// Stores a fresh, independent controller key for a pending router link.
    /// Only the public controller key leaves the encrypted account vault.
    ///
    /// # Errors
    /// Rejects duplicate routers, more than 32 links, or a failed write.
    pub fn begin_router_link(&self, router: [u8; 32]) -> Result<[u8; 32]> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count: i64 =
            tx.query_row("SELECT COUNT(*) FROM linked_routers", [], |row| row.get(0))?;
        if count >= 32 {
            return Err(VaultError::InvalidInput("router link limit reached".into()));
        }
        let signer = SigningKey::generate(&mut OsRng);
        let controller = signer.verifying_key().to_bytes();
        if tx.execute(
            "INSERT INTO linked_routers (router_pk, controller_pk, controller_seed)
             VALUES (?1, ?2, ?3) ON CONFLICT(router_pk) DO NOTHING",
            params![
                router.as_slice(),
                controller.as_slice(),
                signer.as_bytes().as_slice()
            ],
        )? == 0
        {
            return Err(VaultError::InvalidInput(
                "router link already exists".into(),
            ));
        }
        tx.commit()?;
        Ok(controller)
    }

    /// Lists router keys, public controller keys and confirmation states.
    ///
    /// # Errors
    /// Returns an error if the public link metadata cannot be read.
    pub fn router_links(&self) -> Result<Vec<([u8; 32], [u8; 32], bool)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT router_pk, controller_pk, confirmed FROM linked_routers ORDER BY router_pk",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// List the account's router keys, confirmation states and private labels.
    /// Controller material is unnecessary for display.
    ///
    /// # Errors
    /// Returns an error if the encrypted link metadata cannot be read.
    pub fn router_link_summaries(&self) -> Result<Vec<([u8; 32], bool, Option<String>)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT router_pk, confirmed, label FROM linked_routers ORDER BY router_pk")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Label this exact pending or confirmed controller in the account vault
    /// only. An empty string clears the label. Forgetting the row removes it.
    ///
    /// # Errors
    /// Rejects unsafe or oversized labels, a replaced link and database failures.
    pub fn set_router_link_label(
        &self,
        router: [u8; 32],
        controller: [u8; 32],
        input: &str,
    ) -> Result<()> {
        let label = input.trim();
        // Check controls before trimming. Some invisible Hangul fillers are
        // classified as letters, and alphabetic combining marks can be invisible.
        let allowed = |c: char| {
            matches!(c, ' ' | '.' | '-' | '_' | '(' | ')')
                || (c.is_alphanumeric()
                    && !matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
                    && c.escape_debug().count() == 1)
        };
        if !input.is_empty()
            && (label.is_empty()
                || input
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
                || label.chars().count() > 40
                || !label.chars().all(allowed))
        {
            return Err(VaultError::InvalidInput(
                "invalid private router label".into(),
            ));
        }
        if self.lock_conn()?.execute(
            "UPDATE linked_routers SET label = NULLIF(?3, '') WHERE router_pk = ?1 AND controller_pk = ?2",
            params![router.as_slice(), controller.as_slice(), label],
        )? == 0 {
            return Err(VaultError::NotFound("router link".into()));
        }
        Ok(())
    }

    /// Signs a router control request with the exact pending or confirmed link.
    ///
    /// # Errors
    /// Rejects other message domains, missing links and inconsistent key material.
    pub fn sign_router_request(
        &self,
        router: [u8; 32],
        controller: [u8; 32],
        message: &[u8],
    ) -> Result<[u8; 64]> {
        if !message.starts_with(b"wbg-router-control-v1\0") {
            return Err(VaultError::InvalidInput(
                "invalid router control request".into(),
            ));
        }
        let conn = self.lock_conn()?;
        let seed = conn
            .query_row(
                "SELECT controller_seed FROM linked_routers WHERE router_pk = ?1 AND controller_pk = ?2",
                params![router.as_slice(), controller.as_slice()],
                |row| row.get::<_, [u8; 32]>(0).map(Zeroizing::new),
            )
            .optional()?
            .ok_or_else(|| VaultError::NotFound("router link".into()))?;
        let signer = SigningKey::from_bytes(&seed);
        if signer.verifying_key().to_bytes() != controller {
            return Err(VaultError::CorruptVault(
                "inconsistent router controller key".into(),
            ));
        }
        Ok(signer.sign(message).to_bytes())
    }

    /// Confirms only the controller that started this link.
    ///
    /// # Errors
    /// Returns an error if the exact link is missing or the write fails.
    pub fn confirm_router_link(&self, router: [u8; 32], controller: [u8; 32]) -> Result<()> {
        if self.lock_conn()?.execute(
            "UPDATE linked_routers SET confirmed = 1 WHERE router_pk = ?1 AND controller_pk = ?2",
            params![router.as_slice(), controller.as_slice()],
        )? == 0
        {
            return Err(VaultError::NotFound("router link".into()));
        }
        Ok(())
    }

    /// Removes this vault's exact controller and its signing secret.
    ///
    /// # Errors
    /// Returns an error if the link is missing, was replaced or could not be deleted.
    pub fn forget_router_link(&self, router: [u8; 32], controller: [u8; 32]) -> Result<()> {
        if self.lock_conn()?.execute(
            "DELETE FROM linked_routers WHERE router_pk = ?1 AND controller_pk = ?2",
            params![router.as_slice(), controller.as_slice()],
        )? == 0
        {
            return Err(VaultError::NotFound("router link".into()));
        }
        Ok(())
    }

    /// Queues an offline save, returning the existing ID for a duplicate attachment.
    /// Returns `None` when all 32 slots are taken by other attachments.
    ///
    /// # Errors
    ///
    /// Returns a vault error on a failed write, reused staging key or invalid index.
    pub fn queue_offline_save(
        &self,
        message_id: &str,
        attachment_index: usize,
        attachment_handle: &[u8; 32],
        stage_key: &[u8; 32],
    ) -> Result<Option<i64>> {
        const MAX_JOBS: i64 = 32;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT id FROM offline_saves WHERE attachment_handle = ?1",
                params![attachment_handle],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(existing);
        }
        let count: i64 =
            tx.query_row("SELECT count(*) FROM offline_saves", [], |row| row.get(0))?;
        if count >= MAX_JOBS {
            return Ok(None);
        }
        let index = i64::try_from(attachment_index)
            .map_err(|_| VaultError::InvalidInput("attachment index out of range".into()))?;
        tx.execute(
            "INSERT INTO offline_saves (message_id, attachment_index, attachment_handle, stage_key)
             VALUES (?1, ?2, ?3, ?4)",
            params![message_id, index, attachment_handle, stage_key],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(id))
    }

    /// Lists offline saves in the order they were queued.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the queue cannot be read.
    pub fn list_offline_saves(&self) -> Result<Vec<OfflineSaveJob>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, message_id, attachment_index, attachment_handle, stage_key,
                    saved_bytes, status, next_attempt_ms FROM offline_saves ORDER BY id",
        )?;
        let rows = stmt.query_map([], read_offline_save)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Looks up a single queued save, returning `None` after removal.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the queue cannot be read.
    pub fn offline_save(&self, id: i64) -> Result<Option<OfflineSaveJob>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT id, message_id, attachment_index, attachment_handle, stage_key,
                    saved_bytes, status, next_attempt_ms FROM offline_saves WHERE id = ?1",
                [id],
                read_offline_save,
            )
            .optional()?)
    }

    /// Records progress only if the original job is still queued.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the write fails or a counter exceeds the database range.
    pub fn update_offline_save(
        &self,
        id: i64,
        saved_bytes: u64,
        status: &str,
        next_attempt_ms: u64,
    ) -> Result<()> {
        let saved_bytes = u64_to_sql(saved_bytes, "saved_bytes")?;
        let next_attempt_ms = u64_to_sql(next_attempt_ms, "next_attempt_ms")?;
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE offline_saves SET saved_bytes = ?2, status = ?3, next_attempt_ms = ?4
             WHERE id = ?1",
            params![id, saved_bytes, status, next_attempt_ms],
        )?;
        Ok(())
    }

    /// Removes a job after the worker has handled its staged ciphertext.
    ///
    /// # Errors
    ///
    /// Returns a vault error if deletion fails.
    pub fn remove_offline_save(&self, id: i64) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.execute("DELETE FROM offline_saves WHERE id = ?1", [id])? != 0)
    }

    /// Records recurring consent, returning the existing ID on an identical retry.
    ///
    /// A full schedule returns `None`.
    ///
    /// # Errors
    ///
    /// Returns a vault error on a failed write or invalid index or timestamp.
    pub fn schedule_relay_repair(
        &self,
        message_id: &str,
        attachment_index: usize,
        relay_spec: &str,
        attachment_handle: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<i64>> {
        const MAX_JOBS: i64 = 16;
        let now_ms = u64_to_sql(now_ms, "next_check_ms")?;
        let index = i64::try_from(attachment_index)
            .map_err(|_| VaultError::InvalidInput("attachment index out of range".into()))?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT id FROM relay_repairs WHERE message_id = ?1 AND attachment_index = ?2
             AND relay_spec = ?3 AND attachment_handle = ?4",
                params![message_id, index, relay_spec, attachment_handle],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(existing);
        }
        let count: i64 =
            tx.query_row("SELECT count(*) FROM relay_repairs", [], |row| row.get(0))?;
        if count >= MAX_JOBS {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO relay_repairs
                (message_id, attachment_index, relay_spec, attachment_handle, next_check_ms, last_result)
             VALUES (?1, ?2, ?3, ?4, ?5, 'scheduled')",
            params![message_id, index, relay_spec, attachment_handle, now_ms],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(id))
    }

    /// Lists locally authorized repairs in next-check order.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the database cannot be read.
    pub fn list_relay_repairs(&self) -> Result<Vec<RelayRepairJob>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.id, r.message_id, r.attachment_index, r.relay_spec, r.attachment_handle,
                    r.next_check_ms, r.last_result, r.expires_at_ms,
                    s.relay_spec, s.revision, s.last_result
             FROM relay_repairs r LEFT JOIN relay_repair_standbys s ON s.job_id = r.id
             ORDER BY r.next_check_ms, r.id",
        )?;
        let rows = stmt.query_map([], |row| {
            let attachment_index: i64 = row.get(2)?;
            let next_check_ms: i64 = row.get(5)?;
            Ok(RelayRepairJob {
                id: row.get(0)?,
                message_id: row.get(1)?,
                attachment_index: usize::try_from(attachment_index)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(2, attachment_index))?,
                relay_spec: row.get(3)?,
                attachment_handle: row.get(4)?,
                next_check_ms: u64::try_from(next_check_ms)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(5, next_check_ms))?,
                last_result: row.get(6)?,
                expires_at_ms: row
                    .get::<_, Option<i64>>(7)?
                    .map(|date| {
                        u64::try_from(date)
                            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(7, date))
                    })
                    .transpose()?,
                standby_relay: row.get(8)?,
                standby_revision: row.get(9)?,
                standby_result: row.get(10)?,
            })
        })?;
        rows.collect::<rusqlite::Result<_>>().map_err(Into::into)
    }

    fn repair_grant_matches(conn: &Connection, job: &RelayRepairJob) -> Result<bool> {
        let index = i64::try_from(job.attachment_index)
            .map_err(|_| VaultError::InvalidInput("attachment index out of range".into()))?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_repairs r
             LEFT JOIN relay_repair_standbys s ON s.job_id = r.id
             WHERE r.id = ?1 AND r.message_id = ?2 AND r.attachment_index = ?3
               AND r.relay_spec = ?4 AND r.attachment_handle = ?5
               AND s.revision IS ?6 AND s.relay_spec IS ?7)",
            params![
                job.id,
                job.message_id,
                index,
                job.relay_spec,
                job.attachment_handle,
                job.standby_revision,
                job.standby_relay
            ],
            |row| row.get(0),
        )?)
    }

    /// Check the exact file, source and standby approval between transfers.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn has_repair_standby(&self, job: &RelayRepairJob) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(job.standby_relay.is_some() && Self::repair_grant_matches(&conn, job)?)
    }

    /// Arm an empty slot or clear its current grant. Returns false on a
    /// stale or conflicting change. No change to the ordinary probe time.
    ///
    /// # Errors
    /// Returns an error on a database failure.
    pub fn set_repair_standby(&self, job: &RelayRepairJob, standby: Option<&str>) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if job.standby_relay.is_some() == standby.is_some()
            || standby.is_some_and(|pin| pin.is_empty() || pin == job.relay_spec)
            || !Self::repair_grant_matches(&tx, job)?
        {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO relay_repair_standbys(job_id, revision, relay_spec, last_result)
             VALUES (?1, 1, ?2, ?3) ON CONFLICT(job_id) DO UPDATE SET revision = revision + 1,
                    relay_spec = excluded.relay_spec, last_result = excluded.last_result",
            params![job.id, standby, standby.map(|_| "waiting")],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Record an unsuccessful attempt only if this exact approval is still active.
    ///
    /// # Errors
    /// Returns an error on a database failure.
    pub fn record_repair_standby(&self, job: &RelayRepairJob, outcome: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE relay_repair_standbys SET last_result = ?4
             WHERE job_id = ?1 AND revision = ?2 AND relay_spec = ?3",
            params![job.id, job.standby_revision, job.standby_relay, outcome],
        )?;
        Ok(())
    }

    /// After verified handoff, retarget the existing schedule and consume its
    /// standby authority in one transaction. A stale grant changes nothing.
    ///
    /// # Errors
    /// Returns an error on invalid timestamps or a database failure.
    pub fn promote_repair_standby(
        &self,
        job: &RelayRepairJob,
        next_check_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool> {
        let Some(standby) = job.standby_relay.as_deref() else {
            return Ok(false);
        };
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::repair_grant_matches(&tx, job)? {
            return Ok(false);
        }
        tx.execute(
            "UPDATE relay_repairs SET relay_spec = ?2, last_result = 'handoff_confirmed',
                    next_check_ms = ?3, expires_at_ms = ?4 WHERE id = ?1",
            params![
                job.id,
                standby,
                u64_to_sql(next_check_ms, "next_check_ms")?,
                expires_at_ms
                    .map(|ms| u64_to_sql(ms, "expires_at_ms"))
                    .transpose()?
            ],
        )?;
        tx.execute(
            "UPDATE relay_repair_standbys SET revision = revision + 1, relay_spec = NULL,
                    last_result = NULL WHERE job_id = ?1",
            [job.id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Checks whether this specific consent still exists.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the database cannot be read.
    pub fn has_relay_repair(&self, id: i64) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_repairs WHERE id = ?1)",
            [id],
            |row| row.get(0),
        )?)
    }

    /// Reserves the next retry time and records a local outcome if consent still exists.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the write failed or the timestamp is out of range.
    pub fn record_relay_repair(
        &self,
        id: i64,
        next_check_ms: u64,
        outcome: &str,
        expires_at_ms: Option<u64>,
    ) -> Result<()> {
        let next_check_ms = u64_to_sql(next_check_ms, "next_check_ms")?;
        let expires_at_ms = expires_at_ms
            .map(|value| u64_to_sql(value, "expires_at_ms"))
            .transpose()?;
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE relay_repairs SET next_check_ms = ?2, last_result = ?3, expires_at_ms = ?4 WHERE id = ?1",
            params![id, next_check_ms, outcome, expires_at_ms],
        )?;
        Ok(())
    }

    /// Cancels a schedule by its local ID.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the deletion fails.
    pub fn cancel_relay_repair(&self, id: i64) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.execute("DELETE FROM relay_repairs WHERE id = ?1", [id])? != 0)
    }

    /// Lists saved personal Discord channels as `(guild_id, channel_id, label)`.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot be read.
    pub fn list_discord_archives(&self) -> Result<Vec<(String, String, String)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT guild_id, channel_id, label FROM discord_archives
             ORDER BY label COLLATE NOCASE, guild_id, channel_id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Returns the stored payload bytes counted against the personal archive allowance.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot be read.
    pub fn discord_archive_payload_bytes(&self) -> Result<i64> {
        Ok(self.lock_conn()?.query_row(
            "SELECT COALESCE(SUM(length(archive)), 0) FROM discord_archives",
            [],
            |row| row.get(0),
        )?)
    }

    /// Reads the encrypted vault's archive payload for one saved channel.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot be read.
    pub fn get_discord_archive(&self, guild_id: &str, channel_id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT archive FROM discord_archives WHERE guild_id = ?1 AND channel_id = ?2",
                params![guild_id, channel_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Resume signing only for the same selection within a day of interruption.
    ///
    /// # Errors
    /// Returns a vault error if the retry buffer cannot be read or cleared.
    pub fn discord_import_progress(
        &self,
        selection: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<(u64, Vec<u8>)>> {
        let conn = self.lock_conn()?;
        let now_ms = u64_to_sql(now_ms, "Discord import time")?;
        conn.execute(
            "DELETE FROM discord_import_progress
             WHERE selection != ?1 OR observed_ms NOT BETWEEN ?2 AND ?3",
            params![selection, now_ms.saturating_sub(86_400_000), now_ms],
        )?;
        conn.query_row(
            "SELECT observed_ms, proofs FROM discord_import_progress WHERE selection = ?1",
            params![selection],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .map(|(stamp, proofs)| Ok((sql_to_u64(stamp, "Discord import time")?, proofs)))
        .transpose()
    }

    /// Save a bounded prefix of local observation signatures in the encrypted vault.
    ///
    /// # Errors
    /// Returns a vault error on an invalid length or failed write.
    pub fn checkpoint_discord_import(
        &self,
        selection: &[u8; 32],
        observed_ms: u64,
        proofs: &[u8],
    ) -> Result<()> {
        self.lock_conn()?.execute(
            "INSERT OR REPLACE INTO discord_import_progress (slot, selection, observed_ms, proofs)
             VALUES (1, ?1, ?2, ?3)",
            params![
                selection,
                u64_to_sql(observed_ms, "Discord import time")?,
                proofs
            ],
        )?;
        Ok(())
    }

    /// Discard an uncommitted import after validation or storage failure.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot remove the checkpoint.
    pub fn discard_discord_import(&self) -> Result<()> {
        self.lock_conn()?
            .execute("DELETE FROM discord_import_progress", [])?;
        Ok(())
    }

    /// Replaces one personal archive atomically within the vault's archive allowance.
    ///
    /// # Errors
    /// Returns an error if storing the archive would exceed the channel or byte limit,
    /// or the database cannot commit the update.
    pub fn put_discord_archive(
        &self,
        guild_id: &str,
        channel_id: &str,
        label: &str,
        archive: &[u8],
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (channels, bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(archive)), 0) FROM discord_archives
             WHERE guild_id != ?1 OR channel_id != ?2",
            params![guild_id, channel_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let archive_bytes =
            i64::try_from(archive.len()).map_err(|_| VaultError::CounterOverflow)?;
        if channels >= DISCORD_ARCHIVE_CHANNEL_LIMIT
            || archive_bytes > DISCORD_ARCHIVE_STORAGE_LIMIT.saturating_sub(bytes)
        {
            return Err(VaultError::ArchiveStorageFull);
        }
        tx.execute(
            "INSERT INTO discord_archives (guild_id, channel_id, label, archive) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(guild_id, channel_id) DO UPDATE SET label = excluded.label, archive = excluded.archive",
            params![guild_id, channel_id, label, archive],
        )?;
        tx.execute("DELETE FROM discord_import_progress", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Reads the local reimport exclusions for this Discord channel.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot be read.
    pub fn discord_archive_erasure_markers(
        &self,
        guild_id: &str,
        channel_id: &str,
    ) -> Result<BTreeSet<Vec<u8>>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT message_marker FROM discord_archive_erasures
             WHERE guild_id = ?1 AND channel_id = ?2",
        )?;
        let rows = stmt.query_map(params![guild_id, channel_id], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Commits the shortened archive and its reimport exclusion together.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot commit the removal.
    pub fn erase_discord_archive_message(
        &self,
        guild_id: &str,
        channel_id: &str,
        marker: &[u8; 32],
        archive: &[u8],
    ) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE discord_archives SET archive = ?3 WHERE guild_id = ?1 AND channel_id = ?2",
            params![guild_id, channel_id, archive],
        )?;
        if updated == 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT OR IGNORE INTO discord_archive_erasures (guild_id, channel_id, message_marker)
             VALUES (?1, ?2, ?3)",
            params![guild_id, channel_id, marker],
        )?;
        tx.execute("DELETE FROM discord_import_progress", [])?;
        tx.commit()?;
        Ok(true)
    }

    /// Removes one saved personal channel archive.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot commit the removal.
    pub fn delete_discord_archive(&self, guild_id: &str, channel_id: &str) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = tx.execute(
            "DELETE FROM discord_archives WHERE guild_id = ?1 AND channel_id = ?2",
            params![guild_id, channel_id],
        )? != 0;
        tx.execute("DELETE FROM discord_import_progress", [])?;
        tx.commit()?;
        Ok(removed)
    }

    // -------------------------------------------------------------------------
    // 1. local_account & local_seq_floor
    // -------------------------------------------------------------------------

    fn initialize_local_account(
        conn: &mut Connection,
        account: &LocalAccountRecord,
        initial_prekeys: &[PreKeyRecord],
        signer: Option<&wbg_crypto::IdentityKeyPair>,
    ) -> Result<()> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let has_account: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_account WHERE singleton_id = 1)",
            [],
            |row| row.get(0),
        )?;
        if has_account {
            return Err(VaultError::AlreadyExists);
        }
        for prekey in initial_prekeys {
            Self::write_prekey(&tx, prekey)?;
        }
        Self::write_local_account(&tx, account)?;
        if let Some(signer) = signer {
            local_device::issue(&tx, &account.account_id, signer)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Inserts or replaces the singleton `local_account` row.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on integer conversion or `SQLCipher` write failure.
    pub fn put_local_account(&self, account: &LocalAccountRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::write_local_account(&conn, account)
    }

    fn write_local_account(conn: &Connection, account: &LocalAccountRecord) -> Result<()> {
        let seq_floor = u64_to_sql(account.local_seq_floor, "local_seq_floor")?;
        let created_at = u64_to_sql(account.created_at_ms, "created_at_ms")?;
        conn.execute(
            "INSERT INTO local_account (
                singleton_id, account_id, alias, identity_seed_or_keys_blob,
                route_secret_blob, local_seq_floor, created_at_ms
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(singleton_id) DO UPDATE SET
                account_id = excluded.account_id,
                alias = excluded.alias,
                identity_seed_or_keys_blob = excluded.identity_seed_or_keys_blob,
                route_secret_blob = excluded.route_secret_blob,
                local_seq_floor = excluded.local_seq_floor,
                created_at_ms = excluded.created_at_ms",
            params![
                account.account_id,
                account.alias,
                account.identity_seed_or_keys_blob,
                account.route_secret_blob,
                seq_floor,
                created_at,
            ],
        )?;
        Ok(())
    }

    /// Reads the singleton `local_account` row if initialized.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read or column conversion failure.
    pub fn get_local_account(&self) -> Result<Option<LocalAccountRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(LOCAL_ACCOUNT_SELECT, [], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .optional()?;

        row.map(
            |(account_id, alias, identity_blob, route_blob, seq_i64, created_i64)| {
                Ok(LocalAccountRecord {
                    account_id,
                    alias,
                    identity_seed_or_keys_blob: identity_blob,
                    route_secret_blob: route_blob,
                    local_seq_floor: sql_to_u64(seq_i64, "local_seq_floor")?,
                    created_at_ms: sql_to_u64(created_i64, "created_at_ms")?,
                })
            },
        )
        .transpose()
    }

    /// Updates the local account display alias.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoLocalAccount`] if no local account exists.
    pub fn update_local_alias(&self, alias: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE local_account SET alias = ?1 WHERE singleton_id = 1",
            params![alias],
        )?;
        if changed == 0 {
            return Err(VaultError::NoLocalAccount);
        }
        Ok(())
    }

    /// Updates the local account inbound route secret blob.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoLocalAccount`] if no local account exists.
    pub fn update_local_route_secret(&self, route_secret_blob: &[u8]) -> Result<()> {
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE local_account SET route_secret_blob = ?1 WHERE singleton_id = 1",
            params![route_secret_blob],
        )?;
        if changed == 0 {
            return Err(VaultError::NoLocalAccount);
        }
        Ok(())
    }

    /// Reads the current persisted `local_seq_floor` from `local_account`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoLocalAccount`] if no local account exists.
    pub fn local_seq_floor(&self) -> Result<u64> {
        let conn = self.lock_conn()?;
        let raw: Option<i64> = conn
            .query_row(
                "SELECT local_seq_floor FROM local_account WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let val = raw.ok_or(VaultError::NoLocalAccount)?;
        sql_to_u64(val, "local_seq_floor")
    }

    /// Atomically increments `local_seq_floor` by `1` and returns the newly allocated sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoLocalAccount`] if no local account exists, or
    /// [`VaultError::CounterOverflow`] on integer overflow.
    pub fn next_local_seq(&self) -> Result<u64> {
        self.bump_local_seq_floor(1)
    }

    /// Atomically adds `delta` to `local_seq_floor` and returns the new value.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NoLocalAccount`] if no local account exists, or
    /// [`VaultError::CounterOverflow`] on integer overflow.
    pub fn bump_local_seq_floor(&self, delta: u64) -> Result<u64> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current_i64: Option<i64> = tx
            .query_row(
                "SELECT local_seq_floor FROM local_account WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let current = sql_to_u64(
            current_i64.ok_or(VaultError::NoLocalAccount)?,
            "local_seq_floor",
        )?;
        let updated = current
            .checked_add(delta)
            .ok_or(VaultError::CounterOverflow)?;
        let updated_i64 = u64_to_sql(updated, "local_seq_floor")?;
        tx.execute(
            "UPDATE local_account SET local_seq_floor = ?1 WHERE singleton_id = 1",
            params![updated_i64],
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Commits a range of outbound call sequences for one canonical wire room.
    /// A restarted endpoint skips the remaining numbers of any prior reservation.
    ///
    /// # Errors
    /// Returns an error on database failure or if the exact browser sequence range is exhausted.
    pub fn reserve_call_sequences(&self, wire_room_id: &str) -> Result<RangeInclusive<u64>> {
        let key = blake3::derive_key("wbg.v0.vault-call-counter-room", wire_room_id.as_bytes());
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<i64> = tx
            .query_row(
                "SELECT reserved_through FROM call_sequence_reservations WHERE room_key = ?1",
                [key.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let floor = stored
            .map(|value| sql_to_u64(value, "call sequence"))
            .transpose()?
            .unwrap_or(FIRST_DURABLE_CALL_SEQ - 1);
        let last = floor
            .checked_add(CALL_SEQ_RESERVATION)
            .filter(|last| *last <= MAX_CALL_SEQ)
            .ok_or(VaultError::CounterOverflow)?;
        tx.execute(
            "INSERT INTO call_sequence_reservations (room_key, reserved_through) VALUES (?1, ?2)
             ON CONFLICT(room_key) DO UPDATE SET reserved_through = excluded.reserved_through",
            params![key.as_slice(), u64_to_sql(last, "call sequence")?],
        )?;
        tx.commit()?;
        Ok(floor + 1..=last)
    }

    // -------------------------------------------------------------------------
    // 2. prekeys (with atomic consume_one_time_prekey)
    // -------------------------------------------------------------------------

    /// Inserts or updates a signed or one-time X3DH prekey record.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on `SQLCipher` failure.
    pub fn put_prekey(&self, prekey: &PreKeyRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::write_prekey(&conn, prekey)
    }

    fn write_prekey(conn: &Connection, prekey: &PreKeyRecord) -> Result<()> {
        conn.execute(
            "INSERT INTO prekeys (kind, prekey_id, secret_bytes, public_bytes, sig_bytes, consumed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(kind, prekey_id) DO UPDATE SET
                secret_bytes = excluded.secret_bytes,
                public_bytes = excluded.public_bytes,
                sig_bytes = excluded.sig_bytes,
                consumed = excluded.consumed",
            params![
                prekey.kind.as_str(),
                i64::from(prekey.prekey_id),
                prekey.secret_bytes,
                prekey.public_bytes,
                prekey.sig_bytes,
                bool_to_sql(prekey.consumed),
            ],
        )?;
        Ok(())
    }

    /// Fetches a specific prekey by `(kind, prekey_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_prekey(&self, kind: PreKeyKind, prekey_id: u32) -> Result<Option<PreKeyRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT kind, prekey_id, secret_bytes, public_bytes, sig_bytes, consumed
                 FROM prekeys WHERE kind = ?1 AND prekey_id = ?2",
                params![kind.as_str(), i64::from(prekey_id)],
                read_prekey_tuple,
            )
            .optional()?;
        row.map(tuple_to_prekey).transpose()
    }

    /// Returns the most recent unconsumed signed prekey (highest `prekey_id`).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn latest_signed_prekey(&self) -> Result<Option<PreKeyRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT kind, prekey_id, secret_bytes, public_bytes, sig_bytes, consumed
                 FROM prekeys
                 WHERE kind = 'signed' AND consumed = 0
                 ORDER BY prekey_id DESC LIMIT 1",
                [],
                read_prekey_tuple,
            )
            .optional()?;
        row.map(tuple_to_prekey).transpose()
    }

    /// Lists all unconsumed one-time prekeys ordered by `prekey_id ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_unconsumed_one_time_prekeys(&self) -> Result<Vec<PreKeyRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, prekey_id, secret_bytes, public_bytes, sig_bytes, consumed
             FROM prekeys
             WHERE kind = 'one_time' AND consumed = 0
             ORDER BY prekey_id ASC",
        )?;
        let rows = stmt.query_map([], read_prekey_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_prekey(row?)?);
        }
        Ok(out)
    }

    /// Lists all prekeys (`signed` and `one_time`) in deterministic order.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_prekeys(&self) -> Result<Vec<PreKeyRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT kind, prekey_id, secret_bytes, public_bytes, sig_bytes, consumed
             FROM prekeys ORDER BY kind ASC, prekey_id ASC",
        )?;
        let rows = stmt.query_map([], read_prekey_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_prekey(row?)?);
        }
        Ok(out)
    }

    /// Atomically marks `one_time` prekey `prekey_id` as consumed and returns its
    /// secret material once.
    ///
    /// Subsequent calls for the same `prekey_id` return `Ok(None)`, preventing
    /// one-time prekey reuse across concurrent or replayed X3DH handshakes.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] if the transaction fails.
    pub fn consume_one_time_prekey(&self, prekey_id: u32) -> Result<Option<PreKeyRecord>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                "SELECT kind, prekey_id, secret_bytes, public_bytes, sig_bytes, consumed
                 FROM prekeys
                 WHERE kind = 'one_time' AND prekey_id = ?1 AND consumed = 0",
                params![i64::from(prekey_id)],
                read_prekey_tuple,
            )
            .optional()?;

        let Some(raw) = row else {
            tx.commit()?;
            return Ok(None);
        };

        let mut record = tuple_to_prekey(raw)?;
        if !Self::clear_one_time_prekey(&tx, prekey_id)? {
            tx.commit()?;
            return Ok(None);
        }
        tx.commit()?;
        record.consumed = true;
        Ok(Some(record))
    }

    fn clear_one_time_prekey(conn: &Connection, prekey_id: u32) -> Result<bool> {
        let empty_secret: [u8; 0] = [];
        Ok(conn.execute(
            "UPDATE prekeys SET consumed = 1, secret_bytes = ?1
             WHERE kind = 'one_time' AND prekey_id = ?2 AND consumed = 0",
            params![empty_secret.as_slice(), i64::from(prekey_id)],
        )? != 0)
    }

    // -------------------------------------------------------------------------
    // 3. contacts
    // -------------------------------------------------------------------------

    /// Inserts or updates a peer `ContactRecord`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database write failure.
    pub fn upsert_contact(&self, contact: &ContactRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::write_contact(&conn, contact)
    }

    fn write_contact(conn: &Connection, contact: &ContactRecord) -> Result<()> {
        let updated_at = u64_to_sql(contact.updated_at_ms, "updated_at_ms")?;
        conn.execute(
            "INSERT INTO contacts (
                contact_id, alias, descriptor_cbor, safety_code,
                verified, route_blob, dht_record_cap_opt, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(contact_id) DO UPDATE SET
                alias = excluded.alias,
                descriptor_cbor = excluded.descriptor_cbor,
                safety_code = excluded.safety_code,
                verified = excluded.verified,
                route_blob = excluded.route_blob,
                dht_record_cap_opt = excluded.dht_record_cap_opt,
                updated_at_ms = excluded.updated_at_ms",
            params![
                contact.contact_id,
                contact.alias,
                contact.descriptor_cbor,
                contact.safety_code,
                bool_to_sql(contact.verified),
                contact.route_blob,
                contact.dht_record_cap_opt,
                updated_at,
            ],
        )?;
        Ok(())
    }

    /// Fetches a single contact by `contact_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_contact(&self, contact_id: &str) -> Result<Option<ContactRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT contact_id, alias, descriptor_cbor, safety_code,
                        verified, route_blob, dht_record_cap_opt, updated_at_ms
                 FROM contacts WHERE contact_id = ?1",
                params![contact_id],
                read_contact_tuple,
            )
            .optional()?;
        row.map(tuple_to_contact).transpose()
    }

    /// Lists all contacts ordered by `alias ASC, contact_id ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_contacts(&self) -> Result<Vec<ContactRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT contact_id, alias, descriptor_cbor, safety_code,
                    verified, route_blob, dht_record_cap_opt, updated_at_ms
             FROM contacts ORDER BY alias ASC, contact_id ASC",
        )?;
        let rows = stmt.query_map([], read_contact_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_contact(row?)?);
        }
        Ok(out)
    }

    /// Read a name override for the local contact view, never a peer endpoint.
    ///
    /// # Errors
    /// Returns an error if the encrypted vault cannot be read.
    pub fn contact_display_name(&self, id: &str) -> Result<Option<String>> {
        let conn = self.lock_conn()?;
        Self::display_name_in(&conn, id)
    }

    fn display_name_in(conn: &Connection, id: &str) -> Result<Option<String>> {
        Ok(conn
            .query_row(
                "SELECT name FROM contact_display_names WHERE contact_id=?1",
                [id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Read all local overrides in one query for the unlocked contact list.
    ///
    /// # Errors
    /// Returns an error if the encrypted vault cannot be read.
    pub fn contact_display_names(&self) -> Result<BTreeMap<String, String>> {
        let conn = self.lock_conn()?;
        let mut query = conn.prepare("SELECT contact_id, name FROM contact_display_names")?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Set or clear a local name only while the displayed name still matches.
    /// A removed, blocked or changed contact returns false. No identity,
    /// verification, session, or route data is rewritten.
    ///
    /// # Errors
    /// Rejects an invalid name or an inaccessible vault.
    pub fn set_contact_display_name(
        &self,
        id: &str,
        expected: &str,
        name: Option<&str>,
    ) -> Result<bool> {
        if name.is_some_and(|s| !valid_display_name(s)) {
            return Err(VaultError::InvalidInput(
                "invalid contact display name".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let alias: Option<String> = tx
            .query_row(
                "SELECT c.alias FROM contacts c LEFT JOIN contact_display_names n USING(contact_id)
             WHERE c.contact_id=?1 AND COALESCE(n.name,c.alias)=?2
             AND NOT EXISTS (SELECT 1 FROM blocked_dm_contacts WHERE contact_id=?1)
             AND NOT EXISTS (SELECT 1 FROM removed_dm_contacts WHERE contact_id=?1)",
                params![id, expected],
                |row| row.get(0),
            )
            .optional()?;
        let Some(alias) = alias else {
            return Ok(false);
        };
        if let Some(name) = name.filter(|s| *s != alias) {
            tx.execute(
                "INSERT INTO contact_display_names(contact_id,name) VALUES(?1,?2)
                ON CONFLICT(contact_id) DO UPDATE SET name=excluded.name",
                params![id, name],
            )?;
        } else {
            tx.execute(
                "DELETE FROM contact_display_names WHERE contact_id=?1",
                [id],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Return the outgoing DM policy. An unconfigured vault retains its original behavior.
    ///
    /// # Errors
    /// Returns an error if the policy cannot be read.
    pub fn require_verified_contacts(&self) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT COALESCE((SELECT require_verified FROM dm_verification_policy WHERE singleton = 1), 0)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Persist the outgoing DM policy inside this encrypted vault.
    ///
    /// # Errors
    /// Returns an error if the preference could not be committed.
    pub fn set_require_verified_contacts(&self, required: bool) -> Result<()> {
        self.lock_conn()?.execute(
            "INSERT INTO dm_verification_policy VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE SET require_verified = excluded.require_verified",
            params![required],
        )?;
        Ok(())
    }

    /// Whether this vault has withdrawn its public handles. A false value
    /// still requires the daemon's separate publication opt-in.
    ///
    /// # Errors
    /// Returns an error if the preference cannot be read.
    pub fn handles_withdrawn(&self) -> Result<bool> {
        Ok(self.lock_conn()?.query_row(
            "SELECT COALESCE((SELECT withdrawn FROM public_handle_policy WHERE singleton = 1), 0)",
            [],
            |row| row.get(0),
        )?)
    }

    /// Changes the withdrawal preference without clearing any pending targets.
    ///
    /// # Errors
    /// Returns an error if the change cannot be committed.
    pub fn set_handles_withdrawn(&self, withdrawn: bool) -> Result<()> {
        self.lock_conn()?.execute(
            "INSERT INTO public_handle_policy (singleton, withdrawn) VALUES (1, ?1)
             ON CONFLICT(singleton) DO UPDATE SET withdrawn = excluded.withdrawn",
            [withdrawn],
        )?;
        Ok(())
    }

    /// Reserve a destination before publishing to it. Keep the exact canonical
    /// handle and authenticated relay pin so a key change cannot redirect withdrawal.
    ///
    /// # Errors
    /// Rejects malformed or oversized entries, a 65th distinct pair, or a failed write.
    pub fn remember_handle_target(&self, address: &str, peer_spec: &str) -> Result<()> {
        let valid_pair = |value: &str, separator: char| {
            value.len() <= 512
                && !value.chars().any(char::is_control)
                && value.split_once(separator).is_some_and(|(left, right)| {
                    !left.is_empty() && !right.is_empty() && !right.contains(separator)
                })
        };
        if !valid_pair(address, '@') || !valid_pair(peer_spec, '#') {
            return Err(VaultError::InvalidInput(
                "invalid public handle target".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A retry still succeeds at capacity. No previous destination is evicted.
        let others: i64 = tx.query_row(
            "SELECT COUNT(*) FROM public_handle_targets WHERE address <> ?1 OR peer_spec <> ?2",
            [address, peer_spec],
            |row| row.get(0),
        )?;
        if others >= 64 {
            return Err(VaultError::InvalidInput(
                "public handle target limit reached".into(),
            ));
        }
        tx.execute(
            "INSERT INTO public_handle_targets (address, peer_spec) VALUES (?1, ?2)
             ON CONFLICT(address, peer_spec) DO NOTHING",
            [address, peer_spec],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Lists known publication destinations in stable handle and relay order.
    ///
    /// # Errors
    /// Returns an error if the encrypted list cannot be read.
    pub fn handle_targets(&self) -> Result<Vec<(String, String)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT address, peer_spec FROM public_handle_targets ORDER BY address, peer_spec",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Remove only the exact destination that acknowledged a withdrawal.
    ///
    /// # Errors
    /// Returns an error if the deletion cannot be committed.
    pub fn forget_handle_target(&self, address: &str, peer_spec: &str) -> Result<()> {
        self.lock_conn()?.execute(
            "DELETE FROM public_handle_targets WHERE address = ?1 AND peer_spec = ?2",
            [address, peer_spec],
        )?;
        Ok(())
    }

    /// Lists the contacts whose desktop and sound alerts are muted in this vault.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn muted_dm_alerts(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        Self::read_muted_dm_alerts(&conn)
    }

    /// Changes one DM alert preference and returns the committed list of muted contacts.
    ///
    /// # Errors
    /// Returns an error on database failure.
    pub fn set_dm_alerts_muted(&self, contact_id: &str, muted: bool) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        let tx = conn.unchecked_transaction()?;
        if muted {
            tx.execute(
                "INSERT INTO muted_dm_alerts (contact_id) VALUES (?1)
                 ON CONFLICT(contact_id) DO NOTHING",
                params![contact_id],
            )?;
        } else {
            tx.execute(
                "DELETE FROM muted_dm_alerts WHERE contact_id = ?1",
                params![contact_id],
            )?;
        }
        let contacts = Self::read_muted_dm_alerts(&tx)?;
        tx.commit()?;
        Ok(contacts)
    }

    fn read_muted_dm_alerts(conn: &Connection) -> Result<Vec<String>> {
        let mut stmt =
            conn.prepare("SELECT contact_id FROM muted_dm_alerts ORDER BY contact_id")?;
        let contacts = stmt.query_map([], |row| row.get(0))?;
        Ok(contacts.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Checks whether direct messages with this contact are blocked in this vault.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn dm_blocked(&self, contact_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blocked_dm_contacts WHERE contact_id = ?1)",
            [contact_id],
            |row| row.get(0),
        )?)
    }

    /// Lists blocked DM contacts in stable account ID order.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn blocked_dm_contacts(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        Self::read_blocked_dm_contacts(&conn)
    }

    fn read_blocked_dm_contacts(conn: &Connection) -> Result<Vec<String>> {
        let mut stmt =
            conn.prepare("SELECT contact_id FROM blocked_dm_contacts ORDER BY contact_id")?;
        let contacts = stmt.query_map([], |row| row.get(0))?;
        Ok(contacts.collect::<rusqlite::Result<_>>()?)
    }

    /// Changes only this DM block, preserving sessions, history and queued messages.
    ///
    /// # Errors
    /// Rejects unblocking a removed contact or a database failure.
    pub fn set_dm_blocked(&self, contact_id: &str, blocked: bool) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        let tx = conn.unchecked_transaction()?;
        if blocked {
            tx.execute(
                "INSERT INTO blocked_dm_contacts (contact_id) VALUES (?1)
                 ON CONFLICT(contact_id) DO NOTHING",
                [contact_id],
            )?;
            tx.execute(
                "DELETE FROM pending_dm_edits WHERE sender_id = ?1",
                [contact_id],
            )?;
        } else {
            // Enforce the restore step even without SQLite foreign key checks.
            if Self::read_dm_removed(&tx, contact_id)? {
                return Err(VaultError::InvalidInput(
                    "restore the contact before unblocking direct messages".into(),
                ));
            }
            tx.execute(
                "DELETE FROM blocked_dm_contacts WHERE contact_id = ?1",
                [contact_id],
            )?;
        }
        let contacts = Self::read_blocked_dm_contacts(&tx)?;
        tx.commit()?;
        Ok(contacts)
    }

    /// Returns removed contact IDs and current aliases for the restore list.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn removed_dm_contacts(&self) -> Result<BTreeMap<String, String>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT r.contact_id, c.alias FROM removed_dm_contacts r
             JOIN contacts c ON c.contact_id = r.contact_id",
        )?;
        let contacts = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(contacts.collect::<rusqlite::Result<_>>()?)
    }

    /// Checks whether this contact is hidden from the active DM list.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn dm_removed(&self, contact_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Self::read_dm_removed(&conn, contact_id)
    }

    fn read_dm_removed(conn: &Connection, contact_id: &str) -> Result<bool> {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM removed_dm_contacts WHERE contact_id = ?1)",
            [contact_id],
            |row| row.get(0),
        )?)
    }

    /// Hides a blocked contact or restores it with the DM block still in place.
    /// Neither change touches the contact, session or message records.
    ///
    /// # Errors
    /// Rejects removal without an existing DM block or a database failure.
    pub fn set_dm_removed(&self, contact_id: &str, removed: bool) -> Result<()> {
        let conn = self.lock_conn()?;
        let tx = conn.unchecked_transaction()?;
        if removed {
            let changed = tx.execute(
                "INSERT INTO removed_dm_contacts (contact_id)
                 SELECT contact_id FROM blocked_dm_contacts WHERE contact_id = ?1
                 ON CONFLICT(contact_id) DO NOTHING",
                [contact_id],
            )?;
            if changed == 0 && !Self::read_dm_removed(&tx, contact_id)? {
                return Err(VaultError::InvalidInput(
                    "block direct messages before removing the contact".into(),
                ));
            }
        } else {
            tx.execute(
                "DELETE FROM removed_dm_contacts WHERE contact_id = ?1",
                [contact_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reads this vault's local DM expiry policy.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn dm_retention(&self) -> Result<DmRetention> {
        let conn = self.lock_conn()?;
        Self::read_dm_retention(&conn, Self::timer_now(&conn)?)
    }

    fn timer_now(conn: &Connection) -> Result<u64> {
        let now = conn.query_row("SELECT unixepoch() * 1000", [], |row| row.get(0))?;
        sql_to_u64(now, "DM timer clock")
    }

    /// Return the local DM deadline and current policy revision together.
    ///
    /// # Errors
    /// Returns an error if the timer or policy tables cannot be read.
    pub fn dm_deadline(&self, message_id: &str) -> Result<Option<(u64, u64)>> {
        let conn = self.lock_conn()?;
        let timer: Option<(i64, i64)> = conn
            .query_row(
                "SELECT e.expires_at_ms, r.revision FROM dm_expirations e
                 CROSS JOIN dm_retention_revision r
                 WHERE e.message_id = ?1 AND r.singleton = 1",
                [message_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        timer
            .map(|(deadline, revision)| {
                Ok((
                    sql_to_u64(deadline, "DM deadline")?,
                    sql_to_u64(revision, "DM timer revision")?,
                ))
            })
            .transpose()
    }

    fn read_dm_retention(conn: &Connection, as_of_ms: u64) -> Result<DmRetention> {
        let revision = conn.query_row(
            "SELECT revision FROM dm_retention_revision WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?;
        let revision = sql_to_u64(revision, "DM timer revision")?;
        let mut stmt = conn.prepare("SELECT contact_id, days FROM dm_retention")?;
        let days = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(DmRetention {
            revision,
            as_of_ms,
            days,
        })
    }

    /// Sets a local timer prospectively. Zero cancels only future deadlines
    /// for this contact. A stale review changes nothing and returns `None`.
    ///
    /// # Errors
    /// Rejects invalid intervals, unavailable contacts and database failures.
    pub fn set_dm_retention(
        &self,
        contact_id: &str,
        days: u8,
        revision: u64,
    ) -> Result<Option<DmRetention>> {
        if !matches!(days, 0 | 1 | 7 | 30) {
            return Err(VaultError::InvalidInput(
                "invalid DM history lifetime".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE dm_retention_revision SET revision = revision + 1
             WHERE singleton = 1 AND revision = ?1",
            [u64_to_sql(revision, "DM timer revision")?],
        )? == 0
        {
            return Ok(None);
        }
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE contact_id = ?1)
             AND NOT EXISTS(SELECT 1 FROM removed_dm_contacts WHERE contact_id = ?1)",
            [contact_id],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(VaultError::NotFound("contact".into()));
        }
        let as_of_ms = Self::timer_now(&tx)?;
        if days == 0 {
            tx.execute(
                "DELETE FROM dm_retention WHERE contact_id = ?1",
                [contact_id],
            )?;
            // The insert trigger schedules whole-second deadlines. Keep due
            // rows blocking transfers until the next sweep redacts them.
            tx.execute(
                "DELETE FROM dm_expirations WHERE expires_at_ms > ?2
                 AND message_id IN
                 (SELECT message_id FROM messages WHERE scope_kind = 'dm' AND scope_id = ?1)",
                params![contact_id, u64_to_sql(as_of_ms, "DM timer clock")?],
            )?;
        } else {
            tx.execute(
                "INSERT INTO dm_retention (contact_id, days) VALUES (?1, ?2)
                 ON CONFLICT(contact_id) DO UPDATE SET days = excluded.days",
                params![contact_id, days],
            )?;
        }
        let saved = Self::read_dm_retention(&tx, as_of_ms)?;
        tx.commit()?;
        Ok(Some(saved))
    }

    #[cfg(test)]
    pub(crate) fn backdate_dm_expiration(&self, message_id: &str, deadline_ms: u64) {
        let conn = self.lock_conn().unwrap();
        let changed = conn
            .execute(
                "UPDATE dm_expirations SET expires_at_ms = ?2 WHERE message_id = ?1",
                params![message_id, i64::try_from(deadline_ms).unwrap()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// Reads the optional monitoring goal for a DM without changing placement.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn relay_copy_goal(&self, contact_id: &str) -> Result<Option<u8>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT copies FROM relay_copy_goals WHERE contact_id = ?1",
                [contact_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Lists only the DM contacts with an explicit relay copy goal.
    ///
    /// # Errors
    /// Returns an error on database read failure.
    pub fn relay_copy_goals(&self) -> Result<BTreeMap<String, u8>> {
        let conn = self.lock_conn()?;
        Self::read_relay_copy_goals(&conn)
    }

    fn read_relay_copy_goals(conn: &Connection) -> Result<BTreeMap<String, u8>> {
        let mut stmt = conn.prepare("SELECT contact_id, copies FROM relay_copy_goals")?;
        let goals = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(goals.collect::<rusqlite::Result<_>>()?)
    }

    /// Sets a DM monitoring goal or clears it with zero, returning all saved goals.
    ///
    /// # Errors
    /// Rejects unknown contacts, counts above 32 and database failures.
    pub fn set_relay_copy_goal(
        &self,
        contact_id: &str,
        copies: u8,
    ) -> Result<BTreeMap<String, u8>> {
        if copies > 32 {
            return Err(VaultError::InvalidInput(
                "relay copy goal must be between 0 and 32".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE contact_id = ?1)",
            [contact_id],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(VaultError::NotFound("contact".into()));
        }
        if copies == 0 {
            tx.execute(
                "DELETE FROM relay_copy_goals WHERE contact_id = ?1",
                [contact_id],
            )?;
        } else {
            tx.execute(
                "INSERT INTO relay_copy_goals (contact_id, copies) VALUES (?1, ?2)
                 ON CONFLICT(contact_id) DO UPDATE SET copies = excluded.copies",
                params![contact_id, copies],
            )?;
        }
        let goals = Self::read_relay_copy_goals(&tx)?;
        tx.commit()?;
        Ok(goals)
    }

    fn decode_router_key(key: &str) -> Result<[u8; 32]> {
        let mut raw = [0_u8; 32];
        if key.len() != 43
            || URL_SAFE_NO_PAD.decode_slice(key, &mut raw) != Ok(32)
            || URL_SAFE_NO_PAD.encode(raw) != key
        {
            return Err(VaultError::InvalidInput("invalid router key".into()));
        }
        Ok(raw)
    }

    /// Returns this vault's storage groups by router public key.
    /// A group neither authorizes a router nor establishes independent storage.
    ///
    /// # Errors
    /// Rejects unreadable, malformed or oversized group lists.
    pub fn relay_storage_groups(&self) -> Result<BTreeMap<String, u8>> {
        let conn = self.lock_conn()?;
        Self::read_relay_storage_groups(&conn)
    }

    fn read_relay_storage_groups(conn: &Connection) -> Result<BTreeMap<String, u8>> {
        let invalid = || VaultError::CorruptVault("invalid router storage groups".into());
        let mut stmt = conn.prepare("SELECT router_key, group_number FROM relay_storage_groups")?;
        let mut rows = stmt.query([])?;
        let mut groups = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let raw = row.get::<_, [u8; 32]>(0).map_err(|_| invalid())?;
            let group = row.get::<_, u8>(1).map_err(|_| invalid())?;
            if groups.len() >= MAX_RELAY_STORAGE_GROUP_ENTRIES
                || !(1..=32).contains(&group)
                || groups.insert(URL_SAFE_NO_PAD.encode(raw), group).is_some()
            {
                return Err(invalid());
            }
        }
        Ok(groups)
    }

    /// Sets a router's shared storage group (1–32), or clears it with zero.
    ///
    /// # Errors
    /// Rejects noncanonical router keys, invalid groups, a 129th entry,
    /// corrupt saved rows or a database failure.
    pub fn set_relay_storage_group(&self, key: &str, group: u8) -> Result<BTreeMap<String, u8>> {
        let raw = Self::decode_router_key(key)?;
        if group > 32 {
            return Err(VaultError::InvalidInput(
                "router storage group must be between 0 and 32".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut groups = Self::read_relay_storage_groups(&tx)?;
        if group == 0 {
            tx.execute(
                "DELETE FROM relay_storage_groups WHERE router_key = ?1",
                [raw],
            )?;
            groups.remove(key);
        } else {
            if groups.len() >= MAX_RELAY_STORAGE_GROUP_ENTRIES && !groups.contains_key(key) {
                return Err(VaultError::InvalidInput(
                    "at most 128 router storage group entries".into(),
                ));
            }
            tx.execute(
                "INSERT INTO relay_storage_groups (router_key, group_number) VALUES (?1, ?2)
                 ON CONFLICT(router_key) DO UPDATE SET group_number = excluded.group_number",
                params![raw, group],
            )?;
            groups.insert(key.to_owned(), group);
        }
        tx.commit()?;
        Ok(groups)
    }

    /// Lists ordered router keys for new DM uploads. An empty list means local only.
    /// Contacts without an entry use the device's normal placement policy.
    ///
    /// # Errors
    /// Returns an error on unreadable, orphaned or malformed placement records.
    pub fn relay_placements(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let conn = self.lock_conn()?;
        Self::read_relay_placements(&conn)
    }

    fn read_relay_placements(conn: &Connection) -> Result<BTreeMap<String, Vec<String>>> {
        let mut stmt = conn.prepare(
            "SELECT p.contact_id, p.router_keys, c.contact_id IS NOT NULL
             FROM relay_placements p LEFT JOIN contacts c ON c.contact_id = p.contact_id",
        )?;
        let mut rows = stmt.query([])?;
        let mut placements = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let packed: Vec<u8> = row.get(1)?;
            let mut seen = BTreeSet::new();
            if !row.get::<_, bool>(2)?
                || packed.len() > 32 * 32
                || !packed.len().is_multiple_of(32)
                || !packed.chunks_exact(32).all(|key| seen.insert(key))
            {
                return Err(VaultError::CorruptVault(
                    "invalid DM router placement".into(),
                ));
            }
            let keys = packed
                .chunks_exact(32)
                .map(|key| URL_SAFE_NO_PAD.encode(key))
                .collect();
            placements.insert(row.get(0)?, keys);
        }
        Ok(placements)
    }

    /// Contacts that require separate hosts and storage groups. Keep this
    /// preference while a contact is hidden so restoring it cannot relax it.
    ///
    /// # Errors
    /// Returns an error if the saved list cannot be read.
    pub fn relay_separate_contacts(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        Self::read_relay_separate_contacts(&conn)
    }

    fn read_relay_separate_contacts(conn: &Connection) -> Result<Vec<String>> {
        let mut stmt =
            conn.prepare("SELECT contact_id FROM relay_separate_contacts ORDER BY contact_id")?;
        let contacts = stmt.query_map([], |row| row.get(0))?;
        Ok(contacts.collect::<rusqlite::Result<_>>()?)
    }

    /// Check one DM's separation policy without loading the other contacts.
    ///
    /// # Errors
    /// Returns an error if the saved policy cannot be read.
    pub fn relay_separation_enabled(&self, contact_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM relay_separate_contacts WHERE contact_id = ?1)",
            [contact_id],
            |row| row.get(0),
        )?)
    }

    fn require_placement_contact(conn: &Connection, contact_id: &str) -> Result<()> {
        if !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE contact_id = ?1)
             AND NOT EXISTS(SELECT 1 FROM removed_dm_contacts WHERE contact_id = ?1)",
            [contact_id],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(VaultError::NotFound("contact".into()));
        }
        Ok(())
    }

    /// Change only the separation rule, preserving any ordered router list.
    ///
    /// # Errors
    /// Rejects unknown or removed contacts and database failures.
    pub fn set_relay_separation(&self, contact_id: &str, enabled: bool) -> Result<Vec<String>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_placement_contact(&tx, contact_id)?;
        tx.execute(
            if enabled {
                "INSERT INTO relay_separate_contacts(contact_id) VALUES (?1) ON CONFLICT DO NOTHING"
            } else {
                "DELETE FROM relay_separate_contacts WHERE contact_id = ?1"
            },
            [contact_id],
        )?;
        let saved = Self::read_relay_separate_contacts(&tx)?;
        tx.commit()?;
        Ok(saved)
    }

    /// Restricts a DM's new uploads to the given keys in order. Pass `None`
    /// to restore defaults or `Some(&[])` to keep uploads local.
    ///
    /// # Errors
    /// Rejects unknown or removed contacts, more than 32 keys, duplicates, noncanonical
    /// unpadded base64url keys, and database or integrity failures.
    pub fn set_relay_placement(
        &self,
        contact_id: &str,
        keys: Option<&[String]>,
    ) -> Result<BTreeMap<String, Vec<String>>> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_placement_contact(&tx, contact_id)?;
        let mut placements = Self::read_relay_placements(&tx)?;
        if let Some(keys) = keys {
            if keys.len() > 32 {
                return Err(VaultError::InvalidInput("choose at most 32 routers".into()));
            }
            let mut packed = Vec::with_capacity(keys.len() * 32);
            let mut seen = BTreeSet::new();
            for key in keys {
                if !seen.insert(key) {
                    return Err(VaultError::InvalidInput(
                        "invalid or duplicate router key".into(),
                    ));
                }
                packed.extend_from_slice(&Self::decode_router_key(key)?);
            }
            tx.execute(
                "INSERT INTO relay_placements (contact_id, router_keys) VALUES (?1, ?2)
                 ON CONFLICT(contact_id) DO UPDATE SET router_keys = excluded.router_keys",
                params![contact_id, packed],
            )?;
            placements.insert(contact_id.to_owned(), keys.to_vec());
        } else {
            tx.execute(
                "DELETE FROM relay_placements WHERE contact_id = ?1",
                [contact_id],
            )?;
            placements.remove(contact_id);
        }
        tx.commit()?;
        Ok(placements)
    }

    /// Loads the last identity-verified route announcement and its rollback floor.
    ///
    /// # Errors
    /// Returns an error on database failure or an invalid stored sequence.
    pub fn verified_dm_route(&self, contact_id: &str) -> Result<Option<(u64, Vec<u8>)>> {
        let conn = self.lock_conn()?;
        let row: Option<(i64, Vec<u8>)> = conn
            .query_row(
                "SELECT seq, signed_announcement FROM verified_dm_routes WHERE contact_id = ?1",
                [contact_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(seq, bytes)| Ok((sql_to_u64(seq, "route seq")?, bytes)))
            .transpose()
    }

    /// Remembers a route after the caller has authenticated its author and sequence.
    /// A newer announcement also schedules this contact's pending deliveries in
    /// the same transaction. Returns true if the sender should wake up.
    ///
    /// # Errors
    /// Returns an error on database failure or an out-of-range sequence.
    pub fn remember_verified_dm_route(
        &self,
        contact_id: &str,
        seq: u64,
        announcement: &[u8],
    ) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let advanced = tx.execute(
            "INSERT INTO verified_dm_routes (contact_id, seq, signed_announcement)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(contact_id) DO UPDATE SET
                 seq = excluded.seq, signed_announcement = excluded.signed_announcement
             WHERE excluded.seq > verified_dm_routes.seq",
            params![contact_id, u64_to_sql(seq, "route seq")?, announcement],
        )? != 0;
        let wake = advanced && Self::wake_dm_outbox_on(&tx, contact_id)?;
        tx.commit()?;
        Ok(wake)
    }

    /// Sets the `verified` flag on an existing contact.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database write failure.
    pub fn set_contact_verified(
        &self,
        contact_id: &str,
        verified: bool,
        updated_at_ms: u64,
    ) -> Result<bool> {
        let ts = u64_to_sql(updated_at_ms, "updated_at_ms")?;
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE contacts SET verified = ?1, updated_at_ms = ?2 WHERE contact_id = ?3",
            params![bool_to_sql(verified), ts, contact_id],
        )?;
        Ok(changed > 0)
    }

    /// Verifies `candidate_safety_code` in constant time against the contact's persisted
    /// `safety_code` and marks `verified = true` when matched.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if `contact_id` does not exist.
    pub fn verify_contact_safety_code(
        &self,
        contact_id: &str,
        candidate_safety_code: &str,
        updated_at_ms: u64,
    ) -> Result<bool> {
        let ts = u64_to_sql(updated_at_ms, "updated_at_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored_code: Option<String> = tx
            .query_row(
                "SELECT safety_code FROM contacts WHERE contact_id = ?1",
                params![contact_id],
                |row| row.get(0),
            )
            .optional()?;
        let expected = stored_code.ok_or_else(|| VaultError::NotFound(contact_id.to_string()))?;
        let matched = expected
            .as_bytes()
            .ct_eq(candidate_safety_code.as_bytes())
            .into();
        if matched {
            tx.execute(
                "UPDATE contacts SET verified = 1, updated_at_ms = ?1 WHERE contact_id = ?2",
                params![ts, contact_id],
            )?;
        }
        tx.commit()?;
        Ok(matched)
    }

    /// Deletes a contact record by `contact_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure.
    pub fn delete_contact(&self, contact_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let removed = conn.execute(
            "DELETE FROM contacts WHERE contact_id = ?1",
            params![contact_id],
        )?;
        Ok(removed > 0)
    }

    // -------------------------------------------------------------------------
    // 4. dm_sessions
    // -------------------------------------------------------------------------

    /// Persists or updates a 1:1 Double Ratchet session state for `contact_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database write failure.
    pub fn put_dm_session(&self, session: &DmSessionRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::write_dm_session(&conn, session)
    }

    /// Checks this vault's durable invite replay marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be read.
    pub fn has_accepted_contact_invite(&self, record_id: &[u8; 32]) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM accepted_contact_invites WHERE record_id = ?1)",
            params![record_id.as_slice()],
            |row| row.get(0),
        )?)
    }

    /// Installs an accepted invitation and its replay marker in one transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for an expired/replayed offer, an existing contact, or a write failure.
    pub fn commit_accepted_contact_invite(
        &self,
        record_id: &[u8; 32],
        expires_at_ms: u64,
        contact: &ContactRecord,
        session: &DmSessionRecord,
    ) -> Result<()> {
        if expires_at_ms <= session.updated_at_ms {
            return Err(VaultError::InvalidInput("contact invite expired".into()));
        }
        let expires = u64_to_sql(expires_at_ms, "expires_at_ms")?;
        let now = u64_to_sql(session.updated_at_ms, "updated_at_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM accepted_contact_invites WHERE expires_at_ms <= ?1",
            params![now],
        )?;
        let inserted = tx.execute(
            "INSERT INTO accepted_contact_invites (record_id, expires_at_ms) VALUES (?1, ?2)
             ON CONFLICT(record_id) DO NOTHING",
            params![record_id.as_slice(), expires],
        )?;
        if inserted == 0 {
            return Err(VaultError::InvalidInput(
                "contact invite already accepted".into(),
            ));
        }
        Self::write_new_invite_contact(&tx, contact, session)?;
        tx.commit()?;
        Ok(())
    }

    /// Installs a verified response and consumes its reserved prekey atomically.
    ///
    /// # Errors
    ///
    /// Returns an error for a spent prekey, an existing contact, or a write failure.
    pub fn commit_contact_invite_response(
        &self,
        one_time_prekey_id: u32,
        contact: &ContactRecord,
        session: &DmSessionRecord,
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::clear_one_time_prekey(&tx, one_time_prekey_id)? {
            return Err(VaultError::InvalidInput(
                "invite one-time prekey already used".into(),
            ));
        }
        Self::write_new_invite_contact(&tx, contact, session)?;
        tx.commit()?;
        Ok(())
    }

    fn write_new_invite_contact(
        conn: &Connection,
        contact: &ContactRecord,
        session: &DmSessionRecord,
    ) -> Result<()> {
        if session.contact_id != contact.contact_id {
            return Err(VaultError::InvalidInput(
                "invite session does not match contact".into(),
            ));
        }
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE contact_id = ?1)
                    OR EXISTS(SELECT 1 FROM dm_sessions WHERE contact_id = ?1)",
            params![contact.contact_id],
            |row| row.get(0),
        )?;
        if exists {
            return Err(VaultError::InvalidInput("contact already exists".into()));
        }
        request_limits::check_sender(conn, &contact.contact_id)?;
        Self::write_contact(conn, contact)?;
        Self::write_dm_session(conn, session)
    }

    fn write_dm_session(conn: &Connection, session: &DmSessionRecord) -> Result<()> {
        let ts = u64_to_sql(session.updated_at_ms, "updated_at_ms")?;
        conn.execute(
            "INSERT INTO dm_sessions (contact_id, ratchet_state_bytes, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(contact_id) DO UPDATE SET
                ratchet_state_bytes = excluded.ratchet_state_bytes,
                updated_at_ms = excluded.updated_at_ms",
            params![session.contact_id, session.ratchet_state_bytes, ts],
        )?;
        Ok(())
    }

    /// Atomically stores an outgoing DM, its receipt key, advanced ratchet, and retry packet.
    ///
    /// # Errors
    ///
    /// Returns an error for a mismatched scope, an existing message or outbox ID,
    /// a tombstone, or a database write failure.
    pub fn commit_outbound_dm(
        &self,
        session: &DmSessionRecord,
        msg: &MessageRecord,
        outbox: &OutboxEntry,
        receipt_key: &[u8; 32],
    ) -> Result<()> {
        self.commit_outbound_dm_with_operation(session, msg, outbox, receipt_key, None)
    }

    /// Atomically stores an outgoing DM and an optional local operation ID and request digest.
    ///
    /// # Errors
    ///
    /// Also refuses an operation ID that already belongs to another send.
    pub fn commit_outbound_dm_with_operation(
        &self,
        session: &DmSessionRecord,
        msg: &MessageRecord,
        outbox: &OutboxEntry,
        receipt_key: &[u8; 32],
        operation: Option<(&[u8; 16], &[u8; 32])>,
    ) -> Result<()> {
        if msg.scope_kind != MessageScopeKind::Dm
            || msg.scope_id != session.contact_id
            || msg.scope_id != outbox.target_id
            || msg.receipt_state != ReceiptState::QueuedLocal
            || msg.deleted
        {
            return Err(VaultError::InvalidInput(
                "invalid outgoing DM records".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_new_message_id(&tx, &msg.message_id)?;
        let outbox_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox_journal WHERE entry_id = ?1)",
            params![outbox.entry_id],
            |row| row.get(0),
        )?;
        if outbox_exists {
            return Err(VaultError::InvalidInput("outbox ID already exists".into()));
        }
        Self::write_dm_session(&tx, session)?;
        if !Self::write_message(&tx, msg)? {
            return Err(VaultError::Tombstoned(msg.message_id.clone()));
        }
        Self::insert_dm_receipt_key(&tx, &msg.message_id, receipt_key)?;
        device_link::chat::inbox::enqueue(self, &tx, msg)?;
        if let Some((id, digest)) = operation {
            tx.execute(
                "INSERT INTO dm_send_operations (operation_id, message_id, request_digest) VALUES (?1, ?2, ?3)",
                params![id.as_slice(), msg.message_id, digest.as_slice()],
            )?;
        }
        Self::write_outbox_entry(&tx, outbox)?;
        tx.commit()?;
        Ok(())
    }

    /// Looks up a committed send. A tombstoned send retains only its message ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation cannot be read.
    pub fn get_dm_send_operation(
        &self,
        id: &[u8; 16],
    ) -> Result<Option<(String, Option<Vec<u8>>)>> {
        self.lock_conn()?
            .query_row(
                "SELECT message_id, request_digest FROM dm_send_operations WHERE operation_id = ?1",
                [id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Atomically advances an inbound DM session, updates contact state, and
    /// stores the authenticated chat and its optional receipt key when present.
    /// Only first contact counts against the recipient's request limits.
    ///
    /// # Errors
    ///
    /// Returns an error for mismatched records, an existing message ID, or a
    /// database write failure.
    pub fn commit_inbound_dm(
        &self,
        session: &DmSessionRecord,
        contact: &ContactRecord,
        chat: Option<(&MessageRecord, Option<&[u8; 32]>)>,
    ) -> Result<()> {
        if session.contact_id != contact.contact_id
            || chat.is_some_and(|(msg, _)| {
                msg.scope_kind != MessageScopeKind::Dm
                    || msg.scope_id != contact.contact_id
                    || msg.sender_id != contact.contact_id
                    || msg.receipt_state != ReceiptState::DeliveredToRecipient
            })
        {
            return Err(VaultError::InvalidInput(
                "invalid incoming DM records".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_inbound_session(&tx, session, contact)?;
        if let Some((msg, receipt_key)) = chat {
            Self::require_new_message_id(&tx, &msg.message_id)?;
            if Self::write_message(&tx, msg)? {
                // Only an authenticated DM from this sender can consume its edit.
                let pending = tx
                    .query_row(
                        "DELETE FROM pending_dm_edits WHERE sender_id = ?1 AND message_id = ?2
                     RETURNING body, edited_at_ms",
                        params![contact.contact_id, msg.message_id],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                    )
                    .optional()?;
                if let Some((body, edited)) = pending {
                    tx.execute(
                        "UPDATE messages SET body = ?2, edited_at_ms = ?3
                         WHERE message_id = ?1 AND deleted = 0
                         AND (edited_at_ms IS NULL OR edited_at_ms < ?3)",
                        params![msg.message_id, body, edited],
                    )?;
                }
            }
            if let Some(receipt_key) = receipt_key {
                Self::insert_dm_receipt_key(&tx, &msg.message_id, receipt_key)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn write_inbound_session(
        tx: &rusqlite::Transaction<'_>,
        session: &DmSessionRecord,
        contact: &ContactRecord,
    ) -> Result<()> {
        let existing: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE contact_id = ?1)",
            [&contact.contact_id],
            |row| row.get(0),
        )?;
        if !existing {
            request_limits::admit(tx, &contact.contact_id)?;
        }
        Self::write_contact(tx, contact)?;
        Self::write_dm_session(tx, session)?;
        // Session update time is assigned by the receiving device.
        tx.execute(
            "DELETE FROM pending_dm_edits WHERE expires_at_ms <= ?1",
            [u64_to_sql(session.updated_at_ms, "updated_at_ms")?],
        )?;
        Ok(())
    }

    /// Does this sender already have a live edit waiting for this DM?
    /// Used while the receiving daemon holds its session lock for offline import.
    ///
    /// # Errors
    /// Returns an error if the vault cannot read the pending edit state.
    pub fn has_pending_dm_edit(&self, sender: &str, message_id: &str, now_ms: u64) -> Result<bool> {
        Ok(self.lock_conn()?.query_row(
            "SELECT EXISTS(SELECT 1 FROM pending_dm_edits
             WHERE sender_id = ?1 AND message_id = ?2 AND expires_at_ms > ?3)",
            params![sender, message_id, u64_to_sql(now_ms, "now_ms")?],
            |row| row.get(0),
        )?)
    }

    /// Commit a verified incoming DM edit and its session together. Return true
    /// only when a visible message changed. Keep at most 16 missing originals
    /// per contact and 128 per vault. A newer edit keeps the original expiry.
    ///
    /// # Errors
    /// Returns an error for mismatched records, invalid fields or a database failure.
    pub fn commit_inbound_dm_edit(
        &self,
        session: &DmSessionRecord,
        contact: &ContactRecord,
        message_id: &str,
        body: &str,
        edited_at_ms: u64,
    ) -> Result<bool> {
        if session.contact_id != contact.contact_id
            || !(1..=256).contains(&message_id.len())
            || body.len() > 64 * 1024
            || body.trim().is_empty()
        {
            return Err(VaultError::InvalidInput("invalid incoming DM edit".into()));
        }
        let edited = u64_to_sql(edited_at_ms, "edited_at_ms")?;
        let expires = u64_to_sql(
            session.updated_at_ms.saturating_add(PENDING_DM_EDIT_TTL_MS),
            "expires_at_ms",
        )?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::write_inbound_session(&tx, session, contact)?;
        let sender = &contact.contact_id;
        let changed = tx.execute(
            "UPDATE messages SET body = ?3, edited_at_ms = ?4
             WHERE message_id = ?2 AND sender_id = ?1 AND scope_kind = 'dm' AND scope_id = ?1
             AND deleted = 0 AND (edited_at_ms IS NULL OR edited_at_ms < ?4)
             AND NOT EXISTS (SELECT 1 FROM blocked_dm_contacts WHERE contact_id = ?1)",
            params![sender, message_id, body, edited],
        )?;
        if changed == 0 {
            tx.execute(
                "INSERT INTO pending_dm_edits (sender_id, message_id, body, edited_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?5
                 WHERE NOT EXISTS (SELECT 1 FROM messages WHERE message_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM tombstones WHERE message_id = ?2)
                   AND NOT EXISTS (SELECT 1 FROM blocked_dm_contacts WHERE contact_id = ?1)
                   AND (EXISTS (SELECT 1 FROM pending_dm_edits WHERE sender_id = ?1 AND message_id = ?2)
                        OR ((SELECT count(*) FROM pending_dm_edits WHERE sender_id = ?1) < 16
                            AND (SELECT count(*) FROM pending_dm_edits) < 128))
                 ON CONFLICT(sender_id, message_id) DO UPDATE SET
                    body = excluded.body, edited_at_ms = excluded.edited_at_ms
                 WHERE pending_dm_edits.edited_at_ms < excluded.edited_at_ms",
                params![sender, message_id, body, edited, expires],
            )?;
        }
        tx.commit()?;
        Ok(changed != 0)
    }

    fn insert_dm_receipt_key(
        conn: &Connection,
        message_id: &str,
        receipt_key: &[u8; 32],
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO dm_receipt_keys (message_id, receipt_key) VALUES (?1, ?2)",
            params![message_id, receipt_key.as_slice()],
        )?;
        Ok(())
    }

    /// Returns the receipt key for a stored DM when one was committed with it.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot read the key or its length is invalid.
    pub fn dm_receipt_key(&self, message_id: &str) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let conn = self.lock_conn()?;
        let bytes = conn
            .query_row(
                "SELECT receipt_key FROM dm_receipt_keys WHERE message_id = ?1",
                params![message_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .map(Zeroizing::new);
        bytes
            .map(|bytes| {
                let mut key = Zeroizing::new([0u8; 32]);
                if bytes.len() != key.len() {
                    return Err(VaultError::CorruptVault(
                        "invalid DM receipt key length".into(),
                    ));
                }
                key.copy_from_slice(&bytes);
                Ok(key)
            })
            .transpose()
    }

    fn require_new_message_id(conn: &Connection, message_id: &str) -> Result<()> {
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE message_id = ?1)",
            params![message_id],
            |row| row.get(0),
        )?;
        if exists {
            return Err(VaultError::InvalidInput("message ID already exists".into()));
        }
        Ok(())
    }

    /// Fetches the persisted Double Ratchet session state for `contact_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_dm_session(&self, contact_id: &str) -> Result<Option<DmSessionRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT contact_id, ratchet_state_bytes, updated_at_ms
                 FROM dm_sessions WHERE contact_id = ?1",
                params![contact_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(cid, bytes, ts)| {
            Ok(DmSessionRecord {
                contact_id: cid,
                ratchet_state_bytes: bytes,
                updated_at_ms: sql_to_u64(ts, "updated_at_ms")?,
            })
        })
        .transpose()
    }

    // -------------------------------------------------------------------------
    // 5. spaces & channels
    // -------------------------------------------------------------------------

    /// Inserts or updates a `SpaceRecord` (including epoch key rotations & revocations).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on a change of owner or house rules, an attempt
    /// to reactivate a removed Space without acceptance, or a database failure.
    pub fn put_space(&self, space: &SpaceRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::write_space(&conn, space, false)
    }

    fn write_space(conn: &Connection, space: &SpaceRecord, accepting: bool) -> Result<()> {
        if !space.valid_house_rules()
            || (space.house_rules_v1.is_some() && space.epoch_key_bytes.is_empty())
        {
            return Err(VaultError::InvalidInput("invalid Space house rules".into()));
        }
        let epoch = u64_to_sql(space.epoch, "epoch")?;
        let created_at = u64_to_sql(space.created_at_ms, "created_at_ms")?;
        // IS compares the exact text, including the absence of terms. Only
        // acceptance checks the prior consent digest when reopening a Space.
        let written = conn.execute(
            "INSERT INTO spaces (
                space_id, name, owner_id, epoch, epoch_key_bytes,
                dht_cap, member_ids_json, revoked_ids_json, created_at_ms, house_rules_v1
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(space_id) DO UPDATE SET
                name = excluded.name,
                epoch = excluded.epoch,
                epoch_key_bytes = excluded.epoch_key_bytes,
                dht_cap = excluded.dht_cap,
                member_ids_json = excluded.member_ids_json,
                revoked_ids_json = excluded.revoked_ids_json,
                created_at_ms = excluded.created_at_ms,
                house_rules_v1 = excluded.house_rules_v1
             WHERE spaces.owner_id = excluded.owner_id AND (
                (length(spaces.epoch_key_bytes) > 0 AND spaces.house_rules_v1 IS excluded.house_rules_v1)
                OR (?11 AND length(spaces.epoch_key_bytes) = 0))",
            params![
                space.space_id,
                space.name,
                space.owner_id,
                epoch,
                space.epoch_key_bytes,
                space.dht_cap,
                space.member_ids_json,
                space.revoked_ids_json,
                created_at,
                space.house_rules_v1,
                accepting,
            ],
        )?;
        if written != 1 {
            return Err(VaultError::InvalidInput(
                "Space membership, owner or house rules changed".into(),
            ));
        }
        Ok(())
    }

    /// Fetches a Space by `space_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_space(&self, space_id: &str) -> Result<Option<SpaceRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT space_id, name, owner_id, epoch, epoch_key_bytes,
                        dht_cap, member_ids_json, revoked_ids_json, created_at_ms, house_rules_v1
                 FROM spaces WHERE space_id = ?1",
                params![space_id],
                read_space_tuple,
            )
            .optional()?;
        row.map(tuple_to_space).transpose()
    }

    /// Lists all Spaces ordered by `created_at_ms ASC, space_id ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_spaces(&self) -> Result<Vec<SpaceRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT space_id, name, owner_id, epoch, epoch_key_bytes,
                    dht_cap, member_ids_json, revoked_ids_json, created_at_ms, house_rules_v1
             FROM spaces ORDER BY created_at_ms ASC, space_id ASC",
        )?;
        let rows = stmt.query_map([], read_space_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_space(row?)?);
        }
        Ok(out)
    }

    /// Check other active network capabilities for this owner without
    /// loading membership keys or unrelated Spaces. Do not re-enter this
    /// vault from the predicate.
    ///
    /// # Errors
    /// Returns an error if the saved capabilities cannot be read.
    pub fn other_space_cap_matches(
        &self,
        owner_id: &str,
        space_id: &str,
        matches: impl Fn(&[u8]) -> bool,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT dht_cap FROM spaces WHERE owner_id = ?1 AND space_id <> ?2
             AND length(epoch_key_bytes) > 0",
        )?;
        let mut rows = stmt.query(params![owner_id, space_id])?;
        while let Some(row) = rows.next()? {
            let cap = row
                .get_ref(0)?
                .as_blob()
                .map_err(|_| VaultError::CorruptVault("invalid Space capability".into()))?;
            if matches(cap) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Local exits and removals observed for this Space, independent of the
    /// owner's epoch. A new membership or never-joined Space starts at zero.
    ///
    /// # Errors
    /// Returns an error if the revision cannot be read.
    pub fn space_access_revision(&self, space_id: &str) -> Result<u64> {
        let conn = self.lock_conn()?;
        let revision = conn.query_row(
            "SELECT COALESCE((SELECT revision FROM space_access_revisions WHERE space_id = ?1), 0)",
            [space_id],
            |row| row.get::<_, i64>(0),
        )?;
        sql_to_u64(revision, "space access revision")
    }

    /// Removes channel history and keys, retaining the owner and epoch against
    /// replay and only opaque handles for the revoked media references.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure or if the epoch is out of range.
    pub fn record_space_revocation(
        &self,
        space_id: &str,
        epoch: u64,
        handle: impl Fn(&str, &str) -> Option<[u8; 32]>,
    ) -> Result<()> {
        self.clear_space_access(space_id, epoch, None, handle, |_| false)
    }

    /// Remove local access and associated queued channel sends atomically.
    /// A signed revocation must advance the epoch. For a voluntary exit,
    /// pass the reviewed owner and current epoch. The owner cannot exit.
    /// Callbacks borrow one record at a time and must not re-enter this vault.
    ///
    /// # Errors
    /// Returns an error for stale local membership, a bad epoch or a database failure.
    pub fn clear_space_access(
        &self,
        space_id: &str,
        epoch: u64,
        local_exit_owner: Option<&str>,
        handle: impl Fn(&str, &str) -> Option<[u8; 32]>,
        discard_packet: impl Fn(&[u8]) -> bool,
    ) -> Result<()> {
        let epoch = u64_to_sql(epoch, "epoch")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE spaces SET name = '', house_rules_v1 = NULL, epoch = ?2, epoch_key_bytes = X'',
                    dht_cap = X'', member_ids_json = '[]', revoked_ids_json = '[]'
             WHERE space_id = ?1 AND (
                (?3 IS NULL AND epoch < ?2) OR
                (owner_id = ?3 AND epoch = ?2 AND length(epoch_key_bytes) > 0
                 AND owner_id != (SELECT account_id FROM local_account WHERE singleton_id = 1)))",
            params![space_id, epoch, local_exit_owner],
        )?;
        if updated == 0 && local_exit_owner.is_some() {
            return Err(VaultError::InvalidInput("Space membership changed".into()));
        }
        if updated > 0 {
            tx.execute(
                "INSERT INTO space_access_revisions(space_id, revision) VALUES (?1, 1)
                 ON CONFLICT(space_id) DO UPDATE SET revision = revision + 1",
                [space_id],
            )?;
            tx.execute(
                "DELETE FROM pending_space_offers WHERE space_id = ?1",
                [space_id],
            )?;
            // The daemon knows the wire format. Never infer a channel from
            // an outbox key or remove unrelated traffic to the same peer.
            let mut outgoing = tx.prepare("SELECT entry_id, packet_bytes FROM outbox_journal")?;
            let mut rows = outgoing.query([])?;
            let mut discard = Vec::new();
            while let Some(row) = rows.next()? {
                if discard_packet(
                    row.get_ref(1)?
                        .as_blob()
                        .map_err(|_| VaultError::InvalidInput("unreadable queued packet".into()))?,
                ) {
                    discard.push(row.get::<_, String>(0)?);
                }
            }
            drop(rows);
            drop(outgoing);
            for entry_id in discard {
                tx.execute("DELETE FROM outbox_journal WHERE entry_id = ?1", [entry_id])?;
            }
            {
                let mut saved = tx.prepare(
                    "SELECT attachments_json FROM messages
                     WHERE scope_kind = 'channel' AND attachments_json NOT IN ('', '[]')
                       AND scope_id IN (SELECT channel_id FROM channels WHERE space_id = ?1)",
                )?;
                revoke_media_handles(&tx, saved.query([space_id])?, &handle)?;
            }
            tx.execute(
                "DELETE FROM reactions WHERE message_id IN (
                    SELECT message_id FROM messages WHERE scope_kind = 'channel'
                    AND scope_id IN (SELECT channel_id FROM channels WHERE space_id = ?1)
                )",
                params![space_id],
            )?;
            tx.execute(
                "DELETE FROM messages WHERE scope_kind = 'channel'
                 AND scope_id IN (SELECT channel_id FROM channels WHERE space_id = ?1)",
                params![space_id],
            )?;
            tx.execute(
                "DELETE FROM sender_keys WHERE space_id = ?1",
                params![space_id],
            )?;
            tx.execute(
                "DELETE FROM channels WHERE space_id = ?1",
                params![space_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// After deletion or Space revocation a handle remains usable only while
    /// another live message grants access. A match never clears the marker.
    ///
    /// # Errors
    /// Returns a vault error if the marker or saved grants cannot be read.
    pub fn media_handle_allowed(
        &self,
        handle: &[u8; 32],
        now_ms: u64,
        normalize: impl Fn(&str, &str) -> Option<[u8; 32]>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let now = u64_to_sql(now_ms, "media access time")?;
        let revoked: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM revoked_space_media WHERE handle = ?1)",
            [handle.as_slice()],
            |row| row.get(0),
        )?;
        if !revoked {
            // The cleanup worker may still be waiting for its next tick. Look
            // only at overdue rows before taking the ordinary unmarked path.
            let mut due = conn.prepare(
                "SELECT m.attachments_json FROM dm_expirations e
                 JOIN messages m ON m.message_id = e.message_id
                 WHERE e.expires_at_ms <= ?1 AND m.attachments_json NOT IN ('', '[]')",
            )?;
            let mut rows = due.query([now])?;
            loop {
                let Some(row) = rows.next()? else {
                    return Ok(true);
                };
                let raw = row.get_ref(0)?.as_str().unwrap_or_default();
                if media_handles(raw, &normalize).any(|id| id == *handle) {
                    break;
                }
            }
        }
        let mut saved = conn.prepare(
            "SELECT m.attachments_json, m.scope_kind, a.account_id, s.member_ids_json, s.revoked_ids_json
             FROM messages m JOIN local_account a ON a.singleton_id = 1
             LEFT JOIN channels c ON m.scope_kind = 'channel' AND c.channel_id = m.scope_id
             LEFT JOIN spaces s ON s.space_id = c.space_id
             WHERE m.deleted = 0 AND m.attachments_json NOT IN ('', '[]')
               AND NOT EXISTS (SELECT 1 FROM dm_expirations e
                               WHERE e.message_id = m.message_id AND e.expires_at_ms <= ?1)
               AND ((m.scope_kind = 'dm' AND m.sender_id IN (m.scope_id, a.account_id)
                     AND EXISTS (SELECT 1 FROM contacts WHERE contact_id = m.scope_id))
                 OR (m.scope_kind = 'channel' AND s.space_id IS NOT NULL))",
        )?;
        let mut rows = saved.query([now])?;
        while let Some(row) = rows.next()? {
            let raw = row.get_ref(0)?.as_str().unwrap_or_default();
            if !media_handles(raw, &normalize).any(|id| id == *handle) {
                continue;
            }
            if matches!(row.get_ref(1)?.as_str(), Ok("dm")) {
                return Ok(true);
            }
            let account = row.get_ref(2)?.as_str().unwrap_or_default();
            let contains_account = |raw: &str| {
                serde_json::from_str::<Vec<String>>(raw)
                    .ok()
                    .map(|ids| ids.iter().any(|id| id == account))
            };
            if !account.is_empty()
                && contains_account(row.get_ref(3)?.as_str().unwrap_or_default()) == Some(true)
                && contains_account(row.get_ref(4)?.as_str().unwrap_or_default()) == Some(false)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Deletes a Space together with its Channels and `SenderKeys`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure.
    pub fn delete_space(&self, space_id: &str) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM sender_keys WHERE space_id = ?1",
            params![space_id],
        )?;
        tx.execute(
            "DELETE FROM channels WHERE space_id = ?1",
            params![space_id],
        )?;
        let removed = tx.execute("DELETE FROM spaces WHERE space_id = ?1", params![space_id])?;
        tx.commit()?;
        Ok(removed > 0)
    }

    /// Inserts or updates a `ChannelRecord`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database write failure.
    pub fn put_channel(&self, channel: &ChannelRecord) -> Result<()> {
        let created_at = u64_to_sql(channel.created_at_ms, "created_at_ms")?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO channels (channel_id, space_id, name, kind, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(channel_id) DO UPDATE SET
                space_id = excluded.space_id,
                name = excluded.name,
                kind = excluded.kind,
                created_at_ms = excluded.created_at_ms",
            params![
                channel.channel_id,
                channel.space_id,
                channel.name,
                channel.kind.as_str(),
                created_at,
            ],
        )?;
        Ok(())
    }

    /// Fetches a single channel by `channel_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_channel(&self, channel_id: &str) -> Result<Option<ChannelRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT channel_id, space_id, name, kind, created_at_ms
                 FROM channels WHERE channel_id = ?1",
                params![channel_id],
                read_channel_tuple,
            )
            .optional()?;
        row.map(tuple_to_channel).transpose()
    }

    /// Lists all channels belonging to `space_id` ordered by `created_at_ms ASC, channel_id ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_channels_for_space(&self, space_id: &str) -> Result<Vec<ChannelRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT channel_id, space_id, name, kind, created_at_ms
             FROM channels WHERE space_id = ?1
             ORDER BY created_at_ms ASC, channel_id ASC",
        )?;
        let rows = stmt.query_map(params![space_id], read_channel_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_channel(row?)?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // 6. sender_keys
    // -------------------------------------------------------------------------

    /// Inserts or updates a `SenderKeyRecord` keyed by `(space_id, channel_id, epoch, author_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database write failure.
    pub fn put_sender_key(&self, record: &SenderKeyRecord) -> Result<()> {
        let epoch = u64_to_sql(record.epoch, "epoch")?;
        let ts = u64_to_sql(record.updated_at_ms, "updated_at_ms")?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO sender_keys (space_id, channel_id, epoch, author_id, state_bytes, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(space_id, channel_id, epoch, author_id) DO UPDATE SET
                state_bytes = excluded.state_bytes,
                updated_at_ms = excluded.updated_at_ms",
            params![
                record.space_id,
                record.channel_id,
                epoch,
                record.author_id,
                record.state_bytes,
                ts,
            ],
        )?;
        Ok(())
    }

    /// Fetches `state_bytes` and metadata for `(space_id, channel_id, epoch, author_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_sender_key(
        &self,
        space_id: &str,
        channel_id: &str,
        epoch: u64,
        author_id: &str,
    ) -> Result<Option<SenderKeyRecord>> {
        let epoch_sql = u64_to_sql(epoch, "epoch")?;
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT space_id, channel_id, epoch, author_id, state_bytes, updated_at_ms
                 FROM sender_keys
                 WHERE space_id = ?1 AND channel_id = ?2 AND epoch = ?3 AND author_id = ?4",
                params![space_id, channel_id, epoch_sql, author_id],
                read_sender_key_tuple,
            )
            .optional()?;
        row.map(tuple_to_sender_key).transpose()
    }

    /// Lists all `SenderKey` records for a `(space_id, channel_id, epoch)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_sender_keys_for_channel(
        &self,
        space_id: &str,
        channel_id: &str,
        epoch: u64,
    ) -> Result<Vec<SenderKeyRecord>> {
        let epoch_sql = u64_to_sql(epoch, "epoch")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT space_id, channel_id, epoch, author_id, state_bytes, updated_at_ms
             FROM sender_keys
             WHERE space_id = ?1 AND channel_id = ?2 AND epoch = ?3
             ORDER BY author_id ASC",
        )?;
        let rows = stmt.query_map(
            params![space_id, channel_id, epoch_sql],
            read_sender_key_tuple,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_sender_key(row?)?);
        }
        Ok(out)
    }

    /// Purges obsolete `sender_keys` rows for `space_id` strictly older than `min_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure.
    pub fn prune_sender_keys_before_epoch(&self, space_id: &str, min_epoch: u64) -> Result<usize> {
        let min_sql = u64_to_sql(min_epoch, "min_epoch")?;
        let conn = self.lock_conn()?;
        let removed = conn.execute(
            "DELETE FROM sender_keys WHERE space_id = ?1 AND epoch < ?2",
            params![space_id, min_sql],
        )?;
        Ok(removed)
    }

    // -------------------------------------------------------------------------
    // 7. messages, honest ReceiptState transitions, reactions & tombstones
    // -------------------------------------------------------------------------

    /// Inserts or updates a `MessageRecord`, enforcing tombstone anti-resurrection.
    ///
    /// Returns `Ok(true)` if the message was stored normally, or `Ok(false)` if a
    /// tombstone exists for `msg.message_id` (in which case plaintext `body`,
    /// `attachments_json`, and `embed_json` are strictly redacted and never resurrected).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure.
    pub fn put_message(&self, msg: &MessageRecord) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = Self::write_message(&tx, msg)?;
        tx.commit()?;
        Ok(stored)
    }

    /// Save a newly composed channel post and its local origin atomically.
    /// Synchronized messages must use [`Self::put_message`] instead.
    ///
    /// # Errors
    /// Rejects a reused or tombstoned ID, a different author or scope, and database errors.
    pub fn put_local_channel_message(&self, msg: &MessageRecord) -> Result<bool> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_new_message_id(&tx, &msg.message_id)?;
        if msg.scope_kind != MessageScopeKind::Channel || !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_account WHERE singleton_id = 1 AND account_id = ?1)",
            [&msg.sender_id],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(VaultError::InvalidInput("expected a local channel post".into()));
        }
        if !Self::write_message(&tx, msg)? {
            return Err(VaultError::Tombstoned(msg.message_id.clone()));
        }
        tx.execute(
            "INSERT INTO local_channel_posts (message_id) VALUES (?1)",
            [&msg.message_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Attach caller-verified evidence once to the exact live, unedited post.
    /// Local delivery status can advance independently of the authored fields.
    /// Returns false for a missing, changed, deleted or already proven post.
    ///
    /// # Errors
    /// Rejects invalid proof sizes, unrepresentable times and database failures.
    pub fn save_channel_post_proof(&self, rec: &MessageRecord, proof: &[u8]) -> Result<bool> {
        if proof.is_empty() || proof.len() > 16 * 1024 {
            return Err(VaultError::InvalidInput(
                "invalid channel post proof size".into(),
            ));
        }
        if rec.scope_kind != MessageScopeKind::Channel || rec.deleted || rec.edited_at_ms.is_some()
        {
            return Ok(false);
        }
        let created = u64_to_sql(rec.created_at_ms, "created_at_ms")?;
        let conn = self.lock_conn()?;
        let saved = conn.execute(
            "INSERT INTO channel_post_proofs (message_id, channel_id, proof)
             SELECT m.message_id, m.scope_id, ?11
             FROM messages m JOIN channels c ON c.channel_id = m.scope_id
             JOIN spaces s ON s.space_id = c.space_id
             WHERE m.message_id = ?1 AND m.scope_kind = 'channel' AND m.scope_id = ?2
               AND m.thread_root_id IS ?3 AND m.reply_to_id IS ?4
               AND m.sender_id = ?5 AND m.sender_alias = ?6 AND m.body = ?7
               AND m.attachments_json = ?8 AND m.embed_json = ?9 AND m.created_at_ms = ?10
               AND m.deleted = 0 AND m.edited_at_ms IS NULL AND length(s.epoch_key_bytes) > 0
               AND NOT EXISTS (SELECT 1 FROM tombstones WHERE message_id = m.message_id)
             ON CONFLICT(message_id) DO NOTHING",
            params![
                rec.message_id,
                rec.scope_id,
                rec.thread_root_id,
                rec.reply_to_id,
                rec.sender_id,
                rec.sender_alias,
                rec.body,
                rec.attachments_json,
                rec.embed_json,
                created,
                proof,
            ],
        )?;
        Ok(saved == 1)
    }

    /// Read evidence for the original post. The caller must authorize Space
    /// access and verify the proof against the exact record before using it.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn channel_post_proof(&self, message_id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT proof FROM channel_post_proofs WHERE message_id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Save opaque edit evidence only if the live post still matches the
    /// verified edit exactly. A stale write leaves any newer proof intact.
    /// The caller verifies the signature and current Space access.
    ///
    /// # Errors
    /// Rejects empty or oversized proofs, unrepresentable times and database failures.
    pub fn save_channel_edit_proof(
        &self,
        message_id: &str,
        channel_id: &str,
        author_id: &str,
        body: &str,
        edited_at_ms: u64,
        proof: &[u8],
    ) -> Result<bool> {
        let edited = u64_to_sql(edited_at_ms, "edited_at_ms")?;
        let conn = self.lock_conn()?;
        Self::insert_channel_edit_proof(
            &conn, message_id, channel_id, author_id, body, edited, proof,
        )
    }

    fn insert_channel_edit_proof(
        conn: &Connection,
        message_id: &str,
        channel_id: &str,
        author_id: &str,
        body: &str,
        edited: i64,
        proof: &[u8],
    ) -> Result<bool> {
        if proof.is_empty() || proof.len() > 16 * 1024 {
            return Err(VaultError::InvalidInput(
                "invalid channel edit proof size".into(),
            ));
        }
        let saved = conn.execute(
            "INSERT INTO channel_edit_proofs (message_id, channel_id, proof)
             SELECT m.message_id, m.scope_id, ?6
             FROM messages m JOIN channels c ON c.channel_id = m.scope_id
             JOIN spaces s ON s.space_id = c.space_id
             WHERE m.message_id = ?1 AND m.scope_kind = 'channel' AND m.scope_id = ?2
               AND m.sender_id = ?3 AND m.body = ?4 AND m.edited_at_ms = ?5
               AND m.deleted = 0 AND length(s.epoch_key_bytes) > 0
             ON CONFLICT(message_id) DO NOTHING",
            params![message_id, channel_id, author_id, body, edited, proof],
        )?;
        Ok(saved == 1)
    }

    /// Read the current channel edit evidence, if any, after authorizing access.
    /// Older posts have no proof unless one was explicitly saved.
    ///
    /// # Errors
    /// Returns an error if the database cannot be read.
    pub fn channel_edit_proof(&self, message_id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT proof FROM channel_edit_proofs WHERE message_id = ?1",
                [message_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Visit locally authored text in chronological order after the caller
    /// authorizes Space access. Return the count of otherwise matching posts
    /// skipped because their origin is unknown. Do not re-enter this vault
    /// from the callback.
    ///
    /// # Errors
    /// Stops immediately on a read error or an error returned by the visitor.
    pub fn visit_local_channel_posts(
        &self,
        space_id: &str,
        mut visit: impl FnMut(u64, Option<u64>, &str) -> Result<()>,
    ) -> Result<u64> {
        let conn = self.lock_conn()?;
        // Walk one author's ordered index so SQLite need not sort all the
        // message bodies before the caller can enforce its export budget.
        let mut stmt = conn.prepare(
            "SELECT m.created_at_ms, m.edited_at_ms, CASE WHEN p.message_id IS NOT NULL THEN m.body END
             FROM messages m INDEXED BY idx_channel_posts_by_sender
             LEFT JOIN local_channel_posts p ON p.message_id = m.message_id
             WHERE m.sender_id = (SELECT account_id FROM local_account WHERE singleton_id = 1)
               AND m.scope_kind = 'channel' AND m.deleted = 0 AND m.body <> ''
               AND EXISTS (SELECT 1 FROM channels c WHERE c.channel_id = m.scope_id AND c.space_id = ?1)
             ORDER BY m.created_at_ms, m.message_id",
        )?;
        let mut rows = stmt.query([space_id])?;
        let mut skipped = 0;
        while let Some(row) = rows.next()? {
            let Some(body) = row
                .get_ref(2)?
                .as_str_or_null()
                .map_err(|_| VaultError::CorruptVault("invalid channel post text".into()))?
            else {
                skipped += 1;
                continue;
            };
            let created = sql_to_u64(row.get(0)?, "created_at_ms")?;
            let edited = row
                .get::<_, Option<i64>>(1)?
                .map(|t| sql_to_u64(t, "edited_at_ms"))
                .transpose()?;
            visit(created, edited, body)?;
        }
        Ok(skipped)
    }

    #[allow(clippy::too_many_lines)]
    fn write_message(conn: &Connection, msg: &MessageRecord) -> Result<bool> {
        let created_at = u64_to_sql(msg.created_at_ms, "created_at_ms")?;
        let edited_at_sql = msg
            .edited_at_ms
            .map(|ts| u64_to_sql(ts, "edited_at_ms"))
            .transpose()?;
        let has_tombstone: bool = conn
            .query_row(
                "SELECT 1 FROM tombstones WHERE message_id = ?1",
                params![msg.message_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);

        let existing_state: Option<(String, i64, Option<i64>, String)> = conn
            .query_row(
                "SELECT receipt_state, deleted, edited_at_ms, body FROM messages WHERE message_id = ?1",
                params![msg.message_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;

        let already_deleted = existing_state
            .as_ref()
            .is_some_and(|(_, del, _, _)| *del != 0);

        let effective_receipt = if let Some((ref prev_str, _, _, _)) = existing_state {
            let prev = ReceiptState::from_str(prev_str)?;
            prev.max(msg.receipt_state)
        } else {
            msg.receipt_state
        };

        if has_tombstone || already_deleted || msg.deleted {
            conn.execute(
                "INSERT INTO messages (
                    message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                    sender_id, sender_alias, body, attachments_json, embed_json,
                    receipt_state, deleted, edited_at_ms, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, '', '[]', '', ?8, 1, NULL, ?9)
                 ON CONFLICT(message_id) DO UPDATE SET
                    body = '',
                    attachments_json = '[]',
                    embed_json = '',
                    receipt_state = ?8,
                    deleted = 1,
                    edited_at_ms = NULL",
                params![
                    msg.message_id,
                    msg.scope_kind.as_str(),
                    msg.scope_id,
                    msg.thread_root_id,
                    msg.reply_to_id,
                    msg.sender_id,
                    msg.sender_alias,
                    effective_receipt.as_str(),
                    created_at,
                ],
            )?;
            return Ok(false);
        }

        let (effective_body, effective_edited_sql): (&str, Option<i64>) =
            if let Some((_, _, Some(prev_edit_i64), ref prev_body)) = existing_state {
                let prev_edit_ms = sql_to_u64(prev_edit_i64, "edited_at_ms")?;
                match msg.edited_at_ms {
                    Some(incoming_edit_ms) if incoming_edit_ms >= prev_edit_ms => {
                        (msg.body.as_str(), edited_at_sql)
                    }
                    _ => (prev_body.as_str(), Some(prev_edit_i64)),
                }
            } else {
                (msg.body.as_str(), edited_at_sql)
            };

        conn.execute(
            "INSERT INTO messages (
                message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                sender_id, sender_alias, body, attachments_json, embed_json,
                receipt_state, deleted, edited_at_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12, ?13)
             ON CONFLICT(message_id) DO UPDATE SET
                thread_root_id = excluded.thread_root_id,
                reply_to_id = excluded.reply_to_id,
                sender_alias = excluded.sender_alias,
                body = ?8,
                attachments_json = excluded.attachments_json,
                embed_json = excluded.embed_json,
                receipt_state = ?11,
                edited_at_ms = ?12",
            params![
                msg.message_id,
                msg.scope_kind.as_str(),
                msg.scope_id,
                msg.thread_root_id,
                msg.reply_to_id,
                msg.sender_id,
                msg.sender_alias,
                effective_body,
                msg.attachments_json,
                msg.embed_json,
                effective_receipt.as_str(),
                effective_edited_sql,
                created_at,
            ],
        )?;
        Ok(true)
    }

    /// Applies an author-authenticated message body edit (`new_body`, `edited_at_ms`).
    ///
    /// Refuses edits targeting tombstoned/deleted messages ([`VaultError::Tombstoned`])
    /// or messages authored by a different `sender_id` ([`VaultError::InvalidInput`]).
    /// Returns `Ok(true)` if the stored message was updated, or `Ok(false)` if `message_id`
    /// is not yet stored or already carries an equal-or-newer `edited_at_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Tombstoned`] if `message_id` is tombstoned/deleted,
    /// [`VaultError::InvalidInput`] if `sender_id` does not match the original author,
    /// or [`VaultError`] on database failure.
    pub fn edit_message(
        &self,
        message_id: &str,
        sender_id: &str,
        new_body: &str,
        edited_at_ms: u64,
    ) -> Result<bool> {
        self.edit_message_inner(message_id, sender_id, new_body, edited_at_ms, false, None)
    }

    /// Apply a local edit without upgrading an unconfirmed post to local origin.
    ///
    /// # Errors
    /// As for [`Self::edit_message`]. The post must belong to the local account
    /// and be a channel message.
    pub fn edit_local_channel_message(
        &self,
        message_id: &str,
        sender_id: &str,
        new_body: &str,
        edited_at_ms: u64,
    ) -> Result<bool> {
        self.edit_message_inner(message_id, sender_id, new_body, edited_at_ms, true, None)
    }

    /// Atomically apply a caller-verified channel edit and its opaque proof.
    /// The first proof for an already matching edit can be added without
    /// rewriting the post. Only a local edit can preserve proven local origin.
    /// A timestamp from an unsigned, nonlocal snapshot cannot block a
    /// verified correction, even when the snapshot claims a later edit.
    ///
    /// # Errors
    /// As for [`Self::edit_message`]. Also rejects a different channel,
    /// an invalid proof size, or a local edit by another account.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_verified_channel_edit(
        &self,
        message_id: &str,
        channel_id: &str,
        author_id: &str,
        body: &str,
        edited_at_ms: u64,
        proof: &[u8],
        local: bool,
    ) -> Result<bool> {
        self.edit_message_inner(
            message_id,
            author_id,
            body,
            edited_at_ms,
            local,
            Some((channel_id, proof)),
        )
    }

    fn edit_message_inner(
        &self,
        message_id: &str,
        sender_id: &str,
        new_body: &str,
        edited_at_ms: u64,
        local_channel: bool,
        verified: Option<(&str, &[u8])>,
    ) -> Result<bool> {
        let edit_sql = u64_to_sql(edited_at_ms, "edited_at_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let has_tombstone: bool = tx
            .query_row(
                "SELECT 1 FROM tombstones WHERE message_id = ?1",
                params![message_id],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if has_tombstone {
            return Err(VaultError::Tombstoned(message_id.to_string()));
        }

        let existing: Option<(String, i64, Option<i64>, bool)> = tx
            .query_row(
                "SELECT sender_id, deleted, edited_at_ms,
                        ?2 IS NULL OR (scope_kind = 'channel' AND scope_id = ?2)
                 FROM messages WHERE message_id = ?1",
                params![message_id, verified.map(|(channel, _)| channel)],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;

        let Some((stored_sender, deleted_i64, prev_edit_opt, scope_matches)) = existing else {
            tx.commit()?;
            return Ok(false);
        };

        if deleted_i64 != 0 {
            return Err(VaultError::Tombstoned(message_id.to_string()));
        }
        if !scope_matches {
            return Err(VaultError::InvalidInput(
                "channel edit scope mismatch".into(),
            ));
        }

        let author_matches: bool = stored_sender.as_bytes().ct_eq(sender_id.as_bytes()).into();
        if !author_matches {
            return Err(VaultError::InvalidInput(
                "message edit sender_id does not match original author".to_string(),
            ));
        }

        let mut proof_only = false;
        if let Some(prev_i64) = prev_edit_opt {
            let prev_ms = sql_to_u64(prev_i64, "edited_at_ms")?;
            if edited_at_ms <= prev_ms {
                if verified.is_none() {
                    return Ok(false);
                }
                let (same_body, protected): (bool, bool) = tx.query_row(
                    "SELECT body = ?2,
                            EXISTS(SELECT 1 FROM channel_edit_proofs WHERE message_id = ?1) OR
                            EXISTS(SELECT 1 FROM local_channel_posts WHERE message_id = ?1)
                     FROM messages WHERE message_id = ?1",
                    params![message_id, new_body],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                proof_only = edited_at_ms == prev_ms && same_body;
                if protected && !proof_only {
                    return Ok(false);
                }
            }
        }

        // The trigger invalidates every changed body or timestamp. Only an
        // explicit local edit can restore a marker that was already present.
        let keep_origin = local_channel && tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM local_channel_posts WHERE message_id = ?1)
             FROM messages m JOIN local_account a ON a.singleton_id = 1 AND a.account_id = m.sender_id
             WHERE m.message_id = ?1 AND m.scope_kind = 'channel'",
            [message_id],
            |row| row.get::<_, bool>(0),
        ).optional()?.ok_or_else(|| VaultError::InvalidInput("expected a local channel post".into()))?;
        if !proof_only {
            tx.execute(
                "UPDATE messages SET body = ?1, edited_at_ms = ?2 WHERE message_id = ?3 AND deleted = 0",
                params![new_body, edit_sql, message_id],
            )?;
            if keep_origin {
                tx.execute(
                    "INSERT INTO local_channel_posts (message_id) VALUES (?1)",
                    [message_id],
                )?;
            }
        }
        if let Some((channel, proof)) = verified {
            // A mismatch or an existing proof must never commit a partial edit.
            if !Self::insert_channel_edit_proof(
                &tx, message_id, channel, sender_id, new_body, edit_sql, proof,
            )? {
                tx.rollback()?;
                return Ok(false);
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Fetches a single message by `message_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_message(&self, message_id: &str) -> Result<Option<MessageRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                        sender_id, sender_alias, body, attachments_json, embed_json,
                        receipt_state, deleted, edited_at_ms, created_at_ms
                 FROM messages WHERE message_id = ?1",
                params![message_id],
                read_message_tuple,
            )
            .optional()?;
        row.map(tuple_to_message).transpose()
    }

    /// Returns the DM contact and attachment list only for a live source.
    /// An independent grant for the same bytes cannot authorize copying
    /// from an expired message or continuing a job scheduled for that row.
    ///
    /// # Errors
    /// Returns a vault error if the current grant cannot be checked.
    pub fn live_dm_attachment_source(
        &self,
        message_id: &str,
        now_ms: u64,
    ) -> Result<Option<(String, String)>> {
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT m.scope_id, m.attachments_json FROM messages m
             JOIN contacts c ON c.contact_id = m.scope_id
             JOIN local_account a ON a.singleton_id = 1
             WHERE m.message_id = ?1 AND m.scope_kind = 'dm' AND m.deleted = 0
               AND m.sender_id IN (m.scope_id, a.account_id)
               AND NOT EXISTS (SELECT 1 FROM dm_expirations e
                               WHERE e.message_id = m.message_id AND e.expires_at_ms <= ?2)",
                params![message_id, u64_to_sql(now_ms, "attachment access time")?],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    /// Lists a bounded page of attachments from live messages. Pages proceed
    /// from newest inserted message to oldest, keeping attachment order.
    /// Optional reuse filters constrain the search to direct messages.
    ///
    /// # Errors
    ///
    /// Returns a vault error on database or row decoding failure.
    pub fn list_attachment_inventory_rows(
        &self,
        after: Option<(i64, u32)>,
        limit: u32,
        filter: Option<AttachmentInventoryFilter<'_>>,
    ) -> Result<Vec<AttachmentInventoryRow>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT m.rowid, a.key, m.message_id, m.scope_kind, m.scope_id,
                    COALESCE(CAST(substr(json_extract(a.value, '$.blob_cid'), 1, 129) AS TEXT), ''),
                    COALESCE(CAST(substr(json_extract(a.value, '$.filename'), 1, 256) AS TEXT), ''),
                    COALESCE(CAST(substr(json_extract(a.value, '$.mime'), 1, 128) AS TEXT), ''),
                    CASE WHEN typeof(json_extract(a.value, '$.total_bytes')) = 'integer'
                         THEN json_extract(a.value, '$.total_bytes') ELSE -1 END
             FROM messages m
             CROSS JOIN json_each(CASE WHEN json_valid(m.attachments_json)
                  THEN m.attachments_json ELSE '[]' END) a
             WHERE m.deleted = 0 AND m.attachments_json NOT IN ('', '[]')
               AND m.rowid <= ?1 AND (m.rowid < ?1 OR a.key > ?2)
               AND typeof(a.key) = 'integer' AND a.type = 'object'
               AND (?6 IS NULL OR instr(
                    lower(COALESCE(json_extract(a.value, '$.filename'), '')), lower(?6)) > 0)
               AND ((?4 IS NULL AND ?10 IS NULL AND ?11 IS NULL) OR (m.scope_kind = 'dm'
                    AND (?5 IS NULL OR m.scope_id != ?5)
                    AND (?10 IS NULL OR m.scope_id = ?10)
                    AND (?11 IS NULL OR (
                        (m.sender_id = ?11 OR m.sender_id = m.scope_id)
                        AND EXISTS (SELECT 1 FROM contacts c WHERE c.contact_id = m.scope_id)))
                    AND (?4 IS NULL OR json_extract(a.value, '$.mime') = ?4)
                    AND (NOT ?12 OR json_extract(a.value, '$.mime') IN
                        ('video/webm', 'video/mp4', 'video/ogg', 'video/quicktime',
                         'video/x-m4v', 'video/matroska', 'video/x-matroska'))
                    AND (NOT ?13 OR json_extract(a.value, '$.mime') IN
                        ('image/png', 'image/jpeg', 'image/webp'))
                    AND (?7 IS NULL OR
                        replace(json_extract(a.value, '$.commons_source.page_url'), '%20', '_') = ?7)
                    AND (?8 IS NULL OR (json_extract(a.value, '$.commons_source.page_id') = ?8
                        AND lower(json_extract(a.value, '$.commons_source.revision')) = ?9))))
             ORDER BY m.rowid DESC, a.key ASC LIMIT ?3",
        )?;
        let (row_id, index) = after.map_or((i64::MAX, -1), |(row, index)| (row, i64::from(index)));
        let video_only = matches!(&filter, Some(AttachmentInventoryFilter::Video { .. }));
        let image_only = matches!(&filter, Some(AttachmentInventoryFilter::Image { .. }));
        let (mime, excluded_dm, query, url, page_id, revision, contact_id, account_id) =
            match filter {
                None => (None, None, None, None, None, None, None, None),
                Some(AttachmentInventoryFilter::Filename { query }) => {
                    (None, None, Some(query), None, None, None, None, None)
                }
                Some(AttachmentInventoryFilter::Dm {
                    contact_id,
                    account_id,
                    query,
                }) => (
                    None,
                    None,
                    query,
                    None,
                    None,
                    None,
                    contact_id,
                    Some(account_id),
                ),
                Some(AttachmentInventoryFilter::Gif {
                    query,
                    exclude_contact_id,
                }) => (
                    Some("image/gif"),
                    exclude_contact_id,
                    Some(query),
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
                Some(
                    AttachmentInventoryFilter::Video {
                        query,
                        exclude_contact_id,
                        account_id,
                    }
                    | AttachmentInventoryFilter::Image {
                        query,
                        exclude_contact_id,
                        account_id,
                    },
                ) => (
                    None,
                    exclude_contact_id,
                    Some(query),
                    None,
                    None,
                    None,
                    None,
                    Some(account_id),
                ),
                Some(AttachmentInventoryFilter::Commons {
                    page_url,
                    mime,
                    contact_id,
                    exclude_contact_id,
                }) => (
                    Some(mime),
                    exclude_contact_id,
                    None,
                    Some(page_url),
                    None,
                    None,
                    contact_id,
                    None,
                ),
                Some(AttachmentInventoryFilter::CommonsRevision {
                    page_id,
                    revision,
                    mime,
                }) => (
                    Some(mime),
                    None,
                    None,
                    None,
                    Some(page_id),
                    Some(revision),
                    None,
                    None,
                ),
            };
        let mut rows = stmt.query(params![
            row_id,
            index,
            limit,
            mime,
            excluded_dm,
            query,
            url,
            page_id,
            revision,
            contact_id,
            account_id,
            video_only,
            image_only
        ])?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(AttachmentInventoryRow {
                row_id: row.get(0)?,
                index: row.get(1)?,
                message_id: row.get(2)?,
                scope_kind: MessageScopeKind::from_str(&row.get::<_, String>(3)?)?,
                scope_id: row.get(4)?,
                blob_cid: row.get(5)?,
                filename: row.get(6)?,
                mime: row.get(7)?,
                plaintext_bytes: row.get(8)?,
            });
        }
        Ok(out)
    }

    /// Visit live references in one DM or across all saved contacts, newest
    /// saved messages first. Blocking preserves history, removal excludes it.
    /// The callback borrows one attachment at a time and must not re-enter
    /// the vault. Returns true if more references exist beyond the limit.
    ///
    /// # Errors
    /// Returns an error for an unknown or removed contact, malformed data,
    /// a database failure or a rejected reference.
    pub fn visit_dm_attachments(
        &self,
        contact_id: Option<&str>,
        limit: u32,
        visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        Self::visit_dm_attachments_on(&conn, contact_id, limit, visit)
    }

    fn visit_dm_attachments_on(
        conn: &Connection,
        contact_id: Option<&str>,
        limit: u32,
        mut visit: impl FnMut(&str) -> Result<()>,
    ) -> Result<bool> {
        Self::visit_attachment_plans_on(conn, contact_id, limit, false, |raw, _| visit(raw))
    }

    /// Visit the same live references as [`Self::visit_dm_attachments`]
    /// with the saved copy goal, if any, from the same database snapshot.
    /// No contact identifiers leave this query. Do not re-enter the vault.
    ///
    /// # Errors
    /// Rejects malformed references, invalid goals and database or visitor errors.
    pub fn visit_dm_attachment_goals(
        &self,
        limit: u32,
        visit: impl FnMut(&str, Option<u8>) -> Result<()>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        Self::visit_attachment_plans_on(&conn, None, limit, true, visit)
    }

    fn visit_attachment_plans_on(
        conn: &Connection,
        contact_id: Option<&str>,
        limit: u32,
        with_goals: bool,
        mut visit: impl FnMut(&str, Option<u8>) -> Result<()>,
    ) -> Result<bool> {
        let (scan, filter) = if let Some(id) = contact_id {
            if Self::read_dm_removed(conn, id)?
                || !conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM contacts WHERE contact_id = ?1)",
                    [id],
                    |row| row.get::<_, bool>(0),
                )?
            {
                return Err(VaultError::NotFound("DM contact".into()));
            }
            ("", "AND m.scope_id = ?2")
        } else {
            // Walk rowids directly. The scope index groups contacts together
            // and would require sorting all of their references before LIMIT.
            (
                "NOT INDEXED",
                "AND EXISTS (SELECT 1 FROM contacts c WHERE c.contact_id = m.scope_id)
                 AND NOT EXISTS (SELECT 1 FROM removed_dm_contacts r WHERE r.contact_id = m.scope_id)",
            )
        };
        // Do not require a preferences table for older read-only backups.
        let goal = if with_goals {
            "(SELECT copies FROM relay_copy_goals WHERE contact_id = m.scope_id)"
        } else {
            "NULL"
        };
        // A stopped vault cannot run the expiry worker. Filter each message
        // before the reference limit so an older independent grant still counts.
        // Backups from before DM timers have none of these tables. If timer
        // settings exist but their deadlines are missing, let preparation fail.
        let has_timers: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sqlite_schema
                WHERE name IN ('dm_expirations', 'dm_retention', 'dm_retention_revision'))",
            [],
            |row| row.get(0),
        )?;
        let live = if has_timers {
            "AND NOT EXISTS (SELECT 1 FROM dm_expirations e
                 WHERE e.message_id = m.message_id AND e.expires_at_ms <= unixepoch() * 1000)"
        } else {
            ""
        };
        // json_each also walks objects, including an empty object with no rows.
        // Surface an invalid container as one rejected row instead of skipping it.
        let sql = format!(
            "SELECT a.value, a.type, {goal}
             FROM messages m {scan} CROSS JOIN json_each(
                 CASE WHEN json_valid(m.attachments_json) AND json_type(m.attachments_json) = 'array'
                      THEN m.attachments_json ELSE 'null' END
             ) a
             WHERE m.scope_kind = 'dm' AND m.deleted = 0 AND m.attachments_json NOT IN ('', '[]')
               AND m.sender_id IN (m.scope_id, (SELECT account_id FROM local_account WHERE singleton_id = 1))
               {filter} {live}
             ORDER BY m.rowid DESC, a.key ASC LIMIT ?1",
        );
        let mut stmt = conn.prepare(&sql)?;
        let maximum = i64::from(limit) + 1;
        let mut rows = if let Some(id) = contact_id {
            stmt.query(params![maximum, id])?
        } else {
            stmt.query([maximum])?
        };
        for _ in 0..limit {
            let Some(row) = rows.next()? else {
                return Ok(false);
            };
            if row.get_ref(1)?.as_str().ok() != Some("object") {
                return Err(VaultError::InvalidInput("unreadable DM attachment".into()));
            }
            let copies: Option<u8> = row.get(2)?;
            if copies.is_some_and(|n| !(1..=32).contains(&n)) {
                return Err(VaultError::CorruptVault("invalid DM copy goal".into()));
            }
            visit(
                row.get_ref(0)?
                    .as_str()
                    .map_err(|_| VaultError::InvalidInput("unreadable DM attachment".into()))?,
                copies,
            )?;
        }
        Ok(rows.next()?.is_some())
    }

    /// Check retained attachments belonging to other conversations, including
    /// queued messages. The predicate borrows the encoded CID and media key
    /// directly from the row and must not re-enter the vault.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the database or attachment metadata is unreadable.
    pub fn any_other_conversation_attachment(
        &self,
        scope: MessageScopeKind,
        scope_id: &str,
        mut matches: impl FnMut(&str, &str) -> bool,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT json_extract(a.value, '$.blob_cid'), json_extract(a.value, '$.media_key')
             FROM messages m CROSS JOIN json_each(m.attachments_json) a
             WHERE m.deleted = 0 AND m.attachments_json NOT IN ('', '[]')
               AND (m.scope_kind <> ?1 OR m.scope_id <> ?2)
               AND a.type = 'object'",
        )?;
        let mut rows = stmt.query(params![scope.as_str(), scope_id])?;
        while let Some(row) = rows.next()? {
            let cid = row.get_ref(0)?.as_str().unwrap_or_default();
            let key = row.get_ref(1)?.as_str().unwrap_or_default();
            if matches(cid, key) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns distinct attachment digests retained by live messages, including
    /// messages committed to the local outbox. The scan never returns media keys.
    ///
    /// # Errors
    ///
    /// Returns a vault error if the database or attachment metadata is unreadable.
    pub fn list_live_attachment_cids(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT DISTINCT json_extract(a.value, '$.blob_cid')
             FROM messages m CROSS JOIN json_each(
                 CASE WHEN m.attachments_json = '' THEN '[]' ELSE m.attachments_json END
             ) a
             WHERE m.deleted = 0 AND m.attachments_json NOT IN ('', '[]')
               AND a.type = 'object'
               AND json_type(a.value, '$.blob_cid') = 'text'",
        )?;
        let values = stmt.query_map([], |row| row.get(0))?;
        values
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Lists messages in `(scope_kind, scope_id)` ordered by `created_at_ms ASC, message_id ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_messages(
        &self,
        scope_kind: MessageScopeKind,
        scope_id: &str,
    ) -> Result<Vec<MessageRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                    sender_id, sender_alias, body, attachments_json, embed_json,
                    receipt_state, deleted, edited_at_ms, created_at_ms
             FROM messages
             WHERE scope_kind = ?1 AND scope_id = ?2
             ORDER BY created_at_ms ASC, message_id ASC",
        )?;
        let rows = stmt.query_map(params![scope_kind.as_str(), scope_id], read_message_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_message(row?)?);
        }
        Ok(out)
    }

    /// Convenience helper listing 1:1 DM messages for `contact_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_dm_messages(&self, contact_id: &str) -> Result<Vec<MessageRecord>> {
        self.list_messages(MessageScopeKind::Dm, contact_id)
    }

    /// Counts unread messages from active DM contacts without reading message bodies.
    ///
    /// # Errors
    /// Returns a vault error if the counts cannot be read.
    pub fn unread_dm_counts(&self) -> Result<BTreeMap<String, u64>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT m.scope_id, count(*) FROM messages m
             JOIN contacts c ON c.contact_id = m.scope_id
             WHERE m.scope_kind = 'dm' AND m.sender_id = m.scope_id AND m.deleted = 0
               AND m.receipt_state <> 'read_by_recipient'
               AND NOT EXISTS (SELECT 1 FROM removed_dm_contacts r WHERE r.contact_id = m.scope_id)
             GROUP BY m.scope_id",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut counts = BTreeMap::new();
        for row in rows {
            let (contact_id, count) = row?;
            counts.insert(contact_id, sql_to_u64(count, "unread count")?);
        }
        Ok(counts)
    }

    /// Returns a bounded page starting at a given DM or the first unread DM.
    /// The flag indicates whether an earlier history page exists.
    ///
    /// # Errors
    /// Returns a vault error if the database cannot be read.
    pub fn dm_history_from(
        &self,
        contact_id: &str,
        message_id: Option<&str>,
        limit: u16,
    ) -> Result<(Vec<MessageRecord>, bool)> {
        let start_filter = if message_id.is_some() {
            "AND message_id = ?3"
        } else {
            "AND sender_id = scope_id AND deleted = 0 AND receipt_state <> 'read_by_recipient'"
        };
        let sql = format!(
            "WITH start AS (
                SELECT created_at_ms, message_id FROM messages
                WHERE scope_kind = 'dm' AND scope_id = ?1 {start_filter}
                  AND EXISTS (SELECT 1 FROM contacts WHERE contact_id = ?1)
                ORDER BY created_at_ms, message_id LIMIT 1
             )
             SELECT message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                    sender_id, sender_alias, body, attachments_json, embed_json,
                    receipt_state, deleted, edited_at_ms, created_at_ms,
                    EXISTS (
                        SELECT 1 FROM messages WHERE scope_kind = 'dm' AND scope_id = ?1
                        AND (created_at_ms, message_id) < (SELECT created_at_ms, message_id FROM start)
                    ) AS has_older
             FROM messages WHERE scope_kind = 'dm' AND scope_id = ?1
               AND (created_at_ms, message_id) >= (SELECT created_at_ms, message_id FROM start)
             ORDER BY created_at_ms, message_id LIMIT ?2",
        );
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = if let Some(message_id) = message_id {
            stmt.query(params![contact_id, limit, message_id])?
        } else {
            stmt.query(params![contact_id, limit])?
        };
        let mut messages = Vec::with_capacity(usize::from(limit));
        let mut has_older = false;
        while let Some(row) = rows.next()? {
            if messages.is_empty() {
                has_older = row.get("has_older")?;
            }
            messages.push(tuple_to_message(read_message_tuple(row)?)?);
        }
        Ok((messages, has_older))
    }

    /// Lists the newest saved messages for a contact, optionally before or at a cursor.
    ///
    /// # Errors
    /// Returns a vault error if the cursor or database cannot be read.
    pub fn list_dm_message_page(
        &self,
        contact_id: &str,
        boundary: Option<&DmSearchCursor>,
        inclusive: bool,
        limit: u16,
    ) -> Result<Vec<MessageRecord>> {
        let filter = match (boundary, inclusive) {
            (None, _) => "",
            (Some(_), true) => " AND (created_at_ms, message_id) <= (?3, ?4)",
            (Some(_), false) => " AND (created_at_ms, message_id) < (?3, ?4)",
        };
        let sql = format!(
            "SELECT message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                    sender_id, sender_alias, body, attachments_json, embed_json,
                    receipt_state, deleted, edited_at_ms, created_at_ms
             FROM messages WHERE scope_kind = 'dm' AND scope_id = ?1{filter}
             ORDER BY created_at_ms DESC, message_id DESC LIMIT ?2"
        );
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = if let Some(cursor) = boundary {
            stmt.query(params![
                contact_id,
                limit,
                u64_to_sql(cursor.created_at_ms, "created_at_ms")?,
                cursor.message_id
            ])?
        } else {
            stmt.query(params![contact_id, limit])?
        };
        let mut page = Vec::with_capacity(usize::from(limit));
        while let Some(row) = rows.next()? {
            page.push(tuple_to_message(read_message_tuple(row)?)?);
        }
        Ok(page)
    }

    /// Reads unconfirmed outgoing DMs and their retry schedule without reading message bodies.
    ///
    /// # Errors
    /// Returns an error if the database or cursor cannot be read.
    pub fn list_pending_dms(
        &self,
        sender_id: &str,
        before: Option<&DmSearchCursor>,
        limit: u16,
    ) -> Result<Vec<PendingDm>> {
        let boundary = if before.is_some() {
            " AND (m.created_at_ms, m.message_id) < (?3, ?4)"
        } else {
            ""
        };
        let sql = format!(
            "SELECT m.message_id, m.scope_id, m.receipt_state, m.created_at_ms,
                    o.attempts, o.next_retry_ms
             FROM messages m
             LEFT JOIN outbox_journal o ON o.entry_id = 'dm:' || m.message_id AND o.target_id = m.scope_id
             WHERE m.sender_id = ?1 AND m.scope_kind = 'dm' AND m.deleted = 0
               AND m.receipt_state IN ('queued_local', 'accepted_by_carrier'){boundary}
             ORDER BY m.created_at_ms DESC, m.message_id DESC LIMIT ?2"
        );
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = if let Some(before) = before {
            let time = u64_to_sql(before.created_at_ms, "created_at_ms")?;
            stmt.query(params![sender_id, limit, time, before.message_id])?
        } else {
            stmt.query(params![sender_id, limit])?
        };
        let mut messages = Vec::with_capacity(usize::from(limit));
        while let Some(row) = rows.next()? {
            let retry = match row.get::<_, Option<i64>>(4)? {
                Some(attempts) => Some(PendingDmRetry {
                    attempts: sql_to_u32(attempts, "attempts")?,
                    next_retry_ms: sql_to_u64(row.get(5)?, "next_retry_ms")?,
                }),
                None => None,
            };
            messages.push(PendingDm {
                message_id: row.get(0)?,
                contact_id: row.get(1)?,
                receipt_state: row.get::<_, String>(2)?.parse()?,
                created_at_ms: sql_to_u64(row.get(3)?, "created_at_ms")?,
                retry,
            });
        }
        Ok(messages)
    }

    /// Finds the 32 newest matching text DMs attached to active contacts.
    ///
    /// `cancelled` is checked between rows so a locked or closed vault can stop the scan.
    ///
    /// # Errors
    ///
    /// Returns an error if the vault cannot read the saved messages.
    pub fn search_dm_messages(
        &self,
        query: &str,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<DmSearchMatch>> {
        Ok(self
            .search_dm_message_page(query, None, None, cancelled)?
            .matches)
    }

    /// Finds up to 32 matching text DMs before the supplied boundary.
    ///
    /// A contact filter narrows the scan to an active contact in the same unlocked vault.
    /// `cancelled` is checked between rows.
    ///
    /// # Errors
    ///
    /// Returns an error if the cursor cannot be represented or reading fails.
    pub fn search_dm_message_page(
        &self,
        query: &str,
        contact_id: Option<&str>,
        before: Option<&DmSearchCursor>,
        cancelled: impl Fn() -> bool,
    ) -> Result<DmSearchPage> {
        self.search_saved_message_page(
            query,
            SavedMessageScope::Dms(contact_id),
            before,
            cancelled,
            |contact_id, mut hit| DmSearchMatch {
                message_id: std::mem::take(&mut hit.message_id),
                contact_id,
                sender_id: std::mem::take(&mut hit.sender_id),
                sender_alias: std::mem::take(&mut hit.sender_alias),
                excerpt: std::mem::take(&mut hit.excerpt),
                created_at_ms: hit.created_at_ms,
            },
        )
    }

    /// Finds the next page of saved text matches within an authorized channel.
    ///
    /// The caller is responsible for verifying current channel access.
    ///
    /// # Errors
    ///
    /// Returns an error if the cursor cannot be represented or reading fails.
    pub fn search_channel_message_page(
        &self,
        query: &str,
        channel_id: &str,
        before: Option<&DmSearchCursor>,
        cancelled: impl Fn() -> bool,
    ) -> Result<SavedMessageSearchPage<SavedMessageMatch>> {
        self.search_saved_message_page(
            query,
            SavedMessageScope::Channel(channel_id),
            before,
            cancelled,
            |_, hit| hit,
        )
    }

    /// Finds the next page of saved text matches in channels of one Space.
    ///
    /// The caller is responsible for verifying current Space membership.
    ///
    /// # Errors
    ///
    /// Returns an error if the cursor cannot be represented or reading fails.
    pub fn search_space_message_page(
        &self,
        query: &str,
        space_id: &str,
        before: Option<&DmSearchCursor>,
        cancelled: impl Fn() -> bool,
    ) -> Result<SavedMessageSearchPage<SpaceSearchMatch>> {
        self.search_saved_message_page(
            query,
            SavedMessageScope::Space(space_id),
            before,
            cancelled,
            |channel_id, message| SpaceSearchMatch {
                channel_id,
                message,
            },
        )
    }

    fn search_saved_message_page<M>(
        &self,
        query: &str,
        scope: SavedMessageScope<'_>,
        before: Option<&DmSearchCursor>,
        cancelled: impl Fn() -> bool,
        match_for_scope: impl Fn(String, SavedMessageMatch) -> M,
    ) -> Result<SavedMessageSearchPage<M>> {
        const MAX_HITS: usize = 32;
        const PAGE_LIMIT: usize = 128;
        const SELECT_ROWS: &str =
            "SELECT m.message_id, m.scope_id, m.sender_id, m.sender_alias, m.body,
                    m.created_at_ms, m.thread_root_id FROM messages m";
        let (scope_filter, scope_id) = match scope {
            SavedMessageScope::Dms(None) => (
                "JOIN contacts c ON c.contact_id = m.scope_id WHERE m.scope_kind = 'dm'
                 AND NOT EXISTS (SELECT 1 FROM removed_dm_contacts r WHERE r.contact_id = m.scope_id)",
                None,
            ),
            SavedMessageScope::Dms(Some(contact_id)) => (
                "JOIN contacts c ON c.contact_id = m.scope_id
                 WHERE m.scope_kind = 'dm' AND m.scope_id = ?
                 AND NOT EXISTS (SELECT 1 FROM removed_dm_contacts r WHERE r.contact_id = m.scope_id)",
                Some(contact_id),
            ),
            SavedMessageScope::Channel(channel_id) => (
                "WHERE m.scope_kind = 'channel' AND m.scope_id = ?",
                Some(channel_id),
            ),
            SavedMessageScope::Space(space_id) => (
                "JOIN channels ch ON ch.channel_id = m.scope_id
                 WHERE m.scope_kind = 'channel' AND ch.space_id = ?",
                Some(space_id),
            ),
        };
        let term = Zeroizing::new(query.to_lowercase());
        let mut hits = Vec::with_capacity(MAX_HITS + 1);
        let mut page_end = None;
        let mut before = before
            .map(|cursor| {
                Ok::<_, VaultError>((
                    u64_to_sql(cursor.created_at_ms, "created_at_ms")?,
                    cursor.message_id.clone(),
                ))
            })
            .transpose()?;
        while !cancelled() && hits.len() <= MAX_HITS {
            // Release the connection between pages so writes can proceed during a long scan.
            let conn = self.lock_conn()?;
            let boundary = if before.is_some() {
                " AND (m.created_at_ms, m.message_id) < (?, ?)"
            } else {
                ""
            };
            let sql = format!(
                "{SELECT_ROWS} {scope_filter} AND m.deleted = 0 AND m.body <> ''{boundary}
                 ORDER BY m.created_at_ms DESC, m.message_id DESC LIMIT {PAGE_LIMIT}"
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut messages = match (scope_id, before.as_ref()) {
                (Some(scope), Some((time, id))) => stmt.query(params![scope, time, id])?,
                (Some(scope), None) => stmt.query(params![scope])?,
                (None, Some((time, id))) => stmt.query(params![time, id])?,
                (None, None) => stmt.query([])?,
            };
            let mut scanned = 0;
            while !cancelled()
                && hits.len() <= MAX_HITS
                && let Some(row) = messages.next()?
            {
                let time: i64 = row.get(5)?;
                let id: String = row.get(0)?;
                before = Some((time, id.clone()));
                scanned += 1;
                let alias = Zeroizing::new(row.get::<_, String>(3)?);
                let body = Zeroizing::new(row.get::<_, String>(4)?);
                let lowered = Zeroizing::new(body.to_lowercase());
                let body_match = lowered.find(term.as_str());
                if body_match.is_some()
                    || Zeroizing::new(alias.to_lowercase()).contains(term.as_str())
                {
                    let created_at_ms = sql_to_u64(time, "created_at_ms")?;
                    if hits.len() + 1 == MAX_HITS {
                        page_end = Some(DmSearchCursor {
                            created_at_ms,
                            message_id: id.clone(),
                        });
                    }
                    hits.push(match_for_scope(
                        row.get(1)?,
                        SavedMessageMatch {
                            message_id: id,
                            thread_root_id: row.get(6)?,
                            sender_id: row.get(2)?,
                            sender_alias: alias.to_string(),
                            excerpt: dm_search_excerpt(&body, body_match),
                            created_at_ms,
                        },
                    ));
                }
            }
            if scanned < PAGE_LIMIT {
                break;
            }
        }
        let next = if hits.len() > MAX_HITS {
            hits.pop();
            page_end
        } else {
            None
        };
        Ok(SavedMessageSearchPage {
            matches: hits,
            next,
        })
    }

    /// Convenience helper listing Space channel messages for `channel_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_channel_messages(&self, channel_id: &str) -> Result<Vec<MessageRecord>> {
        self.list_messages(MessageScopeKind::Channel, channel_id)
    }

    /// Lists messages belonging to a thread (`thread_root_id`) inside `channel_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_thread_messages(
        &self,
        channel_id: &str,
        thread_root_id: &str,
    ) -> Result<Vec<MessageRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT message_id, scope_kind, scope_id, thread_root_id, reply_to_id,
                    sender_id, sender_alias, body, attachments_json, embed_json,
                    receipt_state, deleted, edited_at_ms, created_at_ms
             FROM messages
             WHERE scope_kind = 'channel' AND scope_id = ?1
               AND (message_id = ?2 OR thread_root_id = ?2)
             ORDER BY created_at_ms ASC, message_id ASC",
        )?;
        let rows = stmt.query_map(params![channel_id, thread_root_id], read_message_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_message(row?)?);
        }
        Ok(out)
    }

    /// Transitions a message's `ReceiptState`, rejecting backwards regressions.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if `message_id` does not exist, or
    /// [`VaultError::InvalidReceiptTransition`] if `next < current`.
    pub fn transition_message_receipt(
        &self,
        message_id: &str,
        next: ReceiptState,
    ) -> Result<ReceiptState> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT receipt_state FROM messages WHERE message_id = ?1",
                params![message_id],
                |row| row.get(0),
            )
            .optional()?;
        let current_str = raw.ok_or_else(|| VaultError::NotFound(message_id.to_string()))?;
        let current = ReceiptState::from_str(&current_str)?;
        if !current.can_transition_to(next) {
            return Err(VaultError::InvalidReceiptTransition {
                current,
                attempted: next,
            });
        }
        if next > current {
            tx.execute(
                "UPDATE messages SET receipt_state = ?1 WHERE message_id = ?2",
                params![next.as_str(), message_id],
            )?;
        }
        tx.commit()?;
        Ok(next)
    }

    /// Records carrier/relay acceptance (`AcceptedByCarrier`) without ever conflating
    /// relay queuing with recipient decryption.
    ///
    /// If the message has already progressed to `DeliveredToRecipient` or
    /// `ReadByRecipient` via an out-of-order end-to-end ack, its higher state is preserved.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if `message_id` does not exist.
    pub fn record_carrier_acceptance(&self, message_id: &str) -> Result<ReceiptState> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let raw: Option<String> = tx
            .query_row(
                "SELECT receipt_state FROM messages WHERE message_id = ?1",
                params![message_id],
                |row| row.get(0),
            )
            .optional()?;
        let current_str = raw.ok_or_else(|| VaultError::NotFound(message_id.to_string()))?;
        let current = ReceiptState::from_str(&current_str)?;
        let updated = current.max(ReceiptState::AcceptedByCarrier);
        if updated > current {
            tx.execute(
                "UPDATE messages SET receipt_state = ?1 WHERE message_id = ?2",
                params![updated.as_str(), message_id],
            )?;
        }
        tx.commit()?;
        Ok(updated)
    }

    /// Records a storage acknowledgment for a forwarded outgoing DM without
    /// changing its receipt state or stopping retries. Returns true only for a
    /// new marker. The caller must verify the storage response before recording it.
    ///
    /// # Errors
    /// Returns an error if the vault cannot persist the marker.
    pub fn record_dm_storage_ack(&self, message_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.execute(
            "INSERT INTO dm_storage_acks (entry_id)
             SELECT entry_id FROM unconfirmed_forwarded_dms WHERE message_id = ?1
             ON CONFLICT(entry_id) DO NOTHING",
            [message_id],
        )? != 0)
    }

    /// Reports storage evidence only while the outgoing DM awaits confirmation
    /// and the matching retry packet is still present.
    ///
    /// # Errors
    /// Returns an error if the vault cannot read the message or its journal entry.
    pub fn dm_storage_acknowledged(&self, message_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM unconfirmed_forwarded_dms
             JOIN dm_storage_acks USING (entry_id) WHERE message_id = ?1)",
            [message_id],
            |row| row.get(0),
        )?)
    }

    // A router need not be identifiable across messages. Check the live
    // journal under the same lock as the subsequent read or write.
    fn dm_router_storage_tag(
        conn: &Connection,
        message_id: &str,
        router_key: &[u8; 32],
    ) -> Result<Option<blake3::Hash>> {
        let key = conn
            .query_row(
                "SELECT k.receipt_key FROM messages m
                 JOIN dm_receipt_keys k USING (message_id)
                 JOIN local_account a ON a.account_id = m.sender_id
                 JOIN outbox_journal o ON o.entry_id = 'dm:' || m.message_id AND o.target_id = m.scope_id
                 WHERE m.message_id = ?1 AND m.scope_kind = 'dm' AND m.sender_id <> m.scope_id
                   AND m.deleted = 0 AND m.receipt_state IN ('queued_local', 'accepted_by_carrier')",
                [message_id],
                |row| Ok(Zeroizing::new(row.get::<_, [u8; 32]>(0)?)),
            )
            .optional()?;
        Ok(key.map(|key| {
            let mut tag = blake3::Hasher::new_keyed(&key);
            tag.update(b"wbg.v1.dm-storage-router\0");
            tag.update(message_id.as_bytes());
            tag.update(router_key);
            tag.finalize()
        }))
    }

    /// Remember a verified router storage report without changing delivery state.
    /// A late report for a completed or removed DM is ignored.
    ///
    /// # Errors
    /// Returns an error if the vault cannot persist the timestamp.
    pub fn record_dm_router_storage_ack(
        &self,
        message_id: &str,
        router_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let Some(tag) = Self::dm_router_storage_tag(&conn, message_id, router_key)? else {
            return Ok(false);
        };
        Ok(conn.execute(
            "INSERT INTO dm_router_storage_acks VALUES ('dm:' || ?1, ?2, ?3)
             ON CONFLICT(entry_id, router_tag) DO UPDATE SET stored_at_ms = excluded.stored_at_ms
             WHERE excluded.stored_at_ms > stored_at_ms",
            params![message_id, tag.as_bytes(), u64_to_sql(now_ms, "now_ms")?],
        )? != 0)
    }

    /// Check whether this pending DM has a storage report from this router since the cutoff.
    ///
    /// # Errors
    /// Returns an error if the vault cannot read the report.
    pub fn has_recent_dm_router_storage_ack(
        &self,
        message_id: &str,
        router_key: &[u8; 32],
        since_ms: u64,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let Some(tag) = Self::dm_router_storage_tag(&conn, message_id, router_key)? else {
            return Ok(false);
        };
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM dm_router_storage_acks
             WHERE entry_id = 'dm:' || ?1 AND router_tag = ?2 AND stored_at_ms >= ?3)",
            params![
                message_id,
                tag.as_bytes(),
                u64_to_sql(since_ms, "since_ms")?
            ],
            |row| row.get(0),
        )?)
    }

    /// Records an authenticated end-to-end recipient receipt (`DeliveredToRecipient` or
    /// `ReadByRecipient`), monotonically advancing state.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidReceiptTransition`] if `recipient_state` is not a
    /// recipient-confirmed state (`DeliveredToRecipient` or `ReadByRecipient`), or
    /// [`VaultError::NotFound`] if `message_id` is absent.
    pub fn record_recipient_receipt(
        &self,
        message_id: &str,
        recipient_state: ReceiptState,
    ) -> Result<ReceiptState> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = Self::write_recipient_receipt(&tx, message_id, recipient_state)?;
        tx.commit()?;
        Ok(updated)
    }

    /// Whether a received DM was first read without sharing a receipt.
    ///
    /// # Errors
    /// Returns an error if the privacy decision cannot be read.
    pub fn dm_read_is_private(&self, message_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Self::private_read_on(&conn, message_id)
    }

    fn private_read_on(conn: &Connection, message_id: &str) -> Result<bool> {
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM dm_private_reads WHERE message_id = ?1)",
            [message_id],
            |row| row.get(0),
        )?)
    }

    /// Records a local read and its pending receipt in one transaction.
    ///
    /// A repeated request keeps any pending receipt's retry schedule.
    /// With no receipt, the first read of an incoming DM stays private. A
    /// later request cannot queue a receipt, including after changing settings.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing message or a database failure.
    pub fn commit_dm_read(&self, message_id: &str, receipt: Option<&OutboxEntry>) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if receipt.is_none() {
            tx.execute(
                "INSERT INTO dm_private_reads (message_id)
                 SELECT message_id FROM messages WHERE message_id = ?1
                   AND scope_kind = 'dm' AND sender_id = scope_id
                   AND receipt_state <> 'read_by_recipient'
                 ON CONFLICT(message_id) DO NOTHING",
                [message_id],
            )?;
        }
        Self::write_recipient_receipt(&tx, message_id, ReceiptState::ReadByRecipient)?;
        if let Some(entry) = receipt
            && !Self::private_read_on(&tx, message_id)?
        {
            let pending: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox_journal WHERE entry_id = ?1)",
                [&entry.entry_id],
                |row| row.get(0),
            )?;
            if !pending {
                Self::write_outbox_entry(&tx, entry)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Records a verified DM receipt and clears the corresponding retry in one transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid receipt state, missing message, or database failure.
    pub fn commit_dm_receipt(
        &self,
        message_id: &str,
        recipient_state: ReceiptState,
    ) -> Result<ReceiptState> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = Self::write_recipient_receipt(&tx, message_id, recipient_state)?;
        tx.execute(
            "DELETE FROM outbox_journal WHERE entry_id = ?1",
            params![format!("dm:{message_id}")],
        )?;
        tx.commit()?;
        Ok(updated)
    }

    fn write_recipient_receipt(
        conn: &Connection,
        message_id: &str,
        recipient_state: ReceiptState,
    ) -> Result<ReceiptState> {
        let raw: Option<String> = conn
            .query_row(
                "SELECT receipt_state FROM messages WHERE message_id = ?1",
                params![message_id],
                |row| row.get(0),
            )
            .optional()?;
        let current_str = raw.ok_or_else(|| VaultError::NotFound(message_id.to_string()))?;
        let current = ReceiptState::from_str(&current_str)?;
        if !recipient_state.is_recipient_confirmed() {
            return Err(VaultError::InvalidReceiptTransition {
                current,
                attempted: recipient_state,
            });
        }
        let updated = current.max(recipient_state);
        if updated > current {
            conn.execute(
                "UPDATE messages SET receipt_state = ?1 WHERE message_id = ?2",
                params![updated.as_str(), message_id],
            )?;
        }
        Ok(updated)
    }

    /// Adds or removes `(message_id, sender_id, emoji)` and returns the updated
    /// aggregated reaction counts for `message_id`.
    ///
    /// Adding reactions to a tombstoned message is rejected with [`VaultError::Tombstoned`].
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Tombstoned`] if `message_id` has been deleted and `remove == false`,
    /// or [`VaultError`] on database failure.
    pub fn set_reaction(
        &self,
        message_id: &str,
        sender_id: &str,
        emoji: &str,
        remove: bool,
    ) -> Result<Vec<ReactionSummary>> {
        if emoji.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "reaction emoji must not be empty".to_string(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if remove {
            tx.execute(
                "DELETE FROM reactions WHERE message_id = ?1 AND sender_id = ?2 AND emoji = ?3",
                params![message_id, sender_id, emoji],
            )?;
        } else {
            let tombstoned: bool = tx
                .query_row(
                    "SELECT 1 FROM tombstones WHERE message_id = ?1",
                    params![message_id],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if tombstoned {
                return Err(VaultError::Tombstoned(message_id.to_string()));
            }
            tx.execute(
                "INSERT OR IGNORE INTO reactions (message_id, sender_id, emoji)
                 VALUES (?1, ?2, ?3)",
                params![message_id, sender_id, emoji],
            )?;
        }
        let summaries = query_reaction_counts_conn(&tx, message_id)?;
        tx.commit()?;
        Ok(summaries)
    }

    /// Computes aggregated per-emoji reaction counts and sorted `sender_ids` for `message_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_reaction_counts(&self, message_id: &str) -> Result<Vec<ReactionSummary>> {
        let conn = self.lock_conn()?;
        query_reaction_counts_conn(&conn, message_id)
    }

    /// Records a deletion tombstone `(message_id, deleted_by, deleted_at_ms)`,
    /// marks opaque media handles before redacting the message and attachment data,
    /// clears reactions on `message_id`, and permanently blocks future resurrection.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure.
    pub fn apply_tombstone(
        &self,
        message_id: &str,
        deleted_by: &str,
        deleted_at_ms: u64,
        handle: impl Fn(&str, &str) -> Option<[u8; 32]>,
    ) -> Result<TombstoneRecord> {
        self.apply_tombstone_with_retraction(message_id, deleted_by, deleted_at_ms, handle, None)
    }

    /// Commit redaction and the sender's optional signed DM deletion together.
    /// Receiving a deletion or deleting for this device alone uses `apply_tombstone`.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched author, recipient or journal key. Any database
    /// or packet write failure rolls back the entire deletion.
    pub fn apply_tombstone_with_retraction(
        &self,
        message_id: &str,
        deleted_by: &str,
        deleted_at_ms: u64,
        handle: impl Fn(&str, &str) -> Option<[u8; 32]>,
        retraction: Option<&OutboxEntry>,
    ) -> Result<TombstoneRecord> {
        let ts = u64_to_sql(deleted_at_ms, "deleted_at_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::redact_message(&tx, message_id, deleted_by, ts, &handle)?;
        if let Some(entry) = retraction {
            let matches: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE message_id = ?1
                  AND scope_kind = 'dm' AND sender_id = ?2 AND scope_id = ?3)",
                params![message_id, deleted_by, entry.target_id],
                |row| row.get(0),
            )?;
            if !matches || entry.entry_id != format!("del:{message_id}:{}", entry.target_id) {
                return Err(VaultError::InvalidInput("mismatched DM deletion".into()));
            }
            Self::write_outbox_entry(&tx, entry)?;
        }
        let stored = tx.query_row(
            "SELECT message_id, deleted_by, deleted_at_ms
             FROM tombstones WHERE message_id = ?1",
            params![message_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )?;
        tx.commit()?;
        Ok(TombstoneRecord {
            message_id: stored.0,
            deleted_by: stored.1,
            deleted_at_ms: sql_to_u64(stored.2, "deleted_at_ms")?,
        })
    }

    /// Redacts up to 64 due DMs without issuing peer deletion requests.
    /// Returns only committed (message ID, contact ID) pairs for local cleanup.
    ///
    /// # Errors
    /// A failed batch is rolled back, leaving the original deadlines intact.
    pub fn expire_local_dms(
        &self,
        now_ms: u64,
        handle: impl Fn(&str, &str) -> Option<[u8; 32]>,
    ) -> Result<Vec<(String, String)>> {
        let ts = u64_to_sql(now_ms, "now_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let due = {
            let mut stmt = tx.prepare(
                "SELECT e.message_id, m.scope_id FROM dm_expirations e
                 JOIN messages m ON m.message_id = e.message_id
                 WHERE e.expires_at_ms <= ?1 AND m.scope_kind = 'dm' AND m.deleted = 0
                 ORDER BY e.expires_at_ms LIMIT 64",
            )?;
            stmt.query_map([ts], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if !due.is_empty() {
            let owner: String = tx.query_row(
                "SELECT account_id FROM local_account WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )?;
            for (id, _) in &due {
                Self::redact_message(&tx, id, &owner, ts, &handle)?;
            }
        }
        tx.commit()?;
        Ok(due)
    }

    fn redact_message(
        tx: &rusqlite::Transaction<'_>,
        message_id: &str,
        deleted_by: &str,
        ts: i64,
        handle: &impl Fn(&str, &str) -> Option<[u8; 32]>,
    ) -> Result<()> {
        {
            // Only use references already stored with this message. An incoming
            // deletion cannot supply handles for other files.
            let mut saved = tx.prepare(
                "SELECT attachments_json FROM messages
                 WHERE message_id = ?1 AND deleted = 0 AND attachments_json NOT IN ('', '[]')",
            )?;
            revoke_media_handles(tx, saved.query([message_id])?, handle)?;
        }
        device_link::chat::inbox::record_deletion(tx, message_id)?;
        tx.execute(
            "INSERT INTO tombstones (message_id, deleted_by, deleted_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(message_id) DO NOTHING",
            params![message_id, deleted_by, ts],
        )?;

        tx.execute(
            "UPDATE messages
             SET body = '', attachments_json = '[]', embed_json = '', deleted = 1, edited_at_ms = NULL
             WHERE message_id = ?1",
            params![message_id],
        )?;

        tx.execute(
            "DELETE FROM reactions WHERE message_id = ?1",
            params![message_id],
        )?;
        tx.execute(
            "UPDATE dm_send_operations SET request_digest = NULL WHERE message_id = ?1",
            params![message_id],
        )?;
        tx.execute(
            "DELETE FROM outbox_journal WHERE entry_id = ?1
             AND EXISTS (
                SELECT 1 FROM messages WHERE message_id = ?2 AND scope_kind = 'dm' AND sender_id = ?3
             )",
            params![format!("dm:{message_id}"), message_id, deleted_by],
        )?;
        remove_tombstoned_updates(tx, Some(message_id))?;
        tx.execute(
            "DELETE FROM pending_dm_edits WHERE message_id = ?1",
            [message_id],
        )?;
        Ok(())
    }

    /// Fetches a tombstone by `message_id`, if present.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_tombstone(&self, message_id: &str) -> Result<Option<TombstoneRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT message_id, deleted_by, deleted_at_ms
                 FROM tombstones WHERE message_id = ?1",
                params![message_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(id, by, ts)| {
            Ok(TombstoneRecord {
                message_id: id,
                deleted_by: by,
                deleted_at_ms: sql_to_u64(ts, "deleted_at_ms")?,
            })
        })
        .transpose()
    }

    // -------------------------------------------------------------------------
    // 8. outbox_journal
    // -------------------------------------------------------------------------

    /// Checks a direct message, edit or reaction immediately before forwarding.
    /// Edits have a distinct wire ID and carry their parent in the journal ID.
    /// A deadline applies even in the interval before the next cleanup sweep.
    ///
    /// # Errors
    /// Returns an error if the current removal status cannot be read.
    pub fn dm_handoff_cancelled(
        &self,
        frame_id: &str,
        entry_id: Option<&str>,
        target: &str,
        now_ms: u64,
    ) -> Result<bool> {
        let id = entry_id
            .and_then(|entry| queued_update_parent(entry, target))
            .unwrap_or(frame_id);
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM tombstones WHERE message_id = ?1)
             OR EXISTS(SELECT 1 FROM dm_expirations WHERE message_id = ?1 AND expires_at_ms <= ?2)",
            params![id, u64_to_sql(now_ms, "handoff time")?],
            |row| row.get(0),
        )?)
    }

    /// Enqueues (or replaces) a retryable outbound packet in `outbox_journal`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Tombstoned`] for a late retry of a deleted DM
    /// edit or reaction, or another [`VaultError`] on database failure.
    pub fn enqueue_outbox(&self, entry: &OutboxEntry) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::write_outbox_entry(&conn, entry)
    }

    fn write_outbox_entry(conn: &Connection, entry: &OutboxEntry) -> Result<()> {
        let next_retry = u64_to_sql(entry.next_retry_ms, "next_retry_ms")?;
        let created_at = u64_to_sql(entry.created_at_ms, "created_at_ms")?;
        // A transport failure can arrive after a deletion committed. Authorize
        // the insert in the same statement so it cannot restore an update.
        let parent = queued_update_parent(&entry.entry_id, &entry.target_id);
        let written = conn.execute(
            "INSERT INTO outbox_journal (
                entry_id, target_id, packet_bytes, attempts, next_retry_ms, created_at_ms
             ) SELECT ?1, ?2, ?3, ?4, ?5, ?6
             WHERE ?7 IS NULL OR NOT EXISTS (SELECT 1 FROM tombstones WHERE message_id = ?7)
             ON CONFLICT(entry_id) DO UPDATE SET
                target_id = excluded.target_id,
                packet_bytes = excluded.packet_bytes,
                attempts = excluded.attempts,
                next_retry_ms = excluded.next_retry_ms,
                created_at_ms = excluded.created_at_ms",
            params![
                entry.entry_id,
                entry.target_id,
                entry.packet_bytes,
                i64::from(entry.attempts),
                next_retry,
                created_at,
                parent,
            ],
        )?;
        if written == 0
            && let Some(id) = parent
        {
            return Err(VaultError::Tombstoned(id.to_owned()));
        }
        Ok(())
    }

    /// Returns due entries in creation and insertion order. Blocking a contact
    /// suspends DM delivery but leaves retractions and other traffic eligible.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn due_outbox_entries(&self, now_ms: u64) -> Result<Vec<OutboxEntry>> {
        let now_sql = u64_to_sql(now_ms, "now_ms")?;
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT entry_id, target_id, packet_bytes, attempts, next_retry_ms, created_at_ms
             FROM outbox_journal
             WHERE next_retry_ms <= ?1
               AND (entry_id NOT GLOB 'dm:*'
                    OR target_id NOT IN (SELECT contact_id FROM blocked_dm_contacts))
             ORDER BY created_at_ms ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![now_sql], read_outbox_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_outbox(row?)?);
        }
        Ok(out)
    }

    /// Aggregate queued DMs, messages awaiting receipts and retries without
    /// loading message text, contact identifiers or encrypted packets.
    ///
    /// # Errors
    /// Returns an error if the journal cannot be read.
    pub fn dm_delivery_counts(&self, sender_id: &str) -> Result<(i64, i64, i64)> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT COUNT(*), COUNT(CASE WHEN m.receipt_state = 'accepted_by_carrier' THEN 1 END),
                    COALESCE(SUM(MAX(COALESCE(o.attempts, 0) - 1, 0)), 0)
             FROM messages m
             LEFT JOIN outbox_journal o ON o.entry_id = 'dm:' || m.message_id AND o.target_id = m.scope_id
             WHERE m.sender_id = ?1 AND m.scope_kind = 'dm' AND m.deleted = 0
               AND m.receipt_state IN ('queued_local', 'accepted_by_carrier')",
            [sender_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    }

    /// Counts retained outgoing DMs with recipient confirmation and the subset
    /// with read receipts. Exclude incoming rows and legacy DMs without a
    /// receipt key. Only the presence of a key is checked, never its value.
    ///
    /// # Errors
    /// Returns an error if the receipt counts cannot be read.
    pub fn confirmed_dm_counts(&self, sender_id: &str) -> Result<(i64, i64)> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT COUNT(*), COUNT(CASE WHEN receipt_state = 'read_by_recipient' THEN 1 END)
             FROM messages m
             WHERE sender_id = ?1 AND scope_kind = 'dm' AND deleted = 0 AND sender_id <> scope_id
               AND receipt_state IN ('delivered_to_recipient', 'read_by_recipient')
               AND EXISTS (SELECT 1 FROM dm_receipt_keys k WHERE k.message_id = m.message_id)",
            [sender_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    /// Wake DMs, linked-device copies and notices, retractions, receipts and route updates
    /// when a contact's route recovers.
    /// Keep the original packets, ordering and attempt counts.
    ///
    /// # Errors
    /// Returns an error if the journal cannot be updated.
    pub fn wake_dm_outbox(&self, target_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Self::wake_dm_outbox_on(&conn, target_id)
    }

    fn wake_dm_outbox_on(conn: &Connection, target_id: &str) -> Result<bool> {
        Ok(conn.execute(
            "UPDATE outbox_journal SET next_retry_ms = 0
             WHERE target_id = ?1 AND (entry_id GLOB 'dm:*' OR entry_id GLOB 'ack-[23]:*'
                  OR entry_id GLOB 'route:*' OR entry_id GLOB 'device-sync:*'
                  OR entry_id GLOB 'device-notice:*'
                  OR (entry_id GLOB 'del:*' AND entry_id IN (
                      SELECT 'del:' || message_id || ':' || ?1 FROM messages
                       WHERE scope_kind = 'dm' AND scope_id = ?1 AND deleted = 1
                  )))",
            [target_id],
        )? != 0)
    }

    /// Makes a saved packet eligible to retry now without changing it or its attempt count.
    ///
    /// # Errors
    /// Returns an error if the retry time is out of range or the database write fails.
    pub fn expedite_outbox_retry(
        &self,
        entry_id: &str,
        target_id: &str,
        now_ms: u64,
    ) -> Result<bool> {
        let now_sql = u64_to_sql(now_ms, "now_ms")?;
        let conn = self.lock_conn()?;
        let matched = conn.execute(
            "UPDATE outbox_journal SET next_retry_ms = MIN(next_retry_ms, ?1)
             WHERE entry_id = ?2 AND target_id = ?3",
            params![now_sql, entry_id, target_id],
        )?;
        Ok(matched != 0)
    }

    /// Defer an unreadable packet without spending an attempt or delaying a replacement.
    ///
    /// # Errors
    /// Returns an error if the retry time is out of range or the database write fails.
    pub fn defer_unreadable_outbox(&self, entry: &OutboxEntry, until: u64) -> Result<()> {
        self.lock_conn()?.execute(
            "UPDATE outbox_journal SET next_retry_ms = MAX(next_retry_ms, ?1)
             WHERE entry_id = ?2 AND packet_bytes = ?3",
            params![
                u64_to_sql(until, "next_retry_ms")?,
                entry.entry_id,
                entry.packet_bytes
            ],
        )?;
        Ok(())
    }

    /// Atomically increments `attempts` by `1` and schedules `next_retry_ms` for `entry_id`.
    ///
    /// Returns the updated [`OutboxEntry`] if `entry_id` exists, or `Ok(None)` if absent.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::CounterOverflow`] if `attempts` overflows `u32`, or
    /// [`VaultError`] on database failure.
    pub fn mark_outbox_attempt(
        &self,
        entry_id: &str,
        next_retry_ms: u64,
    ) -> Result<Option<OutboxEntry>> {
        let retry_sql = u64_to_sql(next_retry_ms, "next_retry_ms")?;
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT entry_id, target_id, packet_bytes, attempts, next_retry_ms, created_at_ms
                 FROM outbox_journal WHERE entry_id = ?1",
                params![entry_id],
                read_outbox_tuple,
            )
            .optional()?;
        let Some(raw) = existing else {
            tx.commit()?;
            return Ok(None);
        };
        let mut entry = tuple_to_outbox(raw)?;
        entry.attempts = entry
            .attempts
            .checked_add(1)
            .ok_or(VaultError::CounterOverflow)?;
        entry.next_retry_ms = next_retry_ms;

        tx.execute(
            "UPDATE outbox_journal
             SET attempts = ?1, next_retry_ms = ?2
             WHERE entry_id = ?3",
            params![i64::from(entry.attempts), retry_sql, entry_id],
        )?;
        tx.commit()?;
        Ok(Some(entry))
    }

    /// Acknowledges and removes `entry_id` from `outbox_journal`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database failure.
    pub fn ack_outbox_entry(&self, entry_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let removed = conn.execute(
            "DELETE FROM outbox_journal WHERE entry_id = ?1",
            params![entry_id],
        )?;
        Ok(removed > 0)
    }

    /// Checks if a retry is pending without reading the encrypted packet.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn has_outbox_entry(&self, entry_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox_journal WHERE entry_id = ?1)",
            params![entry_id],
            |row| row.get(0),
        )?)
    }

    /// Fetches a single outbox entry by `entry_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_outbox_entry(&self, entry_id: &str) -> Result<Option<OutboxEntry>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT entry_id, target_id, packet_bytes, attempts, next_retry_ms, created_at_ms
                 FROM outbox_journal WHERE entry_id = ?1",
                params![entry_id],
                read_outbox_tuple,
            )
            .optional()?;
        row.map(tuple_to_outbox).transpose()
    }

    /// Lists all pending outbox journal entries.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_outbox_entries(&self) -> Result<Vec<OutboxEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT entry_id, target_id, packet_bytes, attempts, next_retry_ms, created_at_ms
             FROM outbox_journal ORDER BY created_at_ms ASC, entry_id ASC",
        )?;
        let rows = stmt.query_map([], read_outbox_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_outbox(row?)?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // 9. dht_records & dht_subkeys (local restart-persistent DHT cache)
    // -------------------------------------------------------------------------

    /// Registers or verifies a cached DHT record descriptor `(record_id_hex, owner_pk, schema_cbor)`.
    ///
    /// Rejects conflicting `owner_pk` or `schema_cbor` mutations for an existing `record_id_hex`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::DhtRecordConflict`] if an existing descriptor differs, or
    /// [`VaultError`] on database failure.
    pub fn put_dht_record(
        &self,
        record_id_hex: &str,
        owner_pk: &[u8; 32],
        schema_cbor: &[u8],
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::put_dht_record_on(&tx, record_id_hex, owner_pk, schema_cbor)?;
        tx.commit()?;
        Ok(())
    }

    fn put_dht_record_on(
        conn: &Connection,
        record_id_hex: &str,
        owner_pk: &[u8; 32],
        schema_cbor: &[u8],
    ) -> Result<()> {
        let existing: Option<(Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT owner_pk, schema_cbor FROM dht_records WHERE record_id_hex = ?1",
                params![record_id_hex],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((prev_owner, prev_schema)) = existing {
            if prev_owner.as_slice() != owner_pk.as_slice() || prev_schema.as_slice() != schema_cbor
            {
                return Err(VaultError::DhtRecordConflict(record_id_hex.to_string()));
            }
            return Ok(());
        }

        conn.execute(
            "INSERT INTO dht_records (record_id_hex, owner_pk, schema_cbor)
             VALUES (?1, ?2, ?3)",
            params![record_id_hex, owner_pk.as_slice(), schema_cbor],
        )?;
        Ok(())
    }

    /// Fetches a cached DHT record descriptor by `record_id_hex`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_dht_record(&self, record_id_hex: &str) -> Result<Option<DhtRecordHeader>> {
        let conn = self.lock_conn()?;
        let row: Option<(String, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                "SELECT record_id_hex, owner_pk, schema_cbor
                 FROM dht_records WHERE record_id_hex = ?1",
                params![record_id_hex],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(id, pk_vec, schema_cbor)| {
            let owner_pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| VaultError::CorruptVault("dht_records.owner_pk != 32B".into()))?;
            Ok(DhtRecordHeader {
                record_id_hex: id,
                owner_pk,
                schema_cbor,
            })
        })
        .transpose()
    }

    /// Lists all cached DHT record descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_dht_records(&self) -> Result<Vec<DhtRecordHeader>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT record_id_hex, owner_pk, schema_cbor
             FROM dht_records ORDER BY record_id_hex ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (record_id_hex, pk_vec, schema_cbor) = row?;
            let owner_pk: [u8; 32] = pk_vec
                .try_into()
                .map_err(|_| VaultError::CorruptVault("dht_records.owner_pk != 32B".into()))?;
            out.push(DhtRecordHeader {
                record_id_hex,
                owner_pk,
                schema_cbor,
            });
        }
        Ok(out)
    }

    /// Stores a signed DHT subkey `(record_id_hex, subkey, seq, signed_subkey_cbor)`,
    /// enforcing strict monotonic sequence advancement (`seq > existing_seq`).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::NotFound`] if `record_id_hex` is unregistered, or
    /// [`VaultError::StaleDhtSubkey`] if `seq <= existing_seq`.
    pub fn put_dht_subkey(
        &self,
        record_id_hex: &str,
        subkey: u16,
        seq: u64,
        signed_subkey_cbor: &[u8],
    ) -> Result<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::put_dht_subkey_on(&tx, record_id_hex, subkey, seq, signed_subkey_cbor)?;
        tx.commit()?;
        Ok(())
    }

    fn put_dht_subkey_on(
        conn: &Connection,
        record_id_hex: &str,
        subkey: u16,
        seq: u64,
        signed_subkey_cbor: &[u8],
    ) -> Result<()> {
        let seq_sql = u64_to_sql(seq, "seq")?;
        let subkey_sql = i64::from(subkey);
        let record_exists: bool = conn
            .query_row(
                "SELECT 1 FROM dht_records WHERE record_id_hex = ?1",
                params![record_id_hex],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !record_exists {
            return Err(VaultError::NotFound(format!(
                "dht_record {record_id_hex} not registered"
            )));
        }

        let prev_seq_raw: Option<i64> = conn
            .query_row(
                "SELECT seq FROM dht_subkeys WHERE record_id_hex = ?1 AND subkey = ?2",
                params![record_id_hex, subkey_sql],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(prev_i64) = prev_seq_raw {
            let existing_seq = sql_to_u64(prev_i64, "seq")?;
            if seq <= existing_seq {
                return Err(VaultError::StaleDhtSubkey {
                    existing_seq,
                    attempted_seq: seq,
                });
            }
        }

        conn.execute(
            "INSERT INTO dht_subkeys (record_id_hex, subkey, seq, signed_subkey_cbor)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(record_id_hex, subkey) DO UPDATE SET
                seq = excluded.seq,
                signed_subkey_cbor = excluded.signed_subkey_cbor",
            params![record_id_hex, subkey_sql, seq_sql, signed_subkey_cbor],
        )?;
        Ok(())
    }

    /// Retires the invite's reserved prekey and records its signed owner notice atomically.
    ///
    /// Returns false when the key has already been consumed.
    ///
    /// # Errors
    ///
    /// Returns a vault error if any part of the transaction fails.
    pub fn revoke_contact_invite(
        &self,
        prekey_id: u32,
        owner_pk: &[u8; 32],
        schema_cbor: &[u8],
        notice: &DhtSubkeyEntry,
        expires_at_ms: u64,
    ) -> Result<bool> {
        if notice.subkey != 0 {
            return Err(VaultError::InvalidInput(
                "expected invitation slot zero".into(),
            ));
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !Self::clear_one_time_prekey(&tx, prekey_id)? {
            return Ok(false);
        }
        Self::put_dht_record_on(&tx, &notice.record_id_hex, owner_pk, schema_cbor)?;
        Self::put_dht_subkey_on(
            &tx,
            &notice.record_id_hex,
            notice.subkey,
            notice.seq,
            &notice.signed_subkey_cbor,
        )?;
        // Only the issuer's prekey retirement can authorize reconnect retries.
        // Equal-sequence replacements are forbidden by put_dht_subkey_on.
        tx.execute(
            "INSERT INTO contact_invite_revocations (record_id_hex, seq, expires_at_ms)
             VALUES (?1, ?2, ?3)",
            params![
                notice.record_id_hex,
                u64_to_sql(notice.seq, "seq")?,
                u64_to_sql(expires_at_ms, "expires_at_ms")?,
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Returns only local withdrawal notices for invitations that could still be accepted.
    ///
    /// # Errors
    ///
    /// Returns a vault error if reading the signed notices fails.
    pub fn contact_invite_revocations(
        &self,
        now_ms: u64,
    ) -> Result<Vec<(DhtRecordHeader, DhtSubkeyEntry)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT s.record_id_hex, s.subkey, s.seq, s.signed_subkey_cbor, d.owner_pk, d.schema_cbor
             FROM contact_invite_revocations r
             JOIN dht_subkeys s ON s.record_id_hex = r.record_id_hex AND s.subkey = 0 AND s.seq = r.seq
             JOIN dht_records d ON d.record_id_hex = r.record_id_hex
             WHERE r.expires_at_ms > ?1 ORDER BY r.expires_at_ms",
        )?;
        let rows = stmt.query_map(params![u64_to_sql(now_ms, "now_ms")?], |row| {
            Ok((
                read_dht_subkey_tuple(row)?,
                row.get::<_, [u8; 32]>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (raw, owner_pk, schema_cbor) = row?;
            let notice = tuple_to_dht_subkey(raw)?;
            let header = DhtRecordHeader {
                record_id_hex: notice.record_id_hex.clone(),
                owner_pk,
                schema_cbor,
            };
            entries.push((header, notice));
        }
        Ok(entries)
    }

    /// Fetches a single cached DHT subkey entry `(record_id_hex, subkey)`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn get_dht_subkey(
        &self,
        record_id_hex: &str,
        subkey: u16,
    ) -> Result<Option<DhtSubkeyEntry>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT record_id_hex, subkey, seq, signed_subkey_cbor
                 FROM dht_subkeys WHERE record_id_hex = ?1 AND subkey = ?2",
                params![record_id_hex, i64::from(subkey)],
                read_dht_subkey_tuple,
            )
            .optional()?;
        row.map(tuple_to_dht_subkey).transpose()
    }

    /// Lists all cached subkey entries for `record_id_hex` ordered by `subkey ASC`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_dht_subkeys(&self, record_id_hex: &str) -> Result<Vec<DhtSubkeyEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT record_id_hex, subkey, seq, signed_subkey_cbor
             FROM dht_subkeys WHERE record_id_hex = ?1 ORDER BY subkey ASC",
        )?;
        let rows = stmt.query_map(params![record_id_hex], read_dht_subkey_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_dht_subkey(row?)?);
        }
        Ok(out)
    }

    /// Lists all cached DHT subkey entries across all records.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError`] on database read failure.
    pub fn list_all_dht_subkeys(&self) -> Result<Vec<DhtSubkeyEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT record_id_hex, subkey, seq, signed_subkey_cbor
             FROM dht_subkeys ORDER BY record_id_hex ASC, subkey ASC",
        )?;
        let rows = stmt.query_map([], read_dht_subkey_tuple)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(tuple_to_dht_subkey(row?)?);
        }
        Ok(out)
    }
}

// -----------------------------------------------------------------------------
// Internal SQLCipher unlock & conversion helpers
// -----------------------------------------------------------------------------

/// Reject a journal, shared memory or WAL file beside a stopped vault.
/// The caller must hold its directory lease throughout the offline operation.
///
/// # Errors
/// Returns an error if any sidecar exists or cannot be checked safely.
#[cfg(target_os = "linux")]
pub fn require_no_sidecars(dir: &Path) -> Result<()> {
    for suffix in ["-journal", "-shm", "-wal"] {
        if vault_file_metadata(&dir.join(format!("{VAULT_DB_FILENAME}{suffix}")))?.is_some() {
            return Err(VaultError::InvalidInput("pending vault journal".into()));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_offline_connection(path: &Path, key: &str, mode: OpenFlags) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, mode | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    unlock_connection(&conn, key)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    validate_existing_schema(&conn)?;
    let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if mode != "delete" {
        return Err(VaultError::InvalidInput(
            "unsupported vault journal mode".into(),
        ));
    }
    Ok(conn)
}

#[cfg(target_os = "linux")]
fn offline_account_id(conn: &Connection) -> Result<String> {
    conn.query_row(
        "SELECT account_id FROM local_account WHERE singleton_id = 1",
        [],
        |row| row.get(0),
    )
    .optional()?
    .ok_or(VaultError::NoLocalAccount)
}

#[cfg(target_os = "linux")]
fn verify_offline_pages(conn: &Connection) -> Result<()> {
    if conn.query_row("PRAGMA integrity_check(1)", [], |row| {
        row.get::<_, String>(0)
    })? != "ok"
        || conn
            .prepare("PRAGMA cipher_integrity_check")?
            .query([])?
            .next()?
            .is_some()
    {
        return Err(VaultError::CorruptVault("vault verification failed".into()));
    }
    Ok(())
}

fn open_and_unlock_file(
    db_path: &Path,
    passphrase: &[u8],
    salt: [u8; VAULT_SALT_LEN],
    flags: OpenFlags,
) -> Result<(Connection, PassphraseCheck)> {
    let derived = derive_vault_key(passphrase, &salt)?;
    let raw_key = format_sqlcipher_raw_key(&derived);
    let mut conn = open_vault_file(db_path, raw_key.as_str(), flags)?;
    device_link::restore_withdrawal(
        &mut conn,
        db_path.parent().ok_or(VaultError::NotInitialized)?,
    )?;
    Ok((
        conn,
        PassphraseCheck {
            salt,
            verifier: passphrase_verifier(&derived),
        },
    ))
}

fn open_vault_file(db_path: &Path, raw_key: &str, flags: OpenFlags) -> Result<Connection> {
    let parent = db_path
        .parent()
        .ok_or_else(|| VaultError::InvalidInput("database path needs a parent directory".into()))?;
    let name = db_path
        .file_name()
        .ok_or_else(|| VaultError::InvalidInput("database path needs a filename".into()))?;
    // Resolve a directory alias before SQLite checks the database path for links.
    let db_path = fs::canonicalize(parent)?.join(name);
    let mut conn = Connection::open_with_flags(&db_path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    unlock_connection(&conn, raw_key)?;
    if !flags.contains(OpenFlags::SQLITE_OPEN_CREATE) {
        validate_existing_schema(&conn)?;
    }
    set_file_permissions_0600(&db_path)?;
    initialize_connection(&mut conn)?;
    set_file_permissions_0600(&db_path)?;
    Ok(conn)
}

fn unlock_connection(conn: &Connection, raw_key_spec: &str) -> Result<()> {
    let _ = conn.pragma_update(None, "cipher_log_level", "NONE");
    conn.pragma_update(None, "key", raw_key_spec)?;
    conn.pragma_update(None, "cipher_page_size", VAULT_PAGE_BYTES)?;
    // Immediately probe sqlite_master before any schema checks so an invalid
    // passphrase fails SQLCipher page-1 HMAC authentication cleanly.
    conn.query_row("SELECT count(*) FROM sqlite_master;", [], |row| {
        row.get::<_, i64>(0)
    })
    .map_err(map_unlock_error)?;
    Ok(())
}

const LOCAL_ACCOUNT_SELECT: &str =
    "SELECT account_id, alias, identity_seed_or_keys_blob, route_secret_blob,
            local_seq_floor, created_at_ms
     FROM local_account WHERE singleton_id = 1";

fn validate_existing_schema(conn: &Connection) -> Result<()> {
    let account_table: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'local_account')",
        [],
        |row| row.get(0),
    )?;
    if !account_table || conn.prepare(LOCAL_ACCOUNT_SELECT).is_err() {
        return Err(VaultError::CorruptVault(
            "database lacks the Wobbegong account schema".into(),
        ));
    }
    Ok(())
}

fn queued_update_parent<'a>(entry_id: &'a str, target: &str) -> Option<&'a str> {
    let (prefix, timestamp) = entry_id.rsplit_once(':')?;
    timestamp.parse::<u64>().ok()?;
    if let Some(id) = prefix.strip_prefix("dmedit:") {
        return Some(id);
    }
    prefix
        .strip_prefix("react:")?
        .strip_suffix(target)?
        .strip_suffix(':')
}

// Older vaults may still contain queued edits and reactions after deletion.
// Match the full parent ID. Both account and message IDs can contain colons.
fn remove_tombstoned_updates(conn: &Connection, parent: Option<&str>) -> Result<()> {
    let mut query = conn.prepare(
        "SELECT entry_id, target_id FROM outbox_journal WHERE entry_id >= ?1 AND entry_id < ?2",
    )?;
    for kind in ["dmedit", "react"] {
        let prefix = parent.map_or_else(|| kind.to_owned(), |id| format!("{kind}:{id}"));
        let ids = query
            .query_map(params![format!("{prefix}:"), format!("{prefix};")], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (entry_id, target) in ids {
            if let Some(id) = queued_update_parent(&entry_id, &target)
                && parent.is_none_or(|expected| expected == id)
            {
                conn.execute(
                    "DELETE FROM outbox_journal WHERE entry_id = ?1
                     AND EXISTS (SELECT 1 FROM tombstones WHERE message_id = ?2)",
                    params![entry_id, id],
                )?;
            }
        }
    }
    Ok(())
}

fn valid_display_name(name: &str) -> bool {
    !name.is_empty() && name.trim() == name && name.chars().count() <= 64
        && !name.chars().any(|c| c.is_control() || matches!(c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

fn initialize_connection(conn: &mut Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_millis(5_000))?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "secure_delete", "ON")?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    // Keep schema changes and all opening cleanup atomic, including late
    // failures while pruning older outbox entries.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(SCHEMA_SQL)?;
    ensure_messages_edited_at_column(&tx)?;
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('linked_routers') WHERE name = 'label')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        tx.execute_batch(
            "ALTER TABLE linked_routers ADD COLUMN label TEXT CHECK (length(label) BETWEEN 1 AND 40);",
        )?;
    }
    // Legacy rows remain NULL. Opening a vault never invents an agreement.
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('spaces') WHERE name = 'house_rules_v1')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        tx.execute_batch("ALTER TABLE spaces ADD COLUMN house_rules_v1 TEXT;")?;
    }
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('accepted_space_rules')
                       WHERE name = 'house_rules_v1_digest')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        tx.execute_batch(
            "ALTER TABLE accepted_space_rules ADD COLUMN house_rules_v1_digest BLOB
             CHECK (length(house_rules_v1_digest) = 32);",
        )?;
    }
    // Install after migrating vaults that predate message edits.
    tx.execute_batch(
        "DROP TRIGGER IF EXISTS invalidate_local_channel_post;
         CREATE TRIGGER IF NOT EXISTS invalidate_channel_post_evidence
         AFTER UPDATE OF body, created_at_ms, edited_at_ms, sender_id, scope_kind, scope_id, deleted ON messages
         WHEN OLD.scope_kind = 'channel' AND (
              NEW.body IS NOT OLD.body OR NEW.created_at_ms IS NOT OLD.created_at_ms
              OR NEW.edited_at_ms IS NOT OLD.edited_at_ms OR NEW.sender_id IS NOT OLD.sender_id
              OR NEW.scope_kind IS NOT OLD.scope_kind OR NEW.scope_id IS NOT OLD.scope_id OR NEW.deleted = 1)
         BEGIN
            DELETE FROM local_channel_posts WHERE message_id = OLD.message_id;
            DELETE FROM channel_edit_proofs WHERE message_id = OLD.message_id;
         END;
         CREATE TRIGGER IF NOT EXISTS invalidate_original_channel_post_proof
         AFTER UPDATE OF scope_kind, scope_id, thread_root_id, reply_to_id, sender_id, sender_alias,
                         body, attachments_json, embed_json, created_at_ms, edited_at_ms, deleted ON messages
         WHEN OLD.scope_kind = 'channel' AND (
              NEW.deleted = 1 OR NEW.edited_at_ms IS NOT NULL
              OR NEW.scope_kind IS NOT OLD.scope_kind OR NEW.scope_id IS NOT OLD.scope_id
              OR NEW.thread_root_id IS NOT OLD.thread_root_id OR NEW.reply_to_id IS NOT OLD.reply_to_id
              OR NEW.sender_id IS NOT OLD.sender_id OR NEW.sender_alias IS NOT OLD.sender_alias
              OR NEW.body IS NOT OLD.body OR NEW.attachments_json IS NOT OLD.attachments_json
              OR NEW.embed_json IS NOT OLD.embed_json OR NEW.created_at_ms IS NOT OLD.created_at_ms)
         BEGIN
            DELETE FROM channel_post_proofs WHERE message_id = OLD.message_id;
         END;",
    )?;
    if !tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('relay_repairs') WHERE name = 'expires_at_ms')",
        [],
        |row| row.get::<_, bool>(0),
    )? {
        tx.execute_batch("ALTER TABLE relay_repairs ADD COLUMN expires_at_ms INTEGER CHECK (expires_at_ms > 0);")?;
    }
    remove_tombstoned_updates(&tx, None)?;
    tx.commit()?;
    Ok(())
}

fn ensure_messages_edited_at_column(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA table_info(messages)")?;
    let cols = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for col in cols {
        if col? == "edited_at_ms" {
            return Ok(());
        }
    }
    conn.execute_batch("ALTER TABLE messages ADD COLUMN edited_at_ms INTEGER;")?;
    Ok(())
}

fn map_unlock_error(err: rusqlite::Error) -> VaultError {
    if let rusqlite::Error::SqliteFailure(ffi_err, _) = &err
        && ffi_err.code == rusqlite::ErrorCode::NotADatabase
    {
        return VaultError::InvalidPassphrase;
    }
    VaultError::Sqlite(err)
}

fn vault_file_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    validate_vault_file(path, &metadata)?;
    Ok(Some(metadata))
}

fn open_vault_reader(path: &Path) -> Result<Option<fs::File>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(fs::File::from)
        .map_err(std::io::Error::from)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    };
    #[cfg(not(any(unix, windows)))]
    let file = {
        if vault_file_metadata(path)?.is_none() {
            return Ok(None);
        }
        fs::File::open(path)
    };
    let file = match file {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    validate_vault_file(path, &file.metadata()?)?;
    Ok(Some(file))
}

fn validate_vault_file(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    #[cfg(not(unix))]
    let _ = path;
    if !metadata.is_file() {
        return Err(VaultError::CorruptVault(
            "expected a regular vault file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A file alias bypasses the daemon lease, which protects the vault folder.
        if path.ends_with(VAULT_DB_FILENAME) && metadata.nlink() != 1 {
            return Err(VaultError::CorruptVault(
                "the vault database is hard-linked".into(),
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(VaultError::CorruptVault(
                "the vault file is a reparse point".into(),
            ));
        }
    }
    Ok(())
}

fn read_exact_salt(salt_path: &Path) -> Result<[u8; VAULT_SALT_LEN]> {
    let file = open_vault_reader(salt_path)?
        .ok_or_else(|| VaultError::CorruptVault("unable to read vault.salt".into()))?;
    read_salt(file)
}

fn read_salt(file: fs::File) -> Result<[u8; VAULT_SALT_LEN]> {
    let mut bytes = Vec::with_capacity(VAULT_SALT_LEN + 1);
    file.take((VAULT_SALT_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| VaultError::CorruptVault("unable to read vault.salt".into()))?;
    bytes.try_into().map_err(|_| {
        VaultError::CorruptVault(format!(
            "vault.salt must contain exactly {VAULT_SALT_LEN} bytes",
        ))
    })
}

fn read_setup_salt(dir: &Path) -> Result<Option<[u8; VAULT_SALT_LEN]>> {
    let marker = dir.join(SETUP_SALT_FILENAME);
    open_vault_reader(&marker)?.map(read_salt).transpose()
}

fn clear_setup_salt(dir: &Path, salt: [u8; VAULT_SALT_LEN]) {
    if read_setup_salt(dir).ok().flatten() == Some(salt)
        && fs::remove_file(dir.join(SETUP_SALT_FILENAME)).is_ok()
    {
        let _ = sync_setup_directory(dir);
    }
}

fn write_new_setup_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut staged = NamedTempFile::new_in(dir)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    drop(
        staged
            .persist_noclobber(dir.join(name))
            .map_err(|error| error.error)?,
    );
    Ok(())
}

#[cfg(unix)]
fn sync_setup_directory(dir: &Path) -> Result<()> {
    Ok(fs::File::open(dir)?.sync_all()?)
}

#[cfg(not(unix))]
fn sync_setup_directory(_dir: &Path) -> Result<()> {
    Ok(())
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| VaultError::InvalidInput("target path has no parent directory".into()))?;
    let mut staged = NamedTempFile::new_in(parent)?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(unix)]
fn set_dir_permissions_0700(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_permissions_0700(_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_file_permissions_0600(_path: &Path) -> Result<()> {
    Ok(())
}

const fn bool_to_sql(flag: bool) -> i64 {
    if flag { 1 } else { 0 }
}

fn dm_search_excerpt(body: &str, lowercase_match: Option<usize>) -> String {
    const MAX_CHARS: usize = 160;
    const BEFORE_MATCH: usize = 40;
    let start = lowercase_match
        .and_then(|offset| {
            let mut lowercase_end = 0;
            body.chars().position(|ch| {
                lowercase_end += ch.to_lowercase().map(char::len_utf8).sum::<usize>();
                offset < lowercase_end
            })
        })
        .unwrap_or_default()
        .saturating_sub(BEFORE_MATCH);
    let mut excerpt = String::new();
    if start > 0 {
        excerpt.push('…');
    }
    let mut remaining = body.chars().skip(start);
    excerpt.extend(remaining.by_ref().take(MAX_CHARS - usize::from(start > 0)));
    if remaining.next().is_some() {
        excerpt.pop();
        excerpt.push('…');
    }
    excerpt
}

fn u64_to_sql(value: u64, field: &str) -> Result<i64> {
    i64::try_from(value)
        .map_err(|_| VaultError::InvalidInput(format!("{field}={value} exceeds SQLite i64::MAX")))
}

fn sql_to_u64(value: i64, field: &str) -> Result<u64> {
    u64::try_from(value)
        .map_err(|_| VaultError::CorruptVault(format!("negative integer {value} in {field}")))
}

fn sql_to_u32(value: i64, field: &str) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| VaultError::CorruptVault(format!("out-of-range u32 {value} in {field}")))
}

fn sql_to_u16(value: i64, field: &str) -> Result<u16> {
    u16::try_from(value)
        .map_err(|_| VaultError::CorruptVault(format!("out-of-range u16 {value} in {field}")))
}

fn read_offline_save(row: &rusqlite::Row<'_>) -> rusqlite::Result<OfflineSaveJob> {
    let unsigned = |index: usize| {
        let value: i64 = row.get(index)?;
        u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
    };
    let index: i64 = row.get(2)?;
    Ok(OfflineSaveJob {
        id: row.get(0)?,
        message_id: row.get(1)?,
        attachment_index: usize::try_from(index)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(2, index))?,
        attachment_handle: row.get(3)?,
        stage_key: row.get(4)?,
        saved_bytes: unsigned(5)?,
        status: row.get(6)?,
        next_attempt_ms: unsigned(7)?,
    })
}

fn query_reaction_counts_conn(conn: &Connection, message_id: &str) -> Result<Vec<ReactionSummary>> {
    let mut stmt = conn.prepare(
        "SELECT emoji, sender_id FROM reactions
         WHERE message_id = ?1
         ORDER BY emoji ASC, sender_id ASC",
    )?;
    let rows = stmt.query_map(params![message_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in rows {
        let (emoji, sender_id) = row?;
        grouped.entry(emoji).or_default().push(sender_id);
    }
    Ok(grouped
        .into_iter()
        .map(|(emoji, sender_ids)| ReactionSummary {
            count: sender_ids.len(),
            emoji,
            sender_ids,
        })
        .collect())
}

type RawPreKeyTuple = (String, i64, Vec<u8>, Vec<u8>, Vec<u8>, i64);

fn read_prekey_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPreKeyTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn tuple_to_prekey(raw: RawPreKeyTuple) -> Result<PreKeyRecord> {
    Ok(PreKeyRecord {
        kind: PreKeyKind::from_str(&raw.0)?,
        prekey_id: sql_to_u32(raw.1, "prekey_id")?,
        secret_bytes: raw.2,
        public_bytes: raw.3,
        sig_bytes: raw.4,
        consumed: raw.5 != 0,
    })
}

type RawContactTuple = (
    String,
    String,
    Vec<u8>,
    String,
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
    i64,
);

fn read_contact_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawContactTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

fn tuple_to_contact(raw: RawContactTuple) -> Result<ContactRecord> {
    Ok(ContactRecord {
        contact_id: raw.0,
        alias: raw.1,
        descriptor_cbor: raw.2,
        safety_code: raw.3,
        verified: raw.4 != 0,
        route_blob: raw.5,
        dht_record_cap_opt: raw.6,
        updated_at_ms: sql_to_u64(raw.7, "updated_at_ms")?,
    })
}

type RawSpaceTuple = (
    String,
    String,
    String,
    i64,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    i64,
    Option<String>,
);

fn read_space_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSpaceTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
    ))
}

fn tuple_to_space(raw: RawSpaceTuple) -> Result<SpaceRecord> {
    Ok(SpaceRecord {
        space_id: raw.0,
        name: raw.1,
        owner_id: raw.2,
        epoch: sql_to_u64(raw.3, "epoch")?,
        epoch_key_bytes: raw.4,
        dht_cap: raw.5,
        member_ids_json: raw.6,
        revoked_ids_json: raw.7,
        created_at_ms: sql_to_u64(raw.8, "created_at_ms")?,
        house_rules_v1: raw.9,
    })
}

type RawChannelTuple = (String, String, String, String, i64);

fn read_channel_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawChannelTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn tuple_to_channel(raw: RawChannelTuple) -> Result<ChannelRecord> {
    Ok(ChannelRecord {
        channel_id: raw.0,
        space_id: raw.1,
        name: raw.2,
        kind: ChannelKind::from_str(&raw.3)?,
        created_at_ms: sql_to_u64(raw.4, "created_at_ms")?,
    })
}

type RawSenderKeyTuple = (String, String, i64, String, Vec<u8>, i64);

fn read_sender_key_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawSenderKeyTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn tuple_to_sender_key(raw: RawSenderKeyTuple) -> Result<SenderKeyRecord> {
    Ok(SenderKeyRecord {
        space_id: raw.0,
        channel_id: raw.1,
        epoch: sql_to_u64(raw.2, "epoch")?,
        author_id: raw.3,
        state_bytes: raw.4,
        updated_at_ms: sql_to_u64(raw.5, "updated_at_ms")?,
    })
}

type RawMessageTuple = (
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    i64,
);

fn read_message_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMessageTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
    ))
}

fn tuple_to_message(raw: RawMessageTuple) -> Result<MessageRecord> {
    Ok(MessageRecord {
        message_id: raw.0,
        scope_kind: MessageScopeKind::from_str(&raw.1)?,
        scope_id: raw.2,
        thread_root_id: raw.3,
        reply_to_id: raw.4,
        sender_id: raw.5,
        sender_alias: raw.6,
        body: raw.7,
        attachments_json: raw.8,
        embed_json: raw.9,
        receipt_state: ReceiptState::from_str(&raw.10)?,
        deleted: raw.11 != 0,
        edited_at_ms: raw
            .12
            .map(|ts| sql_to_u64(ts, "edited_at_ms"))
            .transpose()?,
        created_at_ms: sql_to_u64(raw.13, "created_at_ms")?,
    })
}

type RawOutboxTuple = (String, String, Vec<u8>, i64, i64, i64);

fn read_outbox_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawOutboxTuple> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
    ))
}

fn tuple_to_outbox(raw: RawOutboxTuple) -> Result<OutboxEntry> {
    Ok(OutboxEntry {
        entry_id: raw.0,
        target_id: raw.1,
        packet_bytes: raw.2,
        attempts: sql_to_u32(raw.3, "attempts")?,
        next_retry_ms: sql_to_u64(raw.4, "next_retry_ms")?,
        created_at_ms: sql_to_u64(raw.5, "created_at_ms")?,
    })
}

type RawDhtSubkeyTuple = (String, i64, i64, Vec<u8>);

fn read_dht_subkey_tuple(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawDhtSubkeyTuple> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn tuple_to_dht_subkey(raw: RawDhtSubkeyTuple) -> Result<DhtSubkeyEntry> {
    Ok(DhtSubkeyEntry {
        record_id_hex: raw.0,
        subkey: sql_to_u16(raw.1, "subkey")?,
        seq: sql_to_u64(raw.2, "seq")?,
        signed_subkey_cbor: raw.3,
    })
}
