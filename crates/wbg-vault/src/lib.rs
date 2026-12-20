//! Headless-safe `SQLCipher` 4 endpoint vault and isolated quota-bounded
//! ciphertext `BlockStore`.
//!
//! # Architecture & Security Invariants
//!
//! - **Zero desktop keyring dependency**: [`VaultDb`] derives a 256-bit key directly
//!   from the endpoint passphrase and a 16-byte `vault.salt` via `Argon2id`
//!   (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`, [`zeroize::Zeroizing`]) and
//!   unlocks `SQLCipher` 4 via `PRAGMA key = "x'<64-hex>'"` before any schema checks.
//! - **Honest receipts**: [`ReceiptState`] strictly separates local staging
//!   (`QueuedLocal`) and blind carrier acceptance (`AcceptedByCarrier`) from
//!   authenticated recipient decryption (`DeliveredToRecipient`) and read
//!   acknowledgement (`ReadByRecipient`).
//! - **Anti-resurrection tombstones**: Deleting a message via [`VaultDb::apply_tombstone`]
//!   redacts `body`, `attachments_json`, and `embed_json` and records an immutable
//!   tombstone preventing out-of-order sync from resurrecting deleted content.
//! - **Provider-role isolation**: [`BlockStore`] stores only opaque ciphertext chunks
//!   keyed by `(blob_cid: [u8; 32], chunk_index: u32)` under strict `max_total_bytes`
//!   and `max_chunk_bytes` ceilings, with zero access to [`VaultDb`] or media keys.

#![forbid(unsafe_code)]

pub mod blockstore;
pub mod error;
pub mod kdf;
pub mod models;
pub mod relay_dht;
pub mod vault;

pub use blockstore::{
    BLOCKS_DB_FILENAME, BlockStore, DEFAULT_BLOCKSTORE_QUOTA_BYTES, DEFAULT_MAX_CHUNK_BYTES,
};
pub use error::{Result, VaultError};
pub use kdf::{
    ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_T_COST, DERIVED_KEY_LEN, VAULT_SALT_LEN,
    derive_vault_key, generate_salt,
};
pub use models::{
    ChannelKind, ChannelRecord, ContactRecord, DhtRecordHeader, DhtSubkeyEntry, DmSearchCursor,
    DmSearchMatch, DmSearchPage, DmSessionRecord, LocalAccountRecord, MessageRecord,
    MessageScopeKind, OfflineSaveJob, OutboxEntry, PreKeyKind, PreKeyRecord, ReactionSummary,
    ReceiptState, RelayRepairJob, SavedMessageMatch, SavedMessageSearchPage, SenderKeyRecord,
    SpaceRecord, SpaceSearchMatch, TombstoneRecord,
};
pub use relay_dht::{RELAY_DHT_DB_FILENAME, RelayDhtStore};
pub use vault::{VAULT_DB_FILENAME, VAULT_SALT_FILENAME, VaultDb, VaultFiles};

#[cfg(test)]
mod tests;
