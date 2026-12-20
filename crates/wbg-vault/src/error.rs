//! Error types for `wbg-vault`.

use crate::models::ReceiptState;
use thiserror::Error;

/// Convenience result alias for vault and blockstore operations.
pub type Result<T> = std::result::Result<T, VaultError>;

/// Errors returned by `VaultDb` and `BlockStore`.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Wrong passphrase supplied when unlocking an existing `SQLCipher` vault,
    /// or the database header failed `SQLCipher` page-1 HMAC authentication.
    #[error("invalid vault passphrase or unauthenticated database header")]
    InvalidPassphrase,

    /// The passphrase was changed but durability of the rename is uncertain.
    #[error("the new vault was installed but the directory sync failed")]
    PassphraseSync,

    /// Attempted to unlock an existing vault directory before initialization.
    #[error("vault is not initialized in target directory")]
    NotInitialized,

    /// Attempted to create a fresh vault into a non-empty vault path.
    #[error("vault already exists in target directory")]
    AlreadyExists,

    /// Operation requires an initialized `local_account` row.
    #[error("local account metadata has not been initialized")]
    NoLocalAccount,

    /// Requested record was not found.
    #[error("record not found: {0}")]
    NotFound(String),

    /// On-disk vault metadata (such as `vault.salt`) is missing or malformed.
    #[error("corrupted vault state: {0}")]
    CorruptVault(String),

    /// Attempted an illegal or non-monotonic receipt state transition.
    #[error("invalid receipt state transition from {current} to {attempted}")]
    InvalidReceiptTransition {
        /// Current persisted state.
        current: ReceiptState,
        /// Rejected target state.
        attempted: ReceiptState,
    },

    /// Attempted an operation prohibited because the target message is tombstoned.
    #[error("message is tombstoned: {0}")]
    Tombstoned(String),

    /// Persisted DHT subkey cache rejected a non-monotonic sequence write.
    #[error(
        "stale DHT subkey sequence rejected (existing={existing_seq}, attempted={attempted_seq})"
    )]
    StaleDhtSubkey {
        /// Highest persisted sequence number for this `(record_id, subkey)`.
        existing_seq: u64,
        /// Rejected sequence number (`<= existing_seq`).
        attempted_seq: u64,
    },

    /// Conflicting owner key or schema registered for an existing DHT record ID.
    #[error("conflicting DHT record descriptor for {0}")]
    DhtRecordConflict(String),

    /// Storing an encrypted chunk would exceed the configured `BlockStore` quota.
    #[error("blockstore total byte quota exceeded")]
    QuotaExceeded,

    /// The relay directory exhausted its global or per-writer record or byte allowance.
    #[error("relay directory quota exceeded")]
    DhtQuotaExceeded,

    /// A requested quota reduction would displace space already held by transfers.
    #[error("blockstore quota change would interrupt active transfers")]
    QuotaInUse,

    /// A personal archive would exceed the vault's channel or byte allowance.
    #[error("personal archive vault limit reached")]
    ArchiveStorageFull,

    /// A new unsolicited request would exceed the recipient's rolling allowance.
    #[error("recipient request limit reached")]
    RequestLimitReached,

    /// The recipient has explicitly declined new requests from this account.
    #[error("request sender blocked")]
    RequestSenderBlocked,

    /// Encrypted chunk exceeds the configured per-chunk size ceiling.
    #[error("encrypted chunk exceeds max_chunk_bytes ceiling")]
    ChunkTooLarge,

    /// Different ciphertext bytes were supplied for an existing `(blob_cid, chunk_index)`.
    #[error("conflicting bytes for immutable content-addressed chunk")]
    ChunkConflict,

    /// Concatenated encrypted chunks did not hash to the expected `BLAKE3` `blob_cid`.
    #[error("encrypted chunks failed BLAKE3 blob_cid verification")]
    BlobCidMismatch,

    /// Arithmetic overflow in sequence counter or byte quota accounting.
    #[error("counter or quota arithmetic overflow")]
    CounterOverflow,

    /// Invalid caller input (malformed enum tag, oversized integer, empty chunk, etc.).
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Filesystem I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Underlying `SQLite` / `SQLCipher` failure.
    #[error("SQLite/SQLCipher error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Cryptographic KDF, RNG, or AEAD failure.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Internal synchronization lock was poisoned by a panicking thread.
    #[error("internal database mutex poisoned")]
    LockPoisoned,
}

impl VaultError {
    /// Whether SQLite or the filesystem reported exhausted storage.
    /// The configured media quota is checked separately.
    #[must_use]
    pub fn is_disk_full(&self) -> bool {
        match self {
            Self::Sqlite(err) => err.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull),
            Self::Io(err) => err.kind() == std::io::ErrorKind::StorageFull,
            _ => false,
        }
    }
}
