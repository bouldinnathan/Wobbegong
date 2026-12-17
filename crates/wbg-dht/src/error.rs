//! Error types for the `wbg-dht` zero-knowledge encrypted subkey DHT engine.

use thiserror::Error;

use crate::types::OpaqueRecordId;

/// Result alias for `wbg-dht` operations.
pub type Result<T> = std::result::Result<T, DhtError>;

/// Errors returned by `wbg-dht` addressing, schema, sealing, and storage operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DhtError {
    /// Wire or string token did not begin with the `WBG0` suite prefix.
    #[error("missing or unsupported WBG0 suite prefix")]
    InvalidSuitePrefix,

    /// Base64url or CBOR framing failed validation.
    #[error("invalid WBG0 encoding: {0}")]
    InvalidEncoding(&'static str),

    /// Schema violated structural invariants (such as zero subkeys).
    #[error("invalid DHT schema: {0}")]
    InvalidSchema(&'static str),

    /// Schema requested more subkeys than allowed by node safety bounds.
    #[error("DHT schema defines {total_subkeys} subkeys, exceeding maximum {max_subkeys}")]
    SchemaTooLarge {
        /// Requested total subkey count.
        total_subkeys: usize,
        /// Maximum permitted subkey count per record.
        max_subkeys: u16,
    },

    /// Subkey index is outside the schema's `[0, subkey_count)` range.
    #[error("subkey {subkey} is out of bounds for schema with {subkey_count} subkeys")]
    SubkeyOutOfBounds {
        /// Attempted subkey index.
        subkey: u16,
        /// Total subkeys permitted by the record schema.
        subkey_count: u16,
    },

    /// Writer `Ed25519` public key is not authorized for the target subkey slot.
    #[error("writer public key is not authorized for subkey slot {subkey}")]
    UnauthorizedWriter {
        /// Target subkey index whose slot policy rejected the writer.
        subkey: u16,
    },

    /// `Ed25519` public key or strict signature check failed.
    #[error("invalid Ed25519 signature or weak/malformed writer public key")]
    InvalidSignature,

    /// `XChaCha20-Poly1305` subkey decryption or AEAD tag verification failed.
    #[error("subkey AEAD decryption failed")]
    DecryptionFailed,

    /// Ciphertext exceeded `MAX_SUBKEY_CIPHERTEXT_BYTES`.
    #[error("subkey ciphertext size {size} bytes exceeds ceiling {max_size} bytes")]
    PayloadTooLarge {
        /// Actual ciphertext byte length.
        size: usize,
        /// Maximum permitted ciphertext byte length.
        max_size: usize,
    },

    /// Ciphertext was shorter than the 16-byte `Poly1305` authentication tag.
    #[error("subkey ciphertext size {size} bytes is shorter than minimum {min_size} bytes")]
    PayloadTooShort {
        /// Actual ciphertext byte length.
        size: usize,
        /// Minimum valid AEAD ciphertext byte length.
        min_size: usize,
    },

    /// Target `OpaqueRecordId` has not been registered in `DhtEngine`.
    #[error("DHT record {0} is not registered")]
    RecordNotFound(OpaqueRecordId),

    /// Record descriptor `(owner_pk, schema)` did not match `OpaqueRecordId`.
    #[error("record descriptor mismatch for {record_id}")]
    DescriptorMismatch {
        /// Record identifier that failed descriptor binding.
        record_id: OpaqueRecordId,
    },

    /// Attempted subkey sequence number was not strictly greater than stored `seq`.
    #[error(
        "monotonic rollback rejected: attempted seq {attempted_seq} <= current seq {current_seq}"
    )]
    RollbackRejected {
        /// Currently stored sequence number for this subkey.
        current_seq: u64,
        /// Rejected candidate sequence number (`<= current_seq`).
        attempted_seq: u64,
    },

    /// Capability does not hold a delegated `writer_secret` for signing.
    #[error("record capability does not contain a delegated writer secret")]
    MissingWriterSecret,
}
