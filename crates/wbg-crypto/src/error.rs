//! Error types for the `WBG0` cryptographic suite.
//!
//! Error variants intentionally exclude secret key bytes, passphrases,
//! capabilities, and message plaintexts so error logs cannot leak sensitive data.

use thiserror::Error;

/// Result alias for `wbg-crypto` operations.
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Cryptographic and framing errors returned by `wbg-crypto`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// Missing or unrecognized `WBG0` suite tag or string prefix.
    #[error("invalid or unsupported cryptographic suite tag (expected WBG0)")]
    InvalidSuitePrefix,

    /// Canonical `base64url` (unpadded) decoding failed.
    #[error("invalid base64url encoding")]
    Base64Decode,

    /// CBOR serialization failed.
    #[error("CBOR encoding error: {0}")]
    CborEncode(String),

    /// CBOR deserialization failed or trailing bytes remained.
    #[error("CBOR decoding error: {0}")]
    CborDecode(String),

    /// JSON serialization or deserialization failed.
    #[error("JSON codec error: {0}")]
    JsonCodec(String),

    /// Byte slice length did not match the required fixed width.
    #[error("invalid byte length: expected {expected}, got {actual}")]
    InvalidLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length encountered.
        actual: usize,
    },

    /// Public key failed curve, canonicality, or weak-point validation.
    #[error("invalid or weak public key")]
    InvalidPublicKey,

    /// `Ed25519` signature verification failed.
    #[error("signature verification failed")]
    SignatureVerificationFailed,

    /// `X25519` key agreement yielded a non-contributory (low-order / zero) shared secret.
    #[error("non-contributory X25519 Diffie-Hellman output rejected")]
    NonContributoryKeyAgreement,

    /// Prekey identifier or sender identity in an `X3DH` handshake did not match.
    #[error("X3DH prekey or identity mismatch")]
    PreKeyMismatch,

    /// `XChaCha20-Poly1305` AEAD encryption or tag authentication failed.
    #[error("AEAD authentication failed")]
    AeadFailed,

    /// Ratchet or sender-key message was replayed, duplicated, or predates the active window.
    #[error("duplicate, replayed, or expired message counter rejected")]
    DuplicateOrReplayMessage,

    /// Out-of-order message jump exceeded the bounded skipped-key window.
    #[error("message jump {requested} exceeds maximum skipped-key bound {max}")]
    TooManySkippedMessages {
        /// Number of skipped message keys requested by the header.
        requested: usize,
        /// Maximum permitted skipped message keys.
        max: usize,
    },

    /// Responder ratchet session attempted to send before a sending chain was established.
    #[error("ratchet sending chain is not initialized yet")]
    MissingSendingChain,

    /// Persisted ratchet or sender-key state violated structural invariants.
    #[error("invalid persisted cryptographic session state")]
    InvalidSessionState,

    /// Space or call frame epoch did not match the expected epoch.
    #[error("epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch {
        /// Active expected epoch.
        expected: u64,
        /// Received epoch.
        actual: u64,
    },

    /// Space, channel, room, or author context did not match the session state.
    #[error("cryptographic context mismatch")]
    ContextMismatch,

    /// Member is not present in the authorized `SpaceEpochBundle` recipient table.
    #[error("member is not authorized for this space epoch")]
    MemberNotAuthorized,

    /// Invalid `Argon2id` key-derivation parameters.
    #[error("invalid Argon2id KDF parameters")]
    InvalidKdfParams,

    /// Encrypted media chunking or capability validation failed.
    #[error("invalid encrypted media payload: {reason}")]
    InvalidMediaChunk {
        /// Static description of the media validation failure.
        reason: &'static str,
    },

    /// Operating system CSPRNG failed to supply random bytes.
    #[error("OS CSPRNG entropy unavailable")]
    EntropyUnavailable,
}
