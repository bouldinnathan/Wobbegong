//! Strict bounded selected-history recovery wire objects for Secure Text v1.
//!
//! This crate owns deterministic-CBOR encoding and authentication bindings. It
//! does not hold private keys, perform HPKE, persist recovery state, or enable a
//! production recovery path.

pub mod authority;
pub mod device_bound;

use core::fmt;
use core::ops::Range;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Display, Formatter};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(test)]
mod secret_lifetime_tests;
use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceManifest, IdentityRoot, TransitionAction, apply_transition,
    verify_device_authorization, verify_pending_device_authorization,
};
use wobbegong_secure_identity_wire::{
    CanonicalIdentityHistoryV1, DecodeLimits as IdentityDecodeLimits,
    MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1, MAX_IDENTITY_HISTORY_BYTES_V1,
    decode_canonical_device_role_credential_v1, decode_canonical_identity_history_v1,
    encode_device_role_credential_v1,
};

/// Registered schema ID for a pending-device recovery offer.
pub const RECOVERY_OFFER_SCHEMA_ID_V1: u16 = 19;
/// Registered schema ID for an authenticated selected-history request.
pub const RECOVERY_SELECTION_SCHEMA_ID_V1: u16 = 20;
/// Registered schema ID for one independently HPKE-sealed transfer chunk.
pub const RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V1: u16 = 21;
/// Registered schema ID for the complete authenticated recovery payload.
pub const RECOVERY_PAYLOAD_SCHEMA_ID_V1: u16 = 22;
/// RFC 9180 Base mode: X25519/HKDF-SHA-256/AES-128-GCM.
pub const RECOVERY_HPKE_PROFILE_ID_V1: u16 = 5;

/// Complete canonical offer ceiling.
pub const MAX_RECOVERY_OFFER_BYTES_V1: usize = 512;
/// Complete canonical selection ceiling.
pub const MAX_RECOVERY_SELECTION_BYTES_V1: usize = 1_152;
/// Complete canonical plaintext payload ceiling.
pub const MAX_RECOVERY_PAYLOAD_BYTES_V1: usize = 1_000_000;
/// Complete canonical transfer-chunk ceiling.
pub const MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1: usize = 65_423;
/// Maximum conversations selected in one recovery.
pub const MAX_RECOVERY_CONVERSATIONS_V1: usize = 32;
/// Maximum live objects plus tombstones in one payload.
pub const MAX_RECOVERY_PAYLOAD_ITEMS_V1: usize = 96;
/// Maximum authenticated pairwise contact histories in one payload.
pub const MAX_RECOVERY_CONTACT_HISTORIES_V1: usize = 32;
/// Maximum independently sealed chunks in one transfer.
pub const MAX_RECOVERY_CHUNKS_V1: usize = 16;
/// Maximum plaintext bytes sealed in one transfer chunk.
pub const MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1: usize = 65_160;
/// AES-128-GCM authentication tag bytes appended by HPKE.
pub const RECOVERY_CHUNK_AEAD_TAG_BYTES_V1: usize = 16;
/// Minimum ciphertext: one plaintext byte and one authentication tag.
pub const MIN_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1: usize = 17;
/// Maximum ciphertext accepted in one transfer chunk.
pub const MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1: usize =
    MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1 + RECOVERY_CHUNK_AEAD_TAG_BYTES_V1;
/// Maximum canonical DM event bytes embedded as a live history item.
pub const MAX_RECOVERY_CANONICAL_DM_BYTES_V1: usize = 8_704;

const HARD_MAX_DEPTH: usize = 4;
const HARD_MAX_CBOR_ITEMS: usize = 32_768;
const EMBEDDED_IDENTITY_MAX_DEPTH: usize = 5;
const EMBEDDED_IDENTITY_MAX_ITEMS: usize = 16_384;
const OFFER_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-offer\0";
const CLAIM_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-claim\0";
const PAYLOAD_AUTH_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-payload-authorization\0";
const HPKE_INFO_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-hpke-info\0";
const HPKE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-hpke-aad\0";
const HPKE_KEM_X25519_HKDF_SHA256: u16 = 0x0020;
const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;
const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
const HPKE_DIRECTION_RECOVERY_EXPORT: u8 = 0x01;
const DM_TEXT_SCHEMA_ID_V1: u16 = 10;
const OLM_ENDPOINT_PROFILE_ID_V1: u16 = 2;
const MAX_DM_TEXT_BODY_BYTES_V1: usize = 8_192;
const DM_TEXT_CBOR_ITEMS_V1: usize = 19;

/// Caller-selected decoder ceilings capped by the compiled recovery limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct DecodeLimits {
    max_object_bytes: usize,
    max_depth: usize,
    max_cbor_items: usize,
    max_conversations: usize,
    max_payload_items: usize,
    max_chunks: usize,
}

impl DecodeLimits {
    /// Constructs fail-closed limits no larger than the v1 hard ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`RecoveryWireErrorCode::InvalidLimits`] if any ceiling is zero
    /// or exceeds its compiled maximum.
    pub const fn new(
        max_object_bytes: usize,
        max_depth: usize,
        max_cbor_items: usize,
        max_conversations: usize,
        max_payload_items: usize,
        max_chunks: usize,
    ) -> Result<Self, RecoveryWireError> {
        if max_object_bytes == 0
            || max_object_bytes > MAX_RECOVERY_PAYLOAD_BYTES_V1
            || max_depth == 0
            || max_depth > HARD_MAX_DEPTH
            || max_cbor_items == 0
            || max_cbor_items > HARD_MAX_CBOR_ITEMS
            || max_conversations == 0
            || max_conversations > MAX_RECOVERY_CONVERSATIONS_V1
            || max_payload_items == 0
            || max_payload_items > MAX_RECOVERY_PAYLOAD_ITEMS_V1
            || max_chunks == 0
            || max_chunks > MAX_RECOVERY_CHUNKS_V1
        {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::InvalidLimits));
        }
        Ok(Self {
            max_object_bytes,
            max_depth,
            max_cbor_items,
            max_conversations,
            max_payload_items,
            max_chunks,
        })
    }

    /// Maximum complete input bytes accepted by this invocation.
    #[must_use]
    pub const fn max_object_bytes(self) -> usize {
        self.max_object_bytes
    }

    /// Maximum nested collection depth accepted by this invocation.
    #[must_use]
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }

    /// Maximum CBOR data items accepted by this invocation.
    #[must_use]
    pub const fn max_cbor_items(self) -> usize {
        self.max_cbor_items
    }

    /// Maximum selected conversations accepted by this invocation.
    #[must_use]
    pub const fn max_conversations(self) -> usize {
        self.max_conversations
    }

    /// Maximum payload items accepted by this invocation.
    #[must_use]
    pub const fn max_payload_items(self) -> usize {
        self.max_payload_items
    }

    /// Maximum transfer chunks accepted by this invocation.
    #[must_use]
    pub const fn max_chunks(self) -> usize {
        self.max_chunks
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_object_bytes: MAX_RECOVERY_PAYLOAD_BYTES_V1,
            max_depth: HARD_MAX_DEPTH,
            max_cbor_items: HARD_MAX_CBOR_ITEMS,
            max_conversations: MAX_RECOVERY_CONVERSATIONS_V1,
            max_payload_items: MAX_RECOVERY_PAYLOAD_ITEMS_V1,
            max_chunks: MAX_RECOVERY_CHUNKS_V1,
        }
    }
}

/// Stable bounded recovery-wire failure categories.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RecoveryWireErrorCode {
    /// Caller limits are zero or exceed a compiled ceiling.
    InvalidLimits,
    /// A complete object is empty or exceeds a byte ceiling.
    ObjectLimit,
    /// CBOR data-item accounting exceeded its ceiling.
    ItemLimit,
    /// CBOR nesting exceeded its ceiling.
    DepthLimit,
    /// A selection contains too many conversations.
    ConversationLimit,
    /// A payload contains too many items.
    PayloadItemLimit,
    /// A payload contains too many authenticated contact histories.
    ContactHistoryLimit,
    /// A transfer requires or declares too many chunks.
    ChunkLimit,
    /// Input ended before one declared value was complete.
    Truncated,
    /// Bytes remain after one complete object.
    TrailingBytes,
    /// A CBOR major type does not match the fixed schema.
    UnexpectedType,
    /// A map key is missing, duplicated, unknown, or reordered.
    UnexpectedKey,
    /// A fixed map has the wrong number of entries.
    InvalidMap,
    /// A value uses an alternate deterministic-CBOR representation.
    NonCanonical,
    /// The numeric schema is not the required schema.
    UnsupportedSchema,
    /// The numeric cryptographic profile is unsupported for this schema.
    UnsupportedProfile,
    /// An integer cannot be represented by the target type.
    IntegerRange,
    /// A reserved all-zero value was supplied.
    ZeroValue,
    /// A byte string violates its fixed or bounded field size.
    FieldLimit,
    /// An inclusive bucket range is zero or inverted.
    RangeInvalid,
    /// An embedded credential or identity history was rejected.
    IdentityRejected,
    /// A pending-device or source-device signature was rejected.
    SignatureRejected,
    /// A recovery claim does not commit to the authenticated offer.
    ClaimMismatch,
    /// The supplied identity history does not match the authenticated operation.
    HistoryMismatch,
    /// A payload item falls outside the authenticated selection.
    SelectionMismatch,
    /// A chunk count, range, or ciphertext length is inconsistent.
    ChunkMismatch,
    /// A selection or payload repeats a value that must be unique.
    DuplicateValue,
}

impl RecoveryWireErrorCode {
    const fn label(self) -> &'static str {
        match self {
            Self::InvalidLimits => "E_LIMITS_INVALID",
            Self::ObjectLimit => "E_OBJECT_LIMIT",
            Self::ItemLimit => "E_ITEM_LIMIT",
            Self::DepthLimit => "E_DEPTH_LIMIT",
            Self::ConversationLimit => "E_CONVERSATION_LIMIT",
            Self::PayloadItemLimit => "E_PAYLOAD_ITEM_LIMIT",
            Self::ContactHistoryLimit => "E_CONTACT_HISTORY_LIMIT",
            Self::ChunkLimit => "E_CHUNK_LIMIT",
            Self::Truncated => "E_TRUNCATED",
            Self::TrailingBytes => "E_TRAILING_BYTES",
            Self::UnexpectedType => "E_UNEXPECTED_TYPE",
            Self::UnexpectedKey => "E_UNEXPECTED_KEY",
            Self::InvalidMap => "E_INVALID_MAP",
            Self::NonCanonical => "E_NONCANONICAL",
            Self::UnsupportedSchema => "E_SCHEMA_UNSUPPORTED",
            Self::UnsupportedProfile => "E_PROFILE_UNSUPPORTED",
            Self::IntegerRange => "E_INTEGER_RANGE",
            Self::ZeroValue => "E_ZERO_VALUE",
            Self::FieldLimit => "E_FIELD_LIMIT",
            Self::RangeInvalid => "E_RANGE_INVALID",
            Self::IdentityRejected => "E_IDENTITY_REJECTED",
            Self::SignatureRejected => "E_SIGNATURE_REJECTED",
            Self::ClaimMismatch => "E_CLAIM_MISMATCH",
            Self::HistoryMismatch => "E_HISTORY_MISMATCH",
            Self::SelectionMismatch => "E_SELECTION_MISMATCH",
            Self::ChunkMismatch => "E_CHUNK_MISMATCH",
            Self::DuplicateValue => "E_DUPLICATE_VALUE",
        }
    }
}

/// A redacted error containing only a stable category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryWireError {
    code: RecoveryWireErrorCode,
}

impl RecoveryWireError {
    const fn new(code: RecoveryWireErrorCode) -> Self {
        Self { code }
    }

    /// Returns the stable machine-readable category.
    #[must_use]
    pub const fn code(self) -> RecoveryWireErrorCode {
        self.code
    }
}

impl Display for RecoveryWireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "secure recovery wire: {}", self.code.label())
    }
}

impl Error for RecoveryWireError {}

/// Authenticated pending-device recovery-offer fields.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryOfferV1 {
    pending_credential: DeviceCredential,
    recipient_x25519: [u8; 32],
    challenge: [u8; 32],
    target_store_commitment: [u8; 32],
    expiry: u64,
    pending_device_signature: [u8; 64],
}

impl RecoveryOfferV1 {
    /// Constructs and authenticates a pending-device recovery offer.
    ///
    /// # Errors
    ///
    /// Rejects reserved fields, an invalid credential, or a signature not made
    /// by the credential's authorization key over the exact schema-19 statement.
    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        pending_credential: DeviceCredential,
        recipient_x25519: [u8; 32],
        challenge: [u8; 32],
        target_store_commitment: [u8; 32],
        expiry: u64,
        pending_device_signature: [u8; 64],
    ) -> Result<Self, RecoveryWireError> {
        let statement = recovery_offer_authorization_statement_v1(
            &pending_credential,
            recipient_x25519,
            challenge,
            target_store_commitment,
            expiry,
        )?;
        verify_pending_device_authorization(
            &pending_credential,
            &statement,
            pending_device_signature,
        )
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::SignatureRejected))?;
        Ok(Self {
            pending_credential,
            recipient_x25519,
            challenge,
            target_store_commitment,
            expiry,
            pending_device_signature,
        })
    }

    /// Authenticated pending-device credential.
    #[must_use]
    pub const fn pending_credential(&self) -> &DeviceCredential {
        &self.pending_credential
    }

    /// Pending device identifier.
    #[must_use]
    pub const fn pending_device(&self) -> DeviceId {
        self.pending_credential.device_id()
    }

    /// One-use X25519 HPKE recipient public key.
    #[must_use]
    pub const fn recipient_x25519(&self) -> [u8; 32] {
        self.recipient_x25519
    }

    /// One-use random QR challenge.
    #[must_use]
    pub const fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// Commitment to the empty target store that registered this offer.
    #[must_use]
    pub const fn target_store_commitment(&self) -> [u8; 32] {
        self.target_store_commitment
    }

    /// Coarse offer expiry bucket.
    #[must_use]
    pub const fn expiry(&self) -> u64 {
        self.expiry
    }

    /// Pending-device authorization signature.
    #[must_use]
    pub const fn pending_device_signature(&self) -> [u8; 64] {
        self.pending_device_signature
    }
}

impl fmt::Debug for RecoveryOfferV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryOfferV1")
            .field("credential", &"[redacted]")
            .field("recipient", &"[redacted]")
            .field("challenge", &"[redacted]")
            .field("target_store_commitment", &"[redacted]")
            .field("signature", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// An authenticated offer paired with its exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRecoveryOfferV1 {
    offer: RecoveryOfferV1,
    bytes: Vec<u8>,
}

impl CanonicalRecoveryOfferV1 {
    /// Returns the authenticated semantic offer.
    #[must_use]
    pub const fn offer(&self) -> &RecoveryOfferV1 {
        &self.offer
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing the canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalRecoveryOfferV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalRecoveryOfferV1")
            .field("offer", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// A bounded, offer-bound conversation and inclusive time-bucket selection.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoverySelectionV1 {
    offer_claim: [u8; 32],
    conversations: Vec<[u8; 32]>,
    first_bucket: u64,
    last_bucket: u64,
}

impl RecoverySelectionV1 {
    /// Constructs a nonempty, duplicate-free selection in canonical order.
    ///
    /// # Errors
    ///
    /// Rejects zero claims/conversations, duplicates, an empty or excessive
    /// list, and zero or inverted bucket bounds.
    pub fn new(
        offer_claim: [u8; 32],
        mut conversations: Vec<[u8; 32]>,
        first_bucket: u64,
        last_bucket: u64,
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&offer_claim)?;
        if conversations.is_empty() || conversations.len() > MAX_RECOVERY_CONVERSATIONS_V1 {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::ConversationLimit,
            ));
        }
        if first_bucket == 0 || first_bucket > last_bucket {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::RangeInvalid));
        }
        for conversation in &conversations {
            reject_zero(conversation)?;
        }
        conversations.sort_unstable();
        if conversations.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::DuplicateValue,
            ));
        }
        Ok(Self {
            offer_claim,
            conversations,
            first_bucket,
            last_bucket,
        })
    }

    /// Claim over the exact authenticated offer.
    #[must_use]
    pub const fn offer_claim(&self) -> [u8; 32] {
        self.offer_claim
    }

    /// Canonically sorted selected conversation identifiers.
    #[must_use]
    pub fn conversations(&self) -> &[[u8; 32]] {
        &self.conversations
    }

    /// First inclusive selected time bucket.
    #[must_use]
    pub const fn first_bucket(&self) -> u64 {
        self.first_bucket
    }

    /// Last inclusive selected time bucket.
    #[must_use]
    pub const fn last_bucket(&self) -> u64 {
        self.last_bucket
    }

    fn includes(&self, conversation: &[u8; 32], timestamp_bucket: u64) -> bool {
        self.conversations.binary_search(conversation).is_ok()
            && (self.first_bucket..=self.last_bucket).contains(&timestamp_bucket)
    }
}

impl fmt::Debug for RecoverySelectionV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoverySelectionV1")
            .field("claim", &"[redacted]")
            .field("conversation_count", &self.conversations.len())
            .field("bucket_range", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// A validated selection paired with its exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRecoverySelectionV1 {
    selection: RecoverySelectionV1,
    bytes: Vec<u8>,
}

impl CanonicalRecoverySelectionV1 {
    /// Returns the semantic selection.
    #[must_use]
    pub const fn selection(&self) -> &RecoverySelectionV1 {
        &self.selection
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing the canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalRecoverySelectionV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalRecoverySelectionV1")
            .field("selection", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Offer-bound public fields used to derive one chunk's HPKE context.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryTransferChunkHeaderV1 {
    claim: [u8; 32],
    chunk_index: u8,
    chunk_count: u8,
    complete_payload_len: u32,
    complete_payload_sha256: [u8; 32],
    recipient_x25519: [u8; 32],
    challenge: [u8; 32],
    target_store_commitment: [u8; 32],
    expiry: u64,
}

impl RecoveryTransferChunkHeaderV1 {
    /// Constructs a header committed to the exact authenticated offer.
    ///
    /// # Errors
    ///
    /// Rejects a reserved digest or any count/index combination other than the
    /// deterministic split returned by [`recovery_chunk_count_v1`] and
    /// [`chunk_range_v1`].
    pub fn new(
        offer: &CanonicalRecoveryOfferV1,
        chunk_index: u8,
        chunk_count: u8,
        complete_payload_len: u32,
        complete_payload_sha256: [u8; 32],
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&complete_payload_sha256)?;
        let expected_count = recovery_chunk_count_v1(complete_payload_len)?;
        if chunk_count != expected_count {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
        }
        let _range = chunk_range_v1(complete_payload_len, chunk_index, chunk_count)?;
        Ok(Self {
            claim: recovery_claim_v1(offer)?,
            chunk_index,
            chunk_count,
            complete_payload_len,
            complete_payload_sha256,
            recipient_x25519: offer.offer.recipient_x25519,
            challenge: offer.offer.challenge,
            target_store_commitment: offer.offer.target_store_commitment,
            expiry: offer.offer.expiry,
        })
    }

    /// Claim over the exact schema-19 offer.
    #[must_use]
    pub const fn claim(&self) -> [u8; 32] {
        self.claim
    }

    /// Zero-based chunk index.
    #[must_use]
    pub const fn chunk_index(&self) -> u8 {
        self.chunk_index
    }

    /// Deterministic total chunk count.
    #[must_use]
    pub const fn chunk_count(&self) -> u8 {
        self.chunk_count
    }

    /// Complete canonical schema-22 payload length.
    #[must_use]
    pub const fn complete_payload_len(&self) -> u32 {
        self.complete_payload_len
    }

    /// SHA-256 digest of the complete canonical schema-22 payload.
    #[must_use]
    pub const fn complete_payload_sha256(&self) -> [u8; 32] {
        self.complete_payload_sha256
    }

    /// One-use X25519 recipient key copied from the authenticated offer.
    #[must_use]
    pub const fn recipient_x25519(&self) -> [u8; 32] {
        self.recipient_x25519
    }

    /// One-use random challenge copied from the authenticated offer.
    #[must_use]
    pub const fn challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// Target-store commitment copied from the authenticated offer.
    #[must_use]
    pub const fn target_store_commitment(&self) -> [u8; 32] {
        self.target_store_commitment
    }

    /// Coarse expiry copied from the authenticated offer.
    #[must_use]
    pub const fn expiry(&self) -> u64 {
        self.expiry
    }
}

impl fmt::Debug for RecoveryTransferChunkHeaderV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryTransferChunkHeaderV1")
            .field("claim", &"[redacted]")
            .field("chunk_index", &self.chunk_index)
            .field("chunk_count", &self.chunk_count)
            .field("complete_payload_len", &self.complete_payload_len)
            .field("complete_payload_sha256", &"[redacted]")
            .field("recipient", &"[redacted]")
            .field("challenge", &"[redacted]")
            .field("target_store_commitment", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// One bounded independently HPKE-sealed recovery transfer chunk.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryTransferChunkV1 {
    header: RecoveryTransferChunkHeaderV1,
    encapsulated_x25519: [u8; 32],
    ciphertext: Vec<u8>,
}

impl RecoveryTransferChunkV1 {
    /// Constructs a sealed chunk with exact deterministic split length.
    ///
    /// # Errors
    ///
    /// Rejects a zero encapsulated key or a ciphertext whose length is not the
    /// selected plaintext range plus the AES-128-GCM tag.
    pub fn new(
        header: RecoveryTransferChunkHeaderV1,
        encapsulated_x25519: [u8; 32],
        ciphertext: Vec<u8>,
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&encapsulated_x25519)?;
        let range = chunk_range_v1(
            header.complete_payload_len,
            header.chunk_index,
            header.chunk_count,
        )?;
        let expected_len = range
            .len()
            .checked_add(RECOVERY_CHUNK_AEAD_TAG_BYTES_V1)
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch))?;
        if ciphertext.len() != expected_len
            || !(MIN_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1..=MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1)
                .contains(&ciphertext.len())
        {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
        }
        Ok(Self {
            header,
            encapsulated_x25519,
            ciphertext,
        })
    }

    /// Returns the authenticated public header projection.
    #[must_use]
    pub const fn header(&self) -> &RecoveryTransferChunkHeaderV1 {
        &self.header
    }

    /// Returns the HPKE encapsulated X25519 key.
    #[must_use]
    pub const fn encapsulated_x25519(&self) -> [u8; 32] {
        self.encapsulated_x25519
    }

    /// Borrows the exact HPKE ciphertext and tag.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

impl fmt::Debug for RecoveryTransferChunkV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryTransferChunkV1")
            .field("header", &self.header)
            .field("encapsulated_x25519", &"[redacted]")
            .field("ciphertext", &"[redacted]")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// A sealed transfer chunk paired with exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRecoveryTransferChunkV1 {
    chunk: RecoveryTransferChunkV1,
    bytes: Vec<u8>,
}

impl CanonicalRecoveryTransferChunkV1 {
    /// Returns the semantic sealed chunk.
    #[must_use]
    pub const fn chunk(&self) -> &RecoveryTransferChunkV1 {
        &self.chunk
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing the canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalRecoveryTransferChunkV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalRecoveryTransferChunkV1")
            .field("chunk", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// A selected live DM projection, re-encrypted by the receiving endpoint.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryLiveItemV1 {
    target_handle: [u8; 32],
    timestamp_bucket: u64,
    conversation_id: [u8; 32],
    event_id: [u8; 32],
    author_identity: IdentityRoot,
    canonical_dm_bytes: Zeroizing<Vec<u8>>,
    owned_deletion_capability: Zeroizing<Option<[u8; 32]>>,
}

impl RecoveryLiveItemV1 {
    /// Constructs a bounded live-event projection.
    ///
    /// # Errors
    ///
    /// Rejects zero identifiers/buckets/capabilities and empty or excessive DM
    /// bytes. The nested schema-10 map is decoded strictly and its event and
    /// conversation identifiers must equal the outer fields. Cryptographic DM
    /// signature verification remains an endpoint responsibility.
    pub fn new(
        target_handle: [u8; 32],
        timestamp_bucket: u64,
        conversation_id: [u8; 32],
        event_id: [u8; 32],
        canonical_dm_bytes: Vec<u8>,
        owned_deletion_capability: Option<[u8; 32]>,
    ) -> Result<Self, RecoveryWireError> {
        Self::from_protected_parts(
            target_handle,
            timestamp_bucket,
            conversation_id,
            event_id,
            Zeroizing::new(canonical_dm_bytes),
            Zeroizing::new(owned_deletion_capability),
        )
    }

    fn from_protected_parts(
        target_handle: [u8; 32],
        timestamp_bucket: u64,
        conversation_id: [u8; 32],
        event_id: [u8; 32],
        canonical_dm_bytes: Zeroizing<Vec<u8>>,
        owned_deletion_capability: Zeroizing<Option<[u8; 32]>>,
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&target_handle)?;
        reject_zero(&conversation_id)?;
        reject_zero(&event_id)?;
        if timestamp_bucket == 0 {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ZeroValue));
        }
        if canonical_dm_bytes.is_empty()
            || canonical_dm_bytes.len() > MAX_RECOVERY_CANONICAL_DM_BYTES_V1
        {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
        }
        let dm = decode_canonical_dm_text_v1(&canonical_dm_bytes)?;
        if dm.event_id != event_id || dm.conversation_id != conversation_id {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::SelectionMismatch,
            ));
        }
        validate_optional_capability(owned_deletion_capability.as_ref())?;
        Ok(Self {
            target_handle,
            timestamp_bucket,
            conversation_id,
            event_id,
            author_identity: dm.author_identity,
            canonical_dm_bytes,
            owned_deletion_capability,
        })
    }

    /// Opaque destination content handle.
    #[must_use]
    pub const fn target_handle(&self) -> [u8; 32] {
        self.target_handle
    }

    /// Coarse event time bucket.
    #[must_use]
    pub const fn timestamp_bucket(&self) -> u64 {
        self.timestamp_bucket
    }

    /// Selected conversation identifier.
    #[must_use]
    pub const fn conversation_id(&self) -> [u8; 32] {
        self.conversation_id
    }

    /// Logical event identifier.
    #[must_use]
    pub const fn event_id(&self) -> [u8; 32] {
        self.event_id
    }

    /// Borrows the exact structurally validated canonical schema-10 DM bytes.
    #[must_use]
    pub fn canonical_dm_bytes(&self) -> &[u8] {
        &self.canonical_dm_bytes
    }

    /// Borrows the optional owned-object deletion capability without copying it.
    /// Caller-created copies require their own protected lifetime.
    #[must_use]
    pub fn owned_deletion_capability(&self) -> Option<&[u8; 32]> {
        self.owned_deletion_capability.as_ref()
    }
}

impl fmt::Debug for RecoveryLiveItemV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryLiveItemV1")
            .field("target_handle", &"[redacted]")
            .field("conversation_id", &"[redacted]")
            .field("event_id", &"[redacted]")
            .field("canonical_dm_bytes", &"[redacted]")
            .field("canonical_dm_len", &self.canonical_dm_bytes.len())
            .field("owned_deletion_capability", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// A durable anti-resurrection tombstone transferred with selected history.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryTombstoneItemV1 {
    target_handle: [u8; 32],
    timestamp_bucket: u64,
    conversation_id: [u8; 32],
    target_event_id: [u8; 32],
    author_identity: IdentityRoot,
    delete_event_id: [u8; 32],
    deletion_capability_commitment: [u8; 32],
    owned_deletion_capability: Zeroizing<Option<[u8; 32]>>,
}

impl RecoveryTombstoneItemV1 {
    /// Constructs a bounded authenticated tombstone projection.
    ///
    /// # Errors
    ///
    /// Rejects any reserved identifier, bucket, commitment, or capability.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        target_handle: [u8; 32],
        timestamp_bucket: u64,
        conversation_id: [u8; 32],
        target_event_id: [u8; 32],
        author_identity: IdentityRoot,
        delete_event_id: [u8; 32],
        deletion_capability_commitment: [u8; 32],
        owned_deletion_capability: Option<[u8; 32]>,
    ) -> Result<Self, RecoveryWireError> {
        Self::from_protected_parts(
            target_handle,
            timestamp_bucket,
            conversation_id,
            target_event_id,
            author_identity,
            delete_event_id,
            deletion_capability_commitment,
            Zeroizing::new(owned_deletion_capability),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_protected_parts(
        target_handle: [u8; 32],
        timestamp_bucket: u64,
        conversation_id: [u8; 32],
        target_event_id: [u8; 32],
        author_identity: IdentityRoot,
        delete_event_id: [u8; 32],
        deletion_capability_commitment: [u8; 32],
        owned_deletion_capability: Zeroizing<Option<[u8; 32]>>,
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&target_handle)?;
        reject_zero(&conversation_id)?;
        reject_zero(&target_event_id)?;
        reject_zero(&author_identity.to_bytes())?;
        reject_zero(&delete_event_id)?;
        reject_zero(&deletion_capability_commitment)?;
        if timestamp_bucket == 0 {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ZeroValue));
        }
        validate_optional_capability(owned_deletion_capability.as_ref())?;
        Ok(Self {
            target_handle,
            timestamp_bucket,
            conversation_id,
            target_event_id,
            author_identity,
            delete_event_id,
            deletion_capability_commitment,
            owned_deletion_capability,
        })
    }

    /// Opaque tombstone destination handle.
    #[must_use]
    pub const fn target_handle(&self) -> [u8; 32] {
        self.target_handle
    }

    /// Coarse target-event time bucket.
    #[must_use]
    pub const fn timestamp_bucket(&self) -> u64 {
        self.timestamp_bucket
    }

    /// Selected conversation identifier.
    #[must_use]
    pub const fn conversation_id(&self) -> [u8; 32] {
        self.conversation_id
    }

    /// Event identifier that must stay erased.
    #[must_use]
    pub const fn target_event_id(&self) -> [u8; 32] {
        self.target_event_id
    }

    /// Identity root that authored the target event.
    #[must_use]
    pub const fn author_identity(&self) -> IdentityRoot {
        self.author_identity
    }

    /// Authenticated deletion-event identifier.
    #[must_use]
    pub const fn delete_event_id(&self) -> [u8; 32] {
        self.delete_event_id
    }

    /// Commitment to the carrier-side deletion capability.
    #[must_use]
    pub const fn deletion_capability_commitment(&self) -> [u8; 32] {
        self.deletion_capability_commitment
    }

    /// Borrows the optional owned-object deletion capability without copying it.
    /// Caller-created copies require their own protected lifetime.
    #[must_use]
    pub fn owned_deletion_capability(&self) -> Option<&[u8; 32]> {
        self.owned_deletion_capability.as_ref()
    }
}

impl fmt::Debug for RecoveryTombstoneItemV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryTombstoneItemV1")
            .field("target_handle", &"[redacted]")
            .field("conversation_id", &"[redacted]")
            .field("target_event_id", &"[redacted]")
            .field("author_identity", &"[redacted]")
            .field("delete_event_id", &"[redacted]")
            .field("deletion_capability_commitment", &"[redacted]")
            .field("owned_deletion_capability", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// One selected live event or durable tombstone.
#[derive(Clone, Eq, PartialEq)]
pub enum RecoveryPayloadItemV1 {
    /// A canonical DM event that the target must re-encrypt locally.
    Live(RecoveryLiveItemV1),
    /// An authenticated marker that prevents deleted content from returning.
    Tombstone(RecoveryTombstoneItemV1),
}

impl RecoveryPayloadItemV1 {
    fn target_handle(&self) -> [u8; 32] {
        match self {
            Self::Live(item) => item.target_handle,
            Self::Tombstone(item) => item.target_handle,
        }
    }

    fn author_identity(&self) -> IdentityRoot {
        match self {
            Self::Live(item) => item.author_identity,
            Self::Tombstone(item) => item.author_identity,
        }
    }

    fn owned_deletion_capability(&self) -> Option<&[u8; 32]> {
        match self {
            Self::Live(item) => item.owned_deletion_capability(),
            Self::Tombstone(item) => item.owned_deletion_capability(),
        }
    }

    fn conversation_and_bucket(&self) -> ([u8; 32], u64) {
        match self {
            Self::Live(item) => (item.conversation_id, item.timestamp_bucket),
            Self::Tombstone(item) => (item.conversation_id, item.timestamp_bucket),
        }
    }
}

impl fmt::Debug for RecoveryPayloadItemV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Live(item) => formatter.debug_tuple("Live").field(item).finish(),
            Self::Tombstone(item) => formatter.debug_tuple("Tombstone").field(item).finish(),
        }
    }
}

/// A fully authenticated selected-history recovery plaintext.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryPayloadV1 {
    claim: [u8; 32],
    selection: CanonicalRecoverySelectionV1,
    successor_identity_history: CanonicalIdentityHistoryV1,
    contact_histories: Vec<CanonicalIdentityHistoryV1>,
    source_authorizing_device: DeviceId,
    items: Vec<RecoveryPayloadItemV1>,
    source_device_signature: [u8; 64],
}

impl RecoveryPayloadV1 {
    /// Constructs and authenticates one complete recovery plaintext.
    ///
    /// The successor history must be exactly the source prefix plus one final
    /// enrollment of the offer credential. Contact histories are authenticated,
    /// unique, exclude the recovering account, and are canonicalized by current
    /// identity root. Every item must be inside the signed selection.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched claim, invalid history relationship, unauthorized
    /// signature, duplicate item, out-of-selection item, or excessive payload.
    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        offer: &CanonicalRecoveryOfferV1,
        selection: CanonicalRecoverySelectionV1,
        successor_identity_history: CanonicalIdentityHistoryV1,
        contact_histories: Vec<CanonicalIdentityHistoryV1>,
        source_authorizing_device: DeviceId,
        items: Vec<RecoveryPayloadItemV1>,
        source_device_signature: [u8; 64],
    ) -> Result<Self, RecoveryWireError> {
        let claim = recovery_claim_v1(offer)?;
        if selection.selection.offer_claim != claim {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
        }
        let source_manifest = validate_successor_history(
            offer,
            &successor_identity_history,
            source_authorizing_device,
        )?;
        let contact_histories = canonicalize_contact_histories(
            contact_histories,
            successor_identity_history
                .current_manifest()
                .identity_root(),
        )?;
        validate_payload_items(
            &selection.selection,
            successor_identity_history
                .current_manifest()
                .identity_root(),
            &contact_histories,
            &items,
        )?;
        let _encoded_len = payload_encoded_len(
            &selection,
            &successor_identity_history,
            &contact_histories,
            &items,
        )?;
        let statement = payload_authorization_statement_unchecked(
            claim,
            &selection,
            &successor_identity_history,
            &contact_histories,
            source_authorizing_device,
            &items,
        )?;
        verify_device_authorization(
            &source_manifest,
            source_authorizing_device,
            &statement,
            source_device_signature,
        )
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::SignatureRejected))?;
        Ok(Self {
            claim,
            selection,
            successor_identity_history,
            contact_histories,
            source_authorizing_device,
            items,
            source_device_signature,
        })
    }

    /// Claim over the exact authenticated target-first offer.
    #[must_use]
    pub const fn claim(&self) -> [u8; 32] {
        self.claim
    }

    /// Exact signed selection.
    #[must_use]
    pub const fn selection(&self) -> &CanonicalRecoverySelectionV1 {
        &self.selection
    }

    /// Exact genesis-to-successor history enrolling the pending device.
    #[must_use]
    pub const fn successor_identity_history(&self) -> &CanonicalIdentityHistoryV1 {
        &self.successor_identity_history
    }

    /// Canonically ordered pairwise contact identity histories.
    #[must_use]
    pub fn contact_histories(&self) -> &[CanonicalIdentityHistoryV1] {
        &self.contact_histories
    }

    /// Device in the source prefix that authorized the recovery payload.
    #[must_use]
    pub const fn source_authorizing_device(&self) -> DeviceId {
        self.source_authorizing_device
    }

    /// Selected live-event and tombstone projections.
    #[must_use]
    pub fn items(&self) -> &[RecoveryPayloadItemV1] {
        &self.items
    }

    /// Source-device signature over the complete payload projection.
    #[must_use]
    pub const fn source_device_signature(&self) -> [u8; 64] {
        self.source_device_signature
    }
}

impl fmt::Debug for RecoveryPayloadV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryPayloadV1")
            .field("claim", &"[redacted]")
            .field("selection", &"[redacted]")
            .field("successor_identity_history", &"[redacted]")
            .field("contact_history_count", &self.contact_histories.len())
            .field("source_authorizing_device", &"[redacted]")
            .field("item_count", &self.items.len())
            .field("source_device_signature", &"[redacted]")
            .finish()
    }
}

/// An authenticated recovery payload paired with exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRecoveryPayloadV1 {
    payload: RecoveryPayloadV1,
    bytes: Zeroizing<Vec<u8>>,
}

impl CanonicalRecoveryPayloadV1 {
    /// Returns the authenticated semantic payload.
    #[must_use]
    pub const fn payload(&self) -> &RecoveryPayloadV1 {
        &self.payload
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Transfers exact plaintext bytes with their zeroizing owner intact.
    /// Explicit caller-made copies are outside this owner's lifetime.
    #[must_use]
    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalRecoveryPayloadV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalRecoveryPayloadV1")
            .field("payload", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Produces the exact pending-device signature statement for schema 19.
///
/// # Errors
///
/// Rejects an invalid credential or any reserved zero field.
pub fn recovery_offer_authorization_statement_v1(
    pending_credential: &DeviceCredential,
    recipient_x25519: [u8; 32],
    challenge: [u8; 32],
    target_store_commitment: [u8; 32],
    expiry: u64,
) -> Result<Vec<u8>, RecoveryWireError> {
    reject_zero(&recipient_x25519)?;
    reject_zero(&challenge)?;
    reject_zero(&target_store_commitment)?;
    if expiry == 0 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ZeroValue));
    }
    let credential = encode_device_role_credential_v1(pending_credential)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    let mut output = Vec::with_capacity(OFFER_DOMAIN.len() + 2 + 2 + 282 + 32 * 3 + 8);
    output.extend_from_slice(OFFER_DOMAIN);
    output.extend_from_slice(&RECOVERY_OFFER_SCHEMA_ID_V1.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V1.to_be_bytes());
    output.extend_from_slice(credential.as_bytes());
    output.extend_from_slice(&recipient_x25519);
    output.extend_from_slice(&challenge);
    output.extend_from_slice(&target_store_commitment);
    output.extend_from_slice(&expiry.to_be_bytes());
    Ok(output)
}

/// Computes the one-use recovery claim over exact canonical offer bytes.
///
/// # Errors
///
/// Rejects the reserved all-zero digest.
pub fn recovery_claim_v1(offer: &CanonicalRecoveryOfferV1) -> Result<[u8; 32], RecoveryWireError> {
    let mut digest = Sha256::new();
    digest.update(CLAIM_DOMAIN);
    digest.update(offer.as_bytes());
    let claim: [u8; 32] = digest.finalize().into();
    reject_zero(&claim)?;
    Ok(claim)
}

/// Produces the exact source-device signature statement for schema 22.
///
/// # Errors
///
/// Performs the same offer, successor-history, contact-history, selection, and
/// duplicate checks as payload construction before returning signable bytes.
pub fn recovery_payload_authorization_statement_v1(
    offer: &CanonicalRecoveryOfferV1,
    selection: &CanonicalRecoverySelectionV1,
    successor_identity_history: &CanonicalIdentityHistoryV1,
    contact_histories: &[CanonicalIdentityHistoryV1],
    source_authorizing_device: DeviceId,
    items: &[RecoveryPayloadItemV1],
) -> Result<Vec<u8>, RecoveryWireError> {
    let claim = recovery_claim_v1(offer)?;
    if selection.selection.offer_claim != claim {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let _source_manifest =
        validate_successor_history(offer, successor_identity_history, source_authorizing_device)?;
    let contact_histories = canonicalize_contact_histories(
        contact_histories.to_vec(),
        successor_identity_history
            .current_manifest()
            .identity_root(),
    )?;
    validate_payload_items(
        &selection.selection,
        successor_identity_history
            .current_manifest()
            .identity_root(),
        &contact_histories,
        items,
    )?;
    let _encoded_len = payload_encoded_len(
        selection,
        successor_identity_history,
        &contact_histories,
        items,
    )?;
    payload_authorization_statement_unchecked(
        claim,
        selection,
        successor_identity_history,
        &contact_histories,
        source_authorizing_device,
        items,
    )
}

/// Returns the exact RFC 9180 HPKE `info` projection for one transfer chunk.
#[must_use]
pub fn recovery_hpke_info_v1(header: &RecoveryTransferChunkHeaderV1) -> Vec<u8> {
    let mut output = Vec::with_capacity(256);
    output.extend_from_slice(HPKE_INFO_DOMAIN);
    output.extend_from_slice(&RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V1.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V1.to_be_bytes());
    output.extend_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
    output.extend_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    output.extend_from_slice(&HPKE_AEAD_AES_128_GCM.to_be_bytes());
    output.push(HPKE_DIRECTION_RECOVERY_EXPORT);
    append_chunk_binding(&mut output, header);
    output
}

/// Returns the exact RFC 9180 HPKE associated-data projection for one chunk.
#[must_use]
pub fn recovery_hpke_aad_v1(header: &RecoveryTransferChunkHeaderV1) -> Vec<u8> {
    let mut output = Vec::with_capacity(240);
    output.extend_from_slice(HPKE_AAD_DOMAIN);
    output.extend_from_slice(&RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V1.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V1.to_be_bytes());
    append_chunk_binding(&mut output, header);
    output
}

/// Returns the deterministic chunk count for one complete payload length.
///
/// # Errors
///
/// Rejects zero or more than 1,000,000 complete bytes.
pub fn recovery_chunk_count_v1(complete_payload_len: u32) -> Result<u8, RecoveryWireError> {
    let length = usize::try_from(complete_payload_len)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    if length == 0 || length > MAX_RECOVERY_PAYLOAD_BYTES_V1 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ObjectLimit));
    }
    let count = length.div_ceil(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1);
    if count == 0 || count > MAX_RECOVERY_CHUNKS_V1 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkLimit));
    }
    u8::try_from(count).map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::ChunkLimit))
}

/// Returns the deterministic plaintext range for one zero-based chunk.
///
/// # Errors
///
/// Rejects noncanonical counts, out-of-range indexes, and invalid lengths.
pub fn chunk_range_v1(
    complete_payload_len: u32,
    chunk_index: u8,
    chunk_count: u8,
) -> Result<Range<usize>, RecoveryWireError> {
    let expected = recovery_chunk_count_v1(complete_payload_len)?;
    if chunk_count != expected || usize::from(chunk_count) > MAX_RECOVERY_CHUNKS_V1 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
    }
    if chunk_index >= chunk_count {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
    }
    let length = usize::try_from(complete_payload_len)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    let start = usize::from(chunk_index)
        .checked_mul(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1)
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch))?;
    let end = start
        .checked_add(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V1)
        .map_or(length, |candidate| candidate.min(length));
    if start >= end {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
    }
    Ok(start..end)
}

/// Encodes an authenticated schema-19 recovery offer.
///
/// # Errors
///
/// Re-verifies the credential and pending-device signature and rejects output
/// beyond the 512-byte schema ceiling.
pub fn encode_recovery_offer_v1(
    offer: &RecoveryOfferV1,
) -> Result<CanonicalRecoveryOfferV1, RecoveryWireError> {
    let validated = RecoveryOfferV1::from_signed_parts(
        offer.pending_credential.clone(),
        offer.recipient_x25519,
        offer.challenge,
        offer.target_store_commitment,
        offer.expiry,
        offer.pending_device_signature,
    )?;
    let credential = encode_device_role_credential_v1(&validated.pending_credential)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    let mut bytes = Vec::with_capacity(MAX_RECOVERY_OFFER_BYTES_V1);
    encode_map_len(8, &mut bytes);
    encode_key_value_unsigned(0, u64::from(RECOVERY_OFFER_SCHEMA_ID_V1), &mut bytes);
    encode_key_value_unsigned(1, u64::from(RECOVERY_HPKE_PROFILE_ID_V1), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_bytes(credential.as_bytes(), &mut bytes);
    encode_unsigned(3, &mut bytes);
    encode_bytes(&validated.recipient_x25519, &mut bytes);
    encode_unsigned(4, &mut bytes);
    encode_bytes(&validated.challenge, &mut bytes);
    encode_unsigned(5, &mut bytes);
    encode_bytes(&validated.target_store_commitment, &mut bytes);
    encode_key_value_unsigned(6, validated.expiry, &mut bytes);
    encode_unsigned(7, &mut bytes);
    encode_bytes(&validated.pending_device_signature, &mut bytes);
    ensure_encoded_bound(&bytes, MAX_RECOVERY_OFFER_BYTES_V1)?;
    Ok(CanonicalRecoveryOfferV1 {
        offer: validated,
        bytes,
    })
}

/// Strictly decodes and authenticates one canonical schema-19 offer.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, or unauthenticated input.
pub fn decode_canonical_recovery_offer_v1(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<CanonicalRecoveryOfferV1, RecoveryWireError> {
    prepare_decode(bytes, limits, MAX_RECOVERY_OFFER_BYTES_V1, 8)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 8)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_OFFER_SCHEMA_ID_V1)?;
    decoder.exact_key(1)?;
    decode_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    let credential_bytes = decoder.byte_string(MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1)?;
    if credential_bytes.is_empty() {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
    }
    let credential = decode_canonical_device_role_credential_v1(
        credential_bytes,
        identity_limits(limits, MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1)?,
    )
    .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    decoder.exact_key(3)?;
    let recipient_x25519 = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(4)?;
    let challenge = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(5)?;
    let target_store_commitment = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(6)?;
    let expiry = decoder.unsigned()?;
    decoder.exact_key(7)?;
    let signature = decoder.fixed_bytes::<64>()?;
    decoder.finish()?;
    let offer = RecoveryOfferV1::from_signed_parts(
        credential.credential().clone(),
        recipient_x25519,
        challenge,
        target_store_commitment,
        expiry,
        signature,
    )?;
    let canonical = encode_recovery_offer_v1(&offer)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

/// Encodes a bounded canonical schema-20 selection.
///
/// # Errors
///
/// Rejects invalid semantic fields or output beyond 1,152 bytes.
pub fn encode_recovery_selection_v1(
    selection: &RecoverySelectionV1,
) -> Result<CanonicalRecoverySelectionV1, RecoveryWireError> {
    let validated = RecoverySelectionV1::new(
        selection.offer_claim,
        selection.conversations.clone(),
        selection.first_bucket,
        selection.last_bucket,
    )?;
    let mut bytes = Vec::with_capacity(MAX_RECOVERY_SELECTION_BYTES_V1);
    encode_map_len(6, &mut bytes);
    encode_key_value_unsigned(0, u64::from(RECOVERY_SELECTION_SCHEMA_ID_V1), &mut bytes);
    encode_key_value_unsigned(1, u64::from(RECOVERY_HPKE_PROFILE_ID_V1), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_bytes(&validated.offer_claim, &mut bytes);
    encode_unsigned(3, &mut bytes);
    encode_array_len(validated.conversations.len(), &mut bytes);
    for conversation in &validated.conversations {
        encode_bytes(conversation, &mut bytes);
    }
    encode_key_value_unsigned(4, validated.first_bucket, &mut bytes);
    encode_key_value_unsigned(5, validated.last_bucket, &mut bytes);
    ensure_encoded_bound(&bytes, MAX_RECOVERY_SELECTION_BYTES_V1)?;
    Ok(CanonicalRecoverySelectionV1 {
        selection: validated,
        bytes,
    })
}

/// Strictly decodes one canonical schema-20 selection.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, unsorted, duplicate, or
/// reserved values.
pub fn decode_canonical_recovery_selection_v1(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<CanonicalRecoverySelectionV1, RecoveryWireError> {
    prepare_decode(bytes, limits, MAX_RECOVERY_SELECTION_BYTES_V1, 6)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 6)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_SELECTION_SCHEMA_ID_V1)?;
    decoder.exact_key(1)?;
    decode_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    let offer_claim = decoder.fixed_bytes::<32>()?;
    reject_zero(&offer_claim)?;
    decoder.exact_key(3)?;
    let conversation_count = decoder.array_len(2)?;
    if conversation_count == 0
        || conversation_count > limits.max_conversations
        || conversation_count > MAX_RECOVERY_CONVERSATIONS_V1
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::ConversationLimit,
        ));
    }
    let mut conversations = Vec::with_capacity(conversation_count);
    let mut previous: Option<[u8; 32]> = None;
    for _ in 0..conversation_count {
        let conversation = decoder.fixed_bytes::<32>()?;
        reject_zero(&conversation)?;
        if previous.is_some_and(|prior| conversation <= prior) {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical));
        }
        previous = Some(conversation);
        conversations.push(conversation);
    }
    decoder.exact_key(4)?;
    let first_bucket = decoder.unsigned()?;
    decoder.exact_key(5)?;
    let last_bucket = decoder.unsigned()?;
    decoder.finish()?;
    let selection =
        RecoverySelectionV1::new(offer_claim, conversations, first_bucket, last_bucket)?;
    let canonical = encode_recovery_selection_v1(&selection)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

/// Encodes one offer-bound canonical schema-21 transfer chunk.
///
/// # Errors
///
/// Revalidates every repeated offer field and the deterministic ciphertext
/// length before enforcing the complete 65,423-byte ceiling.
pub fn encode_recovery_transfer_chunk_v1(
    offer: &CanonicalRecoveryOfferV1,
    chunk: &RecoveryTransferChunkV1,
) -> Result<CanonicalRecoveryTransferChunkV1, RecoveryWireError> {
    let expected_header = RecoveryTransferChunkHeaderV1::new(
        offer,
        chunk.header.chunk_index,
        chunk.header.chunk_count,
        chunk.header.complete_payload_len,
        chunk.header.complete_payload_sha256,
    )?;
    if expected_header != chunk.header {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let validated = RecoveryTransferChunkV1::new(
        expected_header,
        chunk.encapsulated_x25519,
        chunk.ciphertext.clone(),
    )?;
    let header = &validated.header;
    let mut bytes = Vec::with_capacity(MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1);
    encode_map_len(13, &mut bytes);
    encode_key_value_unsigned(
        0,
        u64::from(RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V1),
        &mut bytes,
    );
    encode_key_value_unsigned(1, u64::from(RECOVERY_HPKE_PROFILE_ID_V1), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_bytes(&header.claim, &mut bytes);
    encode_key_value_unsigned(3, u64::from(header.chunk_index), &mut bytes);
    encode_key_value_unsigned(4, u64::from(header.chunk_count), &mut bytes);
    encode_key_value_unsigned(5, u64::from(header.complete_payload_len), &mut bytes);
    encode_unsigned(6, &mut bytes);
    encode_bytes(&header.complete_payload_sha256, &mut bytes);
    encode_unsigned(7, &mut bytes);
    encode_bytes(&header.recipient_x25519, &mut bytes);
    encode_unsigned(8, &mut bytes);
    encode_bytes(&header.challenge, &mut bytes);
    encode_unsigned(9, &mut bytes);
    encode_bytes(&header.target_store_commitment, &mut bytes);
    encode_key_value_unsigned(10, header.expiry, &mut bytes);
    encode_unsigned(11, &mut bytes);
    encode_bytes(&validated.encapsulated_x25519, &mut bytes);
    encode_unsigned(12, &mut bytes);
    encode_bytes(&validated.ciphertext, &mut bytes);
    ensure_encoded_bound(&bytes, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1)?;
    Ok(CanonicalRecoveryTransferChunkV1 {
        chunk: validated,
        bytes,
    })
}

/// Strictly decodes one canonical offer-bound schema-21 transfer chunk.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, inconsistently split, or
/// offer-mismatched input before returning ciphertext.
pub fn decode_canonical_recovery_transfer_chunk_v1(
    bytes: &[u8],
    offer: &CanonicalRecoveryOfferV1,
    limits: DecodeLimits,
) -> Result<CanonicalRecoveryTransferChunkV1, RecoveryWireError> {
    prepare_decode(bytes, limits, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V1, 13)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 13)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V1)?;
    decoder.exact_key(1)?;
    decode_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    let claim = decoder.fixed_bytes::<32>()?;
    reject_zero(&claim)?;
    decoder.exact_key(3)?;
    let chunk_index = u8::try_from(decoder.unsigned()?)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    decoder.exact_key(4)?;
    let chunk_count = u8::try_from(decoder.unsigned()?)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    if chunk_count == 0
        || usize::from(chunk_count) > limits.max_chunks
        || usize::from(chunk_count) > MAX_RECOVERY_CHUNKS_V1
    {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkLimit));
    }
    decoder.exact_key(5)?;
    let complete_payload_len = u32::try_from(decoder.unsigned()?)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    decoder.exact_key(6)?;
    let complete_payload_sha256 = decoder.fixed_bytes::<32>()?;
    reject_zero(&complete_payload_sha256)?;
    decoder.exact_key(7)?;
    let recipient_x25519 = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(8)?;
    let challenge = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(9)?;
    let target_store_commitment = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(10)?;
    let expiry = decoder.unsigned()?;
    decoder.exact_key(11)?;
    let encapsulated_x25519 = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(12)?;
    let ciphertext = decoder
        .byte_string(MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V1)?
        .to_vec();
    decoder.finish()?;

    let header = RecoveryTransferChunkHeaderV1::new(
        offer,
        chunk_index,
        chunk_count,
        complete_payload_len,
        complete_payload_sha256,
    )?;
    if claim != header.claim
        || recipient_x25519 != header.recipient_x25519
        || challenge != header.challenge
        || target_store_commitment != header.target_store_commitment
        || expiry != header.expiry
    {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let chunk = RecoveryTransferChunkV1::new(header, encapsulated_x25519, ciphertext)?;
    let canonical = encode_recovery_transfer_chunk_v1(offer, &chunk)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

/// Encodes one authenticated canonical schema-22 recovery payload.
///
/// # Errors
///
/// Revalidates the complete offer/history/signature relationship and rejects
/// output beyond 1,000,000 bytes.
pub fn encode_recovery_payload_v1(
    offer: &CanonicalRecoveryOfferV1,
    payload: &RecoveryPayloadV1,
) -> Result<CanonicalRecoveryPayloadV1, RecoveryWireError> {
    let validated = RecoveryPayloadV1::from_signed_parts(
        offer,
        payload.selection.clone(),
        payload.successor_identity_history.clone(),
        payload.contact_histories.clone(),
        payload.source_authorizing_device,
        payload.items.clone(),
        payload.source_device_signature,
    )?;
    if payload.claim != validated.claim {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let encoded_len = payload_encoded_len(
        &validated.selection,
        &validated.successor_identity_history,
        &validated.contact_histories,
        &validated.items,
    )?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(encoded_len));
    encode_map_len(9, &mut bytes);
    encode_key_value_unsigned(0, u64::from(RECOVERY_PAYLOAD_SCHEMA_ID_V1), &mut bytes);
    encode_key_value_unsigned(1, u64::from(RECOVERY_HPKE_PROFILE_ID_V1), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_bytes(&validated.claim, &mut bytes);
    encode_unsigned(3, &mut bytes);
    encode_bytes(validated.selection.as_bytes(), &mut bytes);
    encode_unsigned(4, &mut bytes);
    encode_bytes(validated.successor_identity_history.as_bytes(), &mut bytes);
    encode_unsigned(5, &mut bytes);
    encode_bytes(&validated.source_authorizing_device.to_bytes(), &mut bytes);
    encode_unsigned(6, &mut bytes);
    encode_contact_histories_array(&validated.contact_histories, &mut bytes);
    encode_unsigned(7, &mut bytes);
    encode_payload_items_array(&validated.items, &mut bytes);
    encode_unsigned(8, &mut bytes);
    encode_bytes(&validated.source_device_signature, &mut bytes);
    debug_assert_eq!(bytes.len(), encoded_len);
    ensure_encoded_bound(&bytes, MAX_RECOVERY_PAYLOAD_BYTES_V1)?;
    Ok(CanonicalRecoveryPayloadV1 {
        payload: validated,
        bytes,
    })
}

/// Strictly decodes and authenticates one canonical schema-22 recovery payload.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, forked, incorrectly selected,
/// duplicated, unauthenticated, or offer-mismatched input.
#[allow(clippy::too_many_lines)]
pub fn decode_canonical_recovery_payload_v1(
    bytes: &[u8],
    offer: &CanonicalRecoveryOfferV1,
    limits: DecodeLimits,
) -> Result<CanonicalRecoveryPayloadV1, RecoveryWireError> {
    prepare_decode(bytes, limits, MAX_RECOVERY_PAYLOAD_BYTES_V1, 9)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 9)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_PAYLOAD_SCHEMA_ID_V1)?;
    decoder.exact_key(1)?;
    decode_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    let encoded_claim = decoder.fixed_bytes::<32>()?;
    reject_zero(&encoded_claim)?;
    decoder.exact_key(3)?;
    let selection_bytes = decoder.byte_string(MAX_RECOVERY_SELECTION_BYTES_V1)?;
    if selection_bytes.is_empty() {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
    }
    let selection = decode_canonical_recovery_selection_v1(selection_bytes, limits)?;
    decoder.exact_key(4)?;
    let successor_history_bytes = decoder.byte_string(MAX_IDENTITY_HISTORY_BYTES_V1)?;
    if successor_history_bytes.is_empty() {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
    }
    let successor_identity_history = decode_canonical_identity_history_v1(
        successor_history_bytes,
        identity_limits(limits, MAX_IDENTITY_HISTORY_BYTES_V1)?,
    )
    .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    decoder.exact_key(5)?;
    let authorizing_device_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&authorizing_device_bytes)?;
    let source_authorizing_device = DeviceId::from_bytes(authorizing_device_bytes);
    decoder.exact_key(6)?;
    let contact_count = decoder.array_len(2)?;
    if contact_count > MAX_RECOVERY_CONTACT_HISTORIES_V1 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::ContactHistoryLimit,
        ));
    }
    let recovering_root = successor_identity_history
        .current_manifest()
        .identity_root()
        .to_bytes();
    let mut contact_histories = Vec::with_capacity(contact_count);
    let mut previous_root: Option<[u8; 32]> = None;
    for _ in 0..contact_count {
        let history_bytes = decoder.byte_string(MAX_IDENTITY_HISTORY_BYTES_V1)?;
        if history_bytes.is_empty() {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
        }
        let history = decode_canonical_identity_history_v1(
            history_bytes,
            identity_limits(limits, MAX_IDENTITY_HISTORY_BYTES_V1)?,
        )
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
        let root = history.current_manifest().identity_root().to_bytes();
        if root == recovering_root {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::HistoryMismatch,
            ));
        }
        if previous_root.is_some_and(|previous| root <= previous) {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical));
        }
        previous_root = Some(root);
        contact_histories.push(history);
    }
    decoder.exact_key(7)?;
    let item_count = decoder.array_len(2)?;
    if item_count == 0
        || item_count > limits.max_payload_items
        || item_count > MAX_RECOVERY_PAYLOAD_ITEMS_V1
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::PayloadItemLimit,
        ));
    }
    let mut items = Vec::with_capacity(item_count);
    for _ in 0..item_count {
        items.push(decode_payload_item(&mut decoder, 3)?);
    }
    decoder.exact_key(8)?;
    let source_device_signature = decoder.fixed_bytes::<64>()?;
    decoder.finish()?;

    let payload = RecoveryPayloadV1::from_signed_parts(
        offer,
        selection,
        successor_identity_history,
        contact_histories,
        source_authorizing_device,
        items,
        source_device_signature,
    )?;
    if payload.claim != encoded_claim {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let canonical = encode_recovery_payload_v1(offer, &payload)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

fn validate_successor_history(
    offer: &CanonicalRecoveryOfferV1,
    history: &CanonicalIdentityHistoryV1,
    source_authorizing_device: DeviceId,
) -> Result<DeviceManifest, RecoveryWireError> {
    reject_zero(&source_authorizing_device.to_bytes())?;
    let (final_transition, prefix) = history
        .transitions()
        .split_last()
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::HistoryMismatch))?;
    let enrolled = match final_transition.action() {
        TransitionAction::Enroll(credential) => credential.as_ref(),
        TransitionAction::Revoke(_) | TransitionAction::SetRecoveryCapable { .. } => {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::HistoryMismatch,
            ));
        }
    };
    if enrolled != &offer.offer.pending_credential
        || final_transition.authorizing_device() != source_authorizing_device
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::HistoryMismatch,
        ));
    }
    let mut source_manifest = history.genesis_manifest().clone();
    for transition in prefix {
        source_manifest = apply_transition(&source_manifest, transition)
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    }
    let expected_generation = source_manifest
        .generation()
        .checked_add(1)
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::HistoryMismatch))?;
    if final_transition.generation() != expected_generation
        || final_transition.predecessor() != source_manifest.manifest_hash()
        || history.current_manifest().generation() != expected_generation
        || history.current_manifest().identity_root() != source_manifest.identity_root()
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::HistoryMismatch,
        ));
    }
    let target = history
        .current_manifest()
        .device(offer.offer.pending_device())
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::HistoryMismatch))?;
    if target.credential() != &offer.offer.pending_credential
        || target.is_revoked()
        || target.is_recovery_capable()
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::HistoryMismatch,
        ));
    }
    Ok(source_manifest)
}

fn canonicalize_contact_histories(
    mut histories: Vec<CanonicalIdentityHistoryV1>,
    recovering_identity: IdentityRoot,
) -> Result<Vec<CanonicalIdentityHistoryV1>, RecoveryWireError> {
    if histories.len() > MAX_RECOVERY_CONTACT_HISTORIES_V1 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::ContactHistoryLimit,
        ));
    }
    histories.sort_by_key(|history| history.current_manifest().identity_root().to_bytes());
    let recovering_root = recovering_identity.to_bytes();
    let mut previous: Option<[u8; 32]> = None;
    for history in &histories {
        let root = history.current_manifest().identity_root().to_bytes();
        if root == recovering_root {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::HistoryMismatch,
            ));
        }
        if previous == Some(root) {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::DuplicateValue,
            ));
        }
        previous = Some(root);
    }
    Ok(histories)
}

struct CanonicalDmTextFieldsV1 {
    event_id: [u8; 32],
    author_identity: IdentityRoot,
    conversation_id: [u8; 32],
}

fn decode_canonical_dm_text_v1(bytes: &[u8]) -> Result<CanonicalDmTextFieldsV1, RecoveryWireError> {
    let limits = DecodeLimits {
        max_object_bytes: MAX_RECOVERY_CANONICAL_DM_BYTES_V1,
        max_depth: 1,
        max_cbor_items: DM_TEXT_CBOR_ITEMS_V1,
        max_conversations: 1,
        max_payload_items: 1,
        max_chunks: 1,
    };
    prepare_decode(bytes, limits, MAX_RECOVERY_CANONICAL_DM_BYTES_V1, 9)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 9)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, DM_TEXT_SCHEMA_ID_V1)?;
    decoder.exact_key(1)?;
    if decoder.unsigned()? != u64::from(OLM_ENDPOINT_PROFILE_ID_V1) {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::UnsupportedProfile,
        ));
    }
    decoder.exact_key(2)?;
    let event_id = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(3)?;
    let author_identity = IdentityRoot::from_bytes(decoder.fixed_bytes::<32>()?)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    decoder.exact_key(4)?;
    let _author_device = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(5)?;
    let conversation_id = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(6)?;
    if decoder.unsigned()? == 0 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ZeroValue));
    }
    decoder.exact_key(7)?;
    let _body = decoder.text_string(MAX_DM_TEXT_BODY_BYTES_V1)?;
    decoder.exact_key(8)?;
    let _signature = decoder.fixed_bytes::<64>()?;
    decoder.finish()?;
    Ok(CanonicalDmTextFieldsV1 {
        event_id,
        author_identity,
        conversation_id,
    })
}

fn validate_payload_items(
    selection: &RecoverySelectionV1,
    recovering_identity: IdentityRoot,
    contact_histories: &[CanonicalIdentityHistoryV1],
    items: &[RecoveryPayloadItemV1],
) -> Result<(), RecoveryWireError> {
    if items.is_empty() || items.len() > MAX_RECOVERY_PAYLOAD_ITEMS_V1 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::PayloadItemLimit,
        ));
    }
    let mut targets = BTreeSet::new();
    let mut events = BTreeSet::new();
    let recovering_root = recovering_identity.to_bytes();
    let contact_roots = contact_histories
        .iter()
        .map(|history| history.current_manifest().identity_root().to_bytes())
        .collect::<BTreeSet<_>>();
    for item in items {
        let (conversation, timestamp) = item.conversation_and_bucket();
        if !selection.includes(&conversation, timestamp) {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::SelectionMismatch,
            ));
        }
        let author_root = item.author_identity().to_bytes();
        let authored_by_recovering_identity = author_root == recovering_root;
        if !authored_by_recovering_identity && !contact_roots.contains(&author_root) {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::HistoryMismatch,
            ));
        }
        if item.owned_deletion_capability().is_some() != authored_by_recovering_identity {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::HistoryMismatch,
            ));
        }
        if !targets.insert(item.target_handle()) {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::DuplicateValue,
            ));
        }
        match item {
            RecoveryPayloadItemV1::Live(live) => {
                if !events.insert(live.event_id) {
                    return Err(RecoveryWireError::new(
                        RecoveryWireErrorCode::DuplicateValue,
                    ));
                }
            }
            RecoveryPayloadItemV1::Tombstone(tombstone) => {
                if !events.insert(tombstone.target_event_id)
                    || !events.insert(tombstone.delete_event_id)
                {
                    return Err(RecoveryWireError::new(
                        RecoveryWireErrorCode::DuplicateValue,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn payload_encoded_len(
    selection: &CanonicalRecoverySelectionV1,
    successor_identity_history: &CanonicalIdentityHistoryV1,
    contact_histories: &[CanonicalIdentityHistoryV1],
    items: &[RecoveryPayloadItemV1],
) -> Result<usize, RecoveryWireError> {
    let mut total = encoded_head_len_usize(9); // root map
    checked_add_len(&mut total, 9)?; // single-octet integer keys 0 through 8
    checked_add_len(&mut total, 1)?; // schema 22
    checked_add_len(&mut total, 1)?; // profile 5
    checked_add_len(&mut total, encoded_byte_string_len(32)?)?; // claim
    checked_add_len(
        &mut total,
        encoded_byte_string_len(selection.as_bytes().len())?,
    )?;
    checked_add_len(
        &mut total,
        encoded_byte_string_len(successor_identity_history.as_bytes().len())?,
    )?;
    checked_add_len(&mut total, encoded_byte_string_len(32)?)?; // authorizing device
    checked_add_len(
        &mut total,
        encoded_contact_histories_array_len(contact_histories)?,
    )?;
    checked_add_len(&mut total, encoded_payload_items_array_len(items)?)?;
    checked_add_len(&mut total, encoded_byte_string_len(64)?)?; // source signature
    if total > MAX_RECOVERY_PAYLOAD_BYTES_V1 {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::ObjectLimit))
    } else {
        Ok(total)
    }
}

fn encoded_contact_histories_array_len(
    histories: &[CanonicalIdentityHistoryV1],
) -> Result<usize, RecoveryWireError> {
    let mut total = encoded_head_len_usize(histories.len());
    for history in histories {
        checked_add_len(
            &mut total,
            encoded_byte_string_len(history.as_bytes().len())?,
        )?;
    }
    Ok(total)
}

fn encoded_payload_items_array_len(
    items: &[RecoveryPayloadItemV1],
) -> Result<usize, RecoveryWireError> {
    let mut total = encoded_head_len_usize(items.len());
    for item in items {
        checked_add_len(&mut total, encoded_payload_item_len(item)?)?;
    }
    Ok(total)
}

fn encoded_payload_item_len(item: &RecoveryPayloadItemV1) -> Result<usize, RecoveryWireError> {
    let (entries, timestamp, byte_lengths): (usize, u64, &[usize]) = match item {
        RecoveryPayloadItemV1::Live(item) => {
            let capability_len = item.owned_deletion_capability().map_or(0, |_| 32);
            (
                7,
                item.timestamp_bucket,
                &[32, 32, 32, item.canonical_dm_bytes.len(), capability_len],
            )
        }
        RecoveryPayloadItemV1::Tombstone(item) => {
            let capability_len = item.owned_deletion_capability().map_or(0, |_| 32);
            (
                9,
                item.timestamp_bucket,
                &[32, 32, 32, 32, 32, 32, capability_len],
            )
        }
    };
    let mut total = encoded_head_len_usize(entries);
    checked_add_len(&mut total, entries)?; // single-octet keys
    checked_add_len(&mut total, 1)?; // item kind
    checked_add_len(&mut total, encoded_head_len_u64(timestamp))?;
    for byte_length in byte_lengths {
        checked_add_len(&mut total, encoded_byte_string_len(*byte_length)?)?;
    }
    Ok(total)
}

fn encoded_byte_string_len(length: usize) -> Result<usize, RecoveryWireError> {
    encoded_head_len_usize(length)
        .checked_add(length)
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))
}

const fn encoded_head_len_usize(value: usize) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

const fn encoded_head_len_u64(value: u64) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn checked_add_len(total: &mut usize, value: usize) -> Result<(), RecoveryWireError> {
    *total = total
        .checked_add(value)
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    Ok(())
}

fn payload_authorization_statement_unchecked(
    claim: [u8; 32],
    selection: &CanonicalRecoverySelectionV1,
    successor_identity_history: &CanonicalIdentityHistoryV1,
    contact_histories: &[CanonicalIdentityHistoryV1],
    source_authorizing_device: DeviceId,
    items: &[RecoveryPayloadItemV1],
) -> Result<Vec<u8>, RecoveryWireError> {
    let mut contact_array = Vec::new();
    encode_contact_histories_array(contact_histories, &mut contact_array);
    let items_array = encode_protected_payload_items_array(items)?;
    let mut output = Vec::with_capacity(PAYLOAD_AUTH_DOMAIN.len() + 2 + 2 + 32 * 5);
    output.extend_from_slice(PAYLOAD_AUTH_DOMAIN);
    output.extend_from_slice(&RECOVERY_PAYLOAD_SCHEMA_ID_V1.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V1.to_be_bytes());
    output.extend_from_slice(&claim);
    output.extend_from_slice(&Sha256::digest(selection.as_bytes()));
    output.extend_from_slice(&Sha256::digest(successor_identity_history.as_bytes()));
    output.extend_from_slice(&Sha256::digest(&contact_array));
    output.extend_from_slice(&source_authorizing_device.to_bytes());
    output.extend_from_slice(&Sha256::digest(&items_array));
    Ok(output)
}

fn append_chunk_binding(output: &mut Vec<u8>, header: &RecoveryTransferChunkHeaderV1) {
    output.extend_from_slice(&header.claim);
    output.extend_from_slice(&u32::from(header.chunk_index).to_be_bytes());
    output.extend_from_slice(&u32::from(header.chunk_count).to_be_bytes());
    output.extend_from_slice(&header.complete_payload_len.to_be_bytes());
    output.extend_from_slice(&header.complete_payload_sha256);
    output.extend_from_slice(&header.recipient_x25519);
    output.extend_from_slice(&header.challenge);
    output.extend_from_slice(&header.target_store_commitment);
    output.extend_from_slice(&header.expiry.to_be_bytes());
}

fn encode_contact_histories_array(
    contact_histories: &[CanonicalIdentityHistoryV1],
    output: &mut Vec<u8>,
) {
    encode_array_len(contact_histories.len(), output);
    for history in contact_histories {
        encode_bytes(history.as_bytes(), output);
    }
}

fn encode_payload_items_array(items: &[RecoveryPayloadItemV1], output: &mut Vec<u8>) {
    encode_array_len(items.len(), output);
    for item in items {
        encode_payload_item(item, output);
    }
}

// Reserve the full authenticated shape before copying any message or
// capability: Zeroizing cannot wipe an allocation relinquished by Vec growth.
fn encode_protected_payload_items_array(
    items: &[RecoveryPayloadItemV1],
) -> Result<Zeroizing<Vec<u8>>, RecoveryWireError> {
    let encoded_len = encoded_payload_items_array_len(items)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(encoded_len));
    encode_payload_items_array(items, &mut bytes);
    debug_assert_eq!(bytes.len(), encoded_len);
    Ok(bytes)
}

fn encode_payload_item(item: &RecoveryPayloadItemV1, output: &mut Vec<u8>) {
    match item {
        RecoveryPayloadItemV1::Live(item) => {
            encode_map_len(7, output);
            encode_key_value_unsigned(0, 1, output);
            encode_unsigned(1, output);
            encode_bytes(&item.target_handle, output);
            encode_key_value_unsigned(2, item.timestamp_bucket, output);
            encode_unsigned(3, output);
            encode_bytes(&item.conversation_id, output);
            encode_unsigned(4, output);
            encode_bytes(&item.event_id, output);
            encode_unsigned(5, output);
            encode_bytes(&item.canonical_dm_bytes, output);
            encode_unsigned(6, output);
            encode_optional_capability(item.owned_deletion_capability(), output);
        }
        RecoveryPayloadItemV1::Tombstone(item) => {
            encode_map_len(9, output);
            encode_key_value_unsigned(0, 2, output);
            encode_unsigned(1, output);
            encode_bytes(&item.target_handle, output);
            encode_key_value_unsigned(2, item.timestamp_bucket, output);
            encode_unsigned(3, output);
            encode_bytes(&item.conversation_id, output);
            encode_unsigned(4, output);
            encode_bytes(&item.target_event_id, output);
            encode_unsigned(5, output);
            encode_bytes(&item.author_identity.to_bytes(), output);
            encode_unsigned(6, output);
            encode_bytes(&item.delete_event_id, output);
            encode_unsigned(7, output);
            encode_bytes(&item.deletion_capability_commitment, output);
            encode_unsigned(8, output);
            encode_optional_capability(item.owned_deletion_capability(), output);
        }
    }
}

fn decode_payload_item(
    decoder: &mut Decoder<'_>,
    depth: usize,
) -> Result<RecoveryPayloadItemV1, RecoveryWireError> {
    let entries = decoder.map_len(depth)?;
    decoder.exact_key(0)?;
    let kind = decoder.unsigned()?;
    match (kind, entries) {
        (1, 7) => {
            decoder.exact_key(1)?;
            let target_handle = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(2)?;
            let timestamp_bucket = decoder.unsigned()?;
            decoder.exact_key(3)?;
            let conversation_id = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(4)?;
            let event_id = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(5)?;
            let canonical_dm_bytes = Zeroizing::new(
                decoder
                    .byte_string(MAX_RECOVERY_CANONICAL_DM_BYTES_V1)?
                    .to_vec(),
            );
            decoder.exact_key(6)?;
            let owned_deletion_capability = decode_optional_capability(decoder)?;
            RecoveryLiveItemV1::from_protected_parts(
                target_handle,
                timestamp_bucket,
                conversation_id,
                event_id,
                canonical_dm_bytes,
                owned_deletion_capability,
            )
            .map(RecoveryPayloadItemV1::Live)
        }
        (2, 9) => {
            decoder.exact_key(1)?;
            let target_handle = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(2)?;
            let timestamp_bucket = decoder.unsigned()?;
            decoder.exact_key(3)?;
            let conversation_id = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(4)?;
            let target_event_id = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(5)?;
            let author_identity_bytes = decoder.fixed_bytes::<32>()?;
            reject_zero(&author_identity_bytes)?;
            let author_identity = IdentityRoot::from_bytes(author_identity_bytes)
                .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
            decoder.exact_key(6)?;
            let delete_event_id = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(7)?;
            let deletion_capability_commitment = decoder.fixed_bytes::<32>()?;
            decoder.exact_key(8)?;
            let owned_deletion_capability = decode_optional_capability(decoder)?;
            RecoveryTombstoneItemV1::from_protected_parts(
                target_handle,
                timestamp_bucket,
                conversation_id,
                target_event_id,
                author_identity,
                delete_event_id,
                deletion_capability_commitment,
                owned_deletion_capability,
            )
            .map(RecoveryPayloadItemV1::Tombstone)
        }
        _ => Err(RecoveryWireError::new(RecoveryWireErrorCode::InvalidMap)),
    }
}

fn validate_optional_capability(capability: Option<&[u8; 32]>) -> Result<(), RecoveryWireError> {
    if capability.is_some_and(|value| *value == [0; 32]) {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::ZeroValue))
    } else {
        Ok(())
    }
}

fn encode_optional_capability(capability: Option<&[u8; 32]>, output: &mut Vec<u8>) {
    match capability {
        Some(value) => encode_bytes(value, output),
        None => encode_bytes(&[], output),
    }
}

fn decode_optional_capability(
    decoder: &mut Decoder<'_>,
) -> Result<Zeroizing<Option<[u8; 32]>>, RecoveryWireError> {
    let encoded = decoder.byte_string(32)?;
    match encoded.len() {
        0 => Ok(Zeroizing::new(None)),
        32 => {
            let value =
                Zeroizing::new(Some(encoded.try_into().map_err(|_| {
                    RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit)
                })?));
            validate_optional_capability(value.as_ref())?;
            Ok(value)
        }
        _ => Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit)),
    }
}

fn identity_limits(
    limits: DecodeLimits,
    schema_max: usize,
) -> Result<IdentityDecodeLimits, RecoveryWireError> {
    IdentityDecodeLimits::new(
        limits.max_object_bytes.min(schema_max),
        EMBEDDED_IDENTITY_MAX_DEPTH,
        limits.max_cbor_items.min(EMBEDDED_IDENTITY_MAX_ITEMS),
        255,
    )
    .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::InvalidLimits))
}

fn reject_zero<const N: usize>(bytes: &[u8; N]) -> Result<(), RecoveryWireError> {
    if bytes.iter().all(|byte| *byte == 0) {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::ZeroValue))
    } else {
        Ok(())
    }
}

fn prepare_decode(
    bytes: &[u8],
    limits: DecodeLimits,
    schema_max: usize,
    expected_entries: usize,
) -> Result<(), RecoveryWireError> {
    ensure_input_bound(bytes, limits, schema_max)?;
    let mut structural = Decoder::new(bytes, limits);
    structural.skip_item(1)?;
    structural.finish()?;
    let mut header = Decoder::new(bytes, limits);
    let entries = header.map_len(1)?;
    if entries != expected_entries {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::InvalidMap));
    }
    Ok(())
}

fn require_map(
    decoder: &mut Decoder<'_>,
    depth: usize,
    expected_entries: usize,
) -> Result<(), RecoveryWireError> {
    if decoder.map_len(depth)? == expected_entries {
        Ok(())
    } else {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::InvalidMap))
    }
}

fn decode_schema(decoder: &mut Decoder<'_>, expected: u16) -> Result<(), RecoveryWireError> {
    if decoder.unsigned()? == u64::from(expected) {
        Ok(())
    } else {
        Err(RecoveryWireError::new(
            RecoveryWireErrorCode::UnsupportedSchema,
        ))
    }
}

fn decode_profile(decoder: &mut Decoder<'_>) -> Result<(), RecoveryWireError> {
    if decoder.unsigned()? == u64::from(RECOVERY_HPKE_PROFILE_ID_V1) {
        Ok(())
    } else {
        Err(RecoveryWireError::new(
            RecoveryWireErrorCode::UnsupportedProfile,
        ))
    }
}

fn ensure_input_bound(
    bytes: &[u8],
    limits: DecodeLimits,
    schema_max: usize,
) -> Result<(), RecoveryWireError> {
    if bytes.is_empty() || bytes.len() > limits.max_object_bytes || bytes.len() > schema_max {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::ObjectLimit))
    } else {
        Ok(())
    }
}

fn ensure_encoded_bound(bytes: &[u8], schema_max: usize) -> Result<(), RecoveryWireError> {
    if bytes.is_empty() || bytes.len() > schema_max {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::ObjectLimit))
    } else {
        Ok(())
    }
}

fn require_exact_bytes(canonical: &[u8], supplied: &[u8]) -> Result<(), RecoveryWireError> {
    if canonical == supplied {
        Ok(())
    } else {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical))
    }
}

fn encode_key_value_unsigned(key: u64, value: u64, output: &mut Vec<u8>) {
    encode_unsigned(key, output);
    encode_unsigned(value, output);
}

fn encode_map_len(entries: usize, output: &mut Vec<u8>) {
    encode_head(5, entries as u64, output);
}

fn encode_array_len(entries: usize, output: &mut Vec<u8>) {
    encode_head(4, entries as u64, output);
}

fn encode_unsigned(value: u64, output: &mut Vec<u8>) {
    encode_head(0, value, output);
}

fn encode_bytes(value: &[u8], output: &mut Vec<u8>) {
    encode_head(2, value.len() as u64, output);
    output.extend_from_slice(value);
}

fn encode_head(major: u8, value: u64, output: &mut Vec<u8>) {
    let prefix = major << 5;
    let bytes = value.to_be_bytes();
    match value {
        0..=23 => output.push(prefix | bytes[7]),
        24..=0xff => {
            output.push(prefix | 0x18);
            output.push(bytes[7]);
        }
        0x100..=0xffff => {
            output.push(prefix | 0x19);
            output.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            output.push(prefix | 0x1a);
            output.extend_from_slice(&bytes[4..]);
        }
        _ => {
            output.push(prefix | 0x1b);
            output.extend_from_slice(&bytes);
        }
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
    limits: DecodeLimits,
    items: usize,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8], limits: DecodeLimits) -> Self {
        Self {
            bytes,
            position: 0,
            limits,
            items: 0,
        }
    }

    fn map_len(&mut self, depth: usize) -> Result<usize, RecoveryWireError> {
        self.collection_len(5, depth)
    }

    fn array_len(&mut self, depth: usize) -> Result<usize, RecoveryWireError> {
        self.collection_len(4, depth)
    }

    fn collection_len(&mut self, major: u8, depth: usize) -> Result<usize, RecoveryWireError> {
        if depth > self.limits.max_depth || depth > HARD_MAX_DEPTH {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::DepthLimit));
        }
        usize::try_from(self.value_for_major(major)?)
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))
    }

    fn skip_item(&mut self, depth: usize) -> Result<(), RecoveryWireError> {
        let major = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::Truncated))?
            >> 5;
        match major {
            0 => {
                let _value = self.unsigned()?;
            }
            major @ (2 | 3) => {
                let length = usize::try_from(self.value_for_major(major)?)
                    .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
                if length > self.limits.max_object_bytes {
                    return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
                }
                let _value = self.take_slice(length)?;
            }
            4 => {
                let count = self.array_len(depth)?;
                if count > self.limits.max_cbor_items {
                    return Err(RecoveryWireError::new(RecoveryWireErrorCode::ItemLimit));
                }
                for _ in 0..count {
                    self.skip_item(depth + 1)?;
                }
            }
            5 => {
                let count = self.map_len(depth)?;
                if count > self.limits.max_cbor_items {
                    return Err(RecoveryWireError::new(RecoveryWireErrorCode::ItemLimit));
                }
                let mut previous = None;
                for _ in 0..count {
                    let key = self.unsigned()?;
                    if previous.is_some_and(|prior| key <= prior) {
                        return Err(RecoveryWireError::new(RecoveryWireErrorCode::UnexpectedKey));
                    }
                    previous = Some(key);
                    self.skip_item(depth + 1)?;
                }
            }
            _ => {
                return Err(RecoveryWireError::new(
                    RecoveryWireErrorCode::UnexpectedType,
                ));
            }
        }
        Ok(())
    }

    fn exact_key(&mut self, expected: u64) -> Result<(), RecoveryWireError> {
        if self.unsigned()? == expected {
            Ok(())
        } else {
            Err(RecoveryWireError::new(RecoveryWireErrorCode::UnexpectedKey))
        }
    }

    fn unsigned(&mut self) -> Result<u64, RecoveryWireError> {
        self.value_for_major(0)
    }

    fn fixed_bytes<const N: usize>(&mut self) -> Result<[u8; N], RecoveryWireError> {
        self.byte_string(N)?
            .try_into()
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit))
    }

    fn byte_string(&mut self, max_bytes: usize) -> Result<&'a [u8], RecoveryWireError> {
        let length = usize::try_from(self.value_for_major(2)?)
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
        if length > max_bytes {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
        }
        self.take_slice(length)
    }

    fn text_string(&mut self, max_bytes: usize) -> Result<&'a str, RecoveryWireError> {
        let length = usize::try_from(self.value_for_major(3)?)
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
        if length == 0 || length > max_bytes {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
        }
        std::str::from_utf8(self.take_slice(length)?)
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit))
    }

    fn value_for_major(&mut self, expected_major: u8) -> Result<u64, RecoveryWireError> {
        self.consume_item()?;
        let first = self.take_one()?;
        let major = first >> 5;
        let additional = first & 0x1f;
        if major != expected_major {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::UnexpectedType,
            ));
        }
        match additional {
            value @ 0..=23 => Ok(u64::from(value)),
            24 => {
                let value = u64::from(self.take_one()?);
                if value < 24 {
                    Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            25 => {
                let value = u64::from(u16::from_be_bytes(self.take_array()?));
                if value <= 0xff {
                    Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            26 => {
                let value = u64::from(u32::from_be_bytes(self.take_array()?));
                if value <= 0xffff {
                    Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            27 => {
                let value = u64::from_be_bytes(self.take_array()?);
                if value <= 0xffff_ffff {
                    Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            _ => Err(RecoveryWireError::new(RecoveryWireErrorCode::NonCanonical)),
        }
    }

    fn consume_item(&mut self) -> Result<(), RecoveryWireError> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::ItemLimit))?;
        if self.items > self.limits.max_cbor_items || self.items > HARD_MAX_CBOR_ITEMS {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ItemLimit));
        }
        Ok(())
    }

    fn take_one(&mut self) -> Result<u8, RecoveryWireError> {
        let byte = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::Truncated))?;
        self.position += 1;
        Ok(byte)
    }

    fn take_slice(&mut self, length: usize) -> Result<&'a [u8], RecoveryWireError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::Truncated))?;
        self.position = end;
        Ok(value)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], RecoveryWireError> {
        self.take_slice(N)?
            .try_into()
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::Truncated))
    }

    const fn finish(&self) -> Result<(), RecoveryWireError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(RecoveryWireError::new(RecoveryWireErrorCode::TrailingBytes))
        }
    }
}
