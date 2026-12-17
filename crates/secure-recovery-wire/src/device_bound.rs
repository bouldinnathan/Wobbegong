//! Separate schema-27/28 selected-history recovery, requiring schema-26 histories.
//!
//! This module never interprets legacy history as device-bound history. Offer
//! 19, selection 20 and item shapes remain unchanged; their use is not profile
//! negotiation or downgrade consent. These are codecs, not HPKE or persistence.

use super::{
    CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1, DecodeLimits, Decoder,
    HPKE_AEAD_AES_128_GCM, HPKE_DIRECTION_RECOVERY_EXPORT, HPKE_KDF_HKDF_SHA256,
    HPKE_KEM_X25519_HKDF_SHA256, MAX_RECOVERY_SELECTION_BYTES_V1, RecoveryPayloadItemV1,
    RecoverySelectionV1, RecoveryWireError, RecoveryWireErrorCode, checked_add_len,
    decode_canonical_recovery_selection_v1, decode_payload_item, decode_schema, encode_array_len,
    encode_bytes, encode_key_value_unsigned, encode_map_len, encode_payload_items_array,
    encode_protected_payload_items_array, encode_unsigned, encoded_byte_string_len,
    encoded_head_len_usize, encoded_payload_items_array_len, ensure_encoded_bound, prepare_decode,
    recovery_claim_v1, reject_zero, require_exact_bytes, require_map,
};
use core::fmt::Formatter;
use core::{fmt, ops::Range};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceId, IdentityRoot, TransitionAction, apply_device_transition_v3,
    verify_device_authorization,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, DEVICE_BOUND_PROFILE_ID_V1, DeviceBoundDecodeLimits,
    IDENTITY_HISTORY_SCHEMA_ID_V2, MAX_IDENTITY_HISTORY_BYTES_V2,
    decode_canonical_identity_history_v2,
};
use zeroize::Zeroizing;

/// Complete device-bound selected-history plaintext schema.
pub const RECOVERY_PAYLOAD_SCHEMA_ID_V2: u16 = 27;
/// Independently sealed chunk schema, never an alias of schema 21.
pub const RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V2: u16 = 28;
/// Versioned recovery context using RFC 9180 Base X25519/HKDF-SHA-256/AES-128-GCM.
pub const RECOVERY_HPKE_PROFILE_ID_V2: u16 = 7;
/// Complete canonical plaintext payload ceiling.
pub const MAX_RECOVERY_PAYLOAD_BYTES_V2: usize = 1_000_000;
/// Complete canonical chunk ceiling, preserving existing path-inner capacity.
pub const MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2: usize = 65_423;
/// Maximum independently sealed chunks per payload.
pub const MAX_RECOVERY_CHUNKS_V2: usize = 16;
/// One byte less than v1 because schema 28 has a wider canonical integer.
pub const MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V2: usize = 65_159;
/// AES-128-GCM authentication tag bytes.
pub const RECOVERY_CHUNK_AEAD_TAG_BYTES_V2: usize = 16;
/// One plaintext byte plus the authentication tag.
pub const MIN_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V2: usize = 17;
/// Complete ciphertext/tag ceiling per chunk.
pub const MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V2: usize =
    MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V2 + RECOVERY_CHUNK_AEAD_TAG_BYTES_V2;
/// Maximum transferred pairwise contact histories.
pub const MAX_RECOVERY_CONTACT_HISTORIES_V2: usize = 32;
/// Maximum selected live items plus tombstones.
pub const MAX_RECOVERY_PAYLOAD_ITEMS_V2: usize = 96;

const PAYLOAD_AUTH_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-v2.payload-authorization\0";
const HPKE_INFO_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-v2.hpke-info\0";
const HPKE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-v2.hpke-aad\0";

fn decode_profile(decoder: &mut Decoder<'_>) -> Result<(), RecoveryWireError> {
    if decoder.unsigned()? != u64::from(RECOVERY_HPKE_PROFILE_ID_V2) {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::UnsupportedProfile,
        ));
    }
    Ok(())
}

fn identity_limits(
    limits: DecodeLimits,
    schema_max: usize,
) -> Result<DeviceBoundDecodeLimits, RecoveryWireError> {
    DeviceBoundDecodeLimits::new(
        limits
            .max_object_bytes
            .min(schema_max)
            .min(MAX_IDENTITY_HISTORY_BYTES_V2),
        5,
        limits.max_cbor_items.min(16_384),
        255,
    )
    .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::InvalidLimits))
}

/// Offer-bound public fields used to derive one chunk's HPKE context.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryTransferChunkHeaderV2 {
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

impl RecoveryTransferChunkHeaderV2 {
    /// Constructs a header committed to the exact authenticated offer.
    ///
    /// # Errors
    ///
    /// Rejects a reserved digest or any count/index combination other than the
    /// deterministic split returned by [`recovery_chunk_count_v2`] and
    /// [`chunk_range_v2`].
    pub fn new(
        offer: &CanonicalRecoveryOfferV1,
        chunk_index: u8,
        chunk_count: u8,
        complete_payload_len: u32,
        complete_payload_sha256: [u8; 32],
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&complete_payload_sha256)?;
        let expected_count = recovery_chunk_count_v2(complete_payload_len)?;
        if chunk_count != expected_count {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
        }
        let _range = chunk_range_v2(complete_payload_len, chunk_index, chunk_count)?;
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

    /// Complete canonical schema-27 payload length.
    #[must_use]
    pub const fn complete_payload_len(&self) -> u32 {
        self.complete_payload_len
    }

    /// SHA-256 digest of the complete canonical schema-27 payload.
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

impl fmt::Debug for RecoveryTransferChunkHeaderV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryTransferChunkHeaderV2")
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
pub struct RecoveryTransferChunkV2 {
    header: RecoveryTransferChunkHeaderV2,
    encapsulated_x25519: [u8; 32],
    ciphertext: Vec<u8>,
}

impl RecoveryTransferChunkV2 {
    /// Constructs a sealed chunk with exact deterministic split length.
    ///
    /// # Errors
    ///
    /// Rejects a zero encapsulated key or a ciphertext whose length is not the
    /// selected plaintext range plus the AES-128-GCM tag.
    pub fn new(
        header: RecoveryTransferChunkHeaderV2,
        encapsulated_x25519: [u8; 32],
        ciphertext: Vec<u8>,
    ) -> Result<Self, RecoveryWireError> {
        reject_zero(&encapsulated_x25519)?;
        let range = chunk_range_v2(
            header.complete_payload_len,
            header.chunk_index,
            header.chunk_count,
        )?;
        let expected_len = range
            .len()
            .checked_add(RECOVERY_CHUNK_AEAD_TAG_BYTES_V2)
            .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch))?;
        if ciphertext.len() != expected_len
            || !(MIN_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V2..=MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V2)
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
    pub const fn header(&self) -> &RecoveryTransferChunkHeaderV2 {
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

impl fmt::Debug for RecoveryTransferChunkV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryTransferChunkV2")
            .field("header", &self.header)
            .field("encapsulated_x25519", &"[redacted]")
            .field("ciphertext", &"[redacted]")
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// A sealed transfer chunk paired with exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRecoveryTransferChunkV2 {
    chunk: RecoveryTransferChunkV2,
    bytes: Vec<u8>,
}

impl CanonicalRecoveryTransferChunkV2 {
    /// Returns the semantic sealed chunk.
    #[must_use]
    pub const fn chunk(&self) -> &RecoveryTransferChunkV2 {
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

impl fmt::Debug for CanonicalRecoveryTransferChunkV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalRecoveryTransferChunkV2")
            .field("chunk", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// A source-authenticated recovery payload with device-bound histories.
/// Nested event signatures still require endpoint validation against those
/// histories; this codec does not authenticate the contained DM events.
#[derive(Clone, Eq, PartialEq)]
pub struct RecoveryPayloadV2 {
    claim: [u8; 32],
    selection: Option<CanonicalRecoverySelectionV1>,
    successor_identity_history: CanonicalIdentityHistoryV2,
    contact_histories: Vec<CanonicalIdentityHistoryV2>,
    source_authorizing_device: DeviceId,
    items: Vec<RecoveryPayloadItemV1>,
    source_device_signature: [u8; 64],
}

impl RecoveryPayloadV2 {
    /// Constructs and authenticates one complete recovery plaintext.
    ///
    /// The successor history must be exactly the source prefix plus one final
    /// enrollment of the offer credential. Contact histories are authenticated,
    /// unique, exclude the recovering account, and are canonicalized by current
    /// identity root. Every item must be inside the signed selection.
    /// An account-only transfer uses `None` and carries no contacts or items.
    ///
    /// # Errors
    ///
    /// Rejects a mismatched claim, invalid history relationship, unauthorized
    /// signature, duplicate item, out-of-selection item, or excessive payload.
    #[allow(clippy::too_many_arguments)]
    pub fn from_signed_parts(
        offer: &CanonicalRecoveryOfferV1,
        selection: Option<CanonicalRecoverySelectionV1>,
        successor_identity_history: CanonicalIdentityHistoryV2,
        contact_histories: Vec<CanonicalIdentityHistoryV2>,
        source_authorizing_device: DeviceId,
        items: Vec<RecoveryPayloadItemV1>,
        source_device_signature: [u8; 64],
    ) -> Result<Self, RecoveryWireError> {
        let claim = recovery_claim_v1(offer)?;
        if selection
            .as_ref()
            .is_some_and(|selected| selected.selection.offer_claim != claim)
        {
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
                .manifest()
                .identity_root(),
        )?;
        validate_payload_items(
            selection
                .as_ref()
                .map(CanonicalRecoverySelectionV1::selection),
            successor_identity_history
                .current_manifest()
                .manifest()
                .identity_root(),
            &contact_histories,
            &items,
        )?;
        let _encoded_len = payload_encoded_len(
            selection.as_ref(),
            &successor_identity_history,
            &contact_histories,
            &items,
        )?;
        let statement = payload_authorization_statement_unchecked(
            claim,
            selection.as_ref(),
            &successor_identity_history,
            &contact_histories,
            source_authorizing_device,
            &items,
        )?;
        verify_device_authorization(
            source_manifest.manifest(),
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

    /// Exact signed history selection, or `None` for account-only recovery.
    #[must_use]
    pub const fn selection(&self) -> Option<&CanonicalRecoverySelectionV1> {
        self.selection.as_ref()
    }

    /// Exact genesis-to-successor history enrolling the pending device.
    #[must_use]
    pub const fn successor_identity_history(&self) -> &CanonicalIdentityHistoryV2 {
        &self.successor_identity_history
    }

    /// Canonically ordered pairwise contact identity histories.
    #[must_use]
    pub fn contact_histories(&self) -> &[CanonicalIdentityHistoryV2] {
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

impl fmt::Debug for RecoveryPayloadV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryPayloadV2")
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
pub struct CanonicalRecoveryPayloadV2 {
    payload: RecoveryPayloadV2,
    bytes: Zeroizing<Vec<u8>>,
}

impl CanonicalRecoveryPayloadV2 {
    /// Returns the authenticated semantic payload.
    #[must_use]
    pub const fn payload(&self) -> &RecoveryPayloadV2 {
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

impl fmt::Debug for CanonicalRecoveryPayloadV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalRecoveryPayloadV2")
            .field("payload", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Produces the exact source-device signature statement for schema 27.
///
/// # Errors
///
/// Performs the same offer, successor-history, contact-history, selection, and
/// duplicate checks as payload construction before returning signable bytes.
pub fn recovery_payload_authorization_statement_v2(
    offer: &CanonicalRecoveryOfferV1,
    selection: Option<&CanonicalRecoverySelectionV1>,
    successor_identity_history: &CanonicalIdentityHistoryV2,
    contact_histories: &[CanonicalIdentityHistoryV2],
    source_authorizing_device: DeviceId,
    items: &[RecoveryPayloadItemV1],
) -> Result<Vec<u8>, RecoveryWireError> {
    let claim = recovery_claim_v1(offer)?;
    if selection.is_some_and(|selected| selected.selection.offer_claim != claim) {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let _source_manifest =
        validate_successor_history(offer, successor_identity_history, source_authorizing_device)?;
    if contact_histories.len() > MAX_RECOVERY_CONTACT_HISTORIES_V2 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::ContactHistoryLimit,
        ));
    }
    let contact_histories = canonicalize_contact_histories(
        contact_histories.to_vec(),
        successor_identity_history
            .current_manifest()
            .manifest()
            .identity_root(),
    )?;
    validate_payload_items(
        selection.map(CanonicalRecoverySelectionV1::selection),
        successor_identity_history
            .current_manifest()
            .manifest()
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
pub fn recovery_hpke_info_v2(header: &RecoveryTransferChunkHeaderV2) -> Vec<u8> {
    let mut output = Vec::with_capacity(256);
    output.extend_from_slice(HPKE_INFO_DOMAIN);
    output.extend_from_slice(&RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_PAYLOAD_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V2.to_be_bytes());
    output.extend_from_slice(&IDENTITY_HISTORY_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&DEVICE_BOUND_PROFILE_ID_V1.to_be_bytes());
    output.extend_from_slice(&HPKE_KEM_X25519_HKDF_SHA256.to_be_bytes());
    output.extend_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    output.extend_from_slice(&HPKE_AEAD_AES_128_GCM.to_be_bytes());
    output.push(HPKE_DIRECTION_RECOVERY_EXPORT);
    append_chunk_binding(&mut output, header);
    output
}

/// Returns the exact RFC 9180 HPKE associated-data projection for one chunk.
#[must_use]
pub fn recovery_hpke_aad_v2(header: &RecoveryTransferChunkHeaderV2) -> Vec<u8> {
    let mut output = Vec::with_capacity(240);
    output.extend_from_slice(HPKE_AAD_DOMAIN);
    output.extend_from_slice(&RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_PAYLOAD_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V2.to_be_bytes());
    output.extend_from_slice(&IDENTITY_HISTORY_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&DEVICE_BOUND_PROFILE_ID_V1.to_be_bytes());
    append_chunk_binding(&mut output, header);
    output
}

/// Returns the deterministic chunk count for one complete payload length.
///
/// # Errors
///
/// Rejects zero or more than 1,000,000 complete bytes.
pub fn recovery_chunk_count_v2(complete_payload_len: u32) -> Result<u8, RecoveryWireError> {
    let length = usize::try_from(complete_payload_len)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    if length == 0 || length > MAX_RECOVERY_PAYLOAD_BYTES_V2 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ObjectLimit));
    }
    let count = length.div_ceil(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V2);
    if count == 0 || count > MAX_RECOVERY_CHUNKS_V2 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkLimit));
    }
    u8::try_from(count).map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::ChunkLimit))
}

/// Returns the deterministic plaintext range for one zero-based chunk.
///
/// # Errors
///
/// Rejects noncanonical counts, out-of-range indexes, and invalid lengths.
pub fn chunk_range_v2(
    complete_payload_len: u32,
    chunk_index: u8,
    chunk_count: u8,
) -> Result<Range<usize>, RecoveryWireError> {
    let expected = recovery_chunk_count_v2(complete_payload_len)?;
    if chunk_count != expected || usize::from(chunk_count) > MAX_RECOVERY_CHUNKS_V2 {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
    }
    if chunk_index >= chunk_count {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
    }
    let length = usize::try_from(complete_payload_len)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IntegerRange))?;
    let start = usize::from(chunk_index)
        .checked_mul(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V2)
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch))?;
    let end = start
        .checked_add(MAX_RECOVERY_CHUNK_PLAINTEXT_BYTES_V2)
        .map_or(length, |candidate| candidate.min(length));
    if start >= end {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ChunkMismatch));
    }
    Ok(start..end)
}

/// Encodes one offer-bound canonical schema-28 transfer chunk.
///
/// # Errors
///
/// Revalidates every repeated offer field and the deterministic ciphertext
/// length before enforcing the complete 65,423-byte ceiling.
pub fn encode_recovery_transfer_chunk_v2(
    offer: &CanonicalRecoveryOfferV1,
    chunk: &RecoveryTransferChunkV2,
) -> Result<CanonicalRecoveryTransferChunkV2, RecoveryWireError> {
    let expected_header = RecoveryTransferChunkHeaderV2::new(
        offer,
        chunk.header.chunk_index,
        chunk.header.chunk_count,
        chunk.header.complete_payload_len,
        chunk.header.complete_payload_sha256,
    )?;
    if expected_header != chunk.header {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::ClaimMismatch));
    }
    let validated = RecoveryTransferChunkV2::new(
        expected_header,
        chunk.encapsulated_x25519,
        chunk.ciphertext.clone(),
    )?;
    let header = &validated.header;
    let mut bytes = Vec::with_capacity(MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2);
    encode_map_len(13, &mut bytes);
    encode_key_value_unsigned(
        0,
        u64::from(RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V2),
        &mut bytes,
    );
    encode_key_value_unsigned(1, u64::from(RECOVERY_HPKE_PROFILE_ID_V2), &mut bytes);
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
    ensure_encoded_bound(&bytes, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2)?;
    Ok(CanonicalRecoveryTransferChunkV2 {
        chunk: validated,
        bytes,
    })
}

/// Strictly decodes one canonical offer-bound schema-28 transfer chunk.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, inconsistently split, or
/// offer-mismatched input before returning ciphertext.
pub fn decode_canonical_recovery_transfer_chunk_v2(
    bytes: &[u8],
    offer: &CanonicalRecoveryOfferV1,
    limits: DecodeLimits,
) -> Result<CanonicalRecoveryTransferChunkV2, RecoveryWireError> {
    prepare_decode(bytes, limits, MAX_RECOVERY_TRANSFER_CHUNK_BYTES_V2, 13)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 13)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_TRANSFER_CHUNK_SCHEMA_ID_V2)?;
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
        || usize::from(chunk_count) > MAX_RECOVERY_CHUNKS_V2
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
        .byte_string(MAX_RECOVERY_CHUNK_CIPHERTEXT_BYTES_V2)?
        .to_vec();
    decoder.finish()?;

    let header = RecoveryTransferChunkHeaderV2::new(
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
    let chunk = RecoveryTransferChunkV2::new(header, encapsulated_x25519, ciphertext)?;
    let canonical = encode_recovery_transfer_chunk_v2(offer, &chunk)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

/// Encodes one authenticated canonical schema-27 recovery payload.
///
/// # Errors
///
/// Revalidates the complete offer/history/signature relationship and rejects
/// output beyond 1,000,000 bytes.
pub fn encode_recovery_payload_v2(
    offer: &CanonicalRecoveryOfferV1,
    payload: &RecoveryPayloadV2,
) -> Result<CanonicalRecoveryPayloadV2, RecoveryWireError> {
    let validated = RecoveryPayloadV2::from_signed_parts(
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
        validated.selection(),
        &validated.successor_identity_history,
        &validated.contact_histories,
        &validated.items,
    )?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(encoded_len));
    encode_map_len(9, &mut bytes);
    encode_key_value_unsigned(0, u64::from(RECOVERY_PAYLOAD_SCHEMA_ID_V2), &mut bytes);
    encode_key_value_unsigned(1, u64::from(RECOVERY_HPKE_PROFILE_ID_V2), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_bytes(&validated.claim, &mut bytes);
    encode_unsigned(3, &mut bytes);
    encode_bytes(selection_bytes(validated.selection()), &mut bytes);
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
    ensure_encoded_bound(&bytes, MAX_RECOVERY_PAYLOAD_BYTES_V2)?;
    Ok(CanonicalRecoveryPayloadV2 {
        payload: validated,
        bytes,
    })
}

/// Strictly decodes and authenticates one canonical schema-27 recovery payload.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, forked, incorrectly selected,
/// duplicated, unauthenticated, or offer-mismatched input.
#[allow(clippy::too_many_lines)]
pub fn decode_canonical_recovery_payload_v2(
    bytes: &[u8],
    offer: &CanonicalRecoveryOfferV1,
    limits: DecodeLimits,
) -> Result<CanonicalRecoveryPayloadV2, RecoveryWireError> {
    prepare_decode(bytes, limits, MAX_RECOVERY_PAYLOAD_BYTES_V2, 9)?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, 9)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_PAYLOAD_SCHEMA_ID_V2)?;
    decoder.exact_key(1)?;
    decode_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    let encoded_claim = decoder.fixed_bytes::<32>()?;
    reject_zero(&encoded_claim)?;
    decoder.exact_key(3)?;
    let selection_bytes = decoder.byte_string(MAX_RECOVERY_SELECTION_BYTES_V1)?;
    let selection = (!selection_bytes.is_empty())
        .then(|| decode_canonical_recovery_selection_v1(selection_bytes, limits))
        .transpose()?;
    decoder.exact_key(4)?;
    let successor_history_bytes = decoder.byte_string(MAX_IDENTITY_HISTORY_BYTES_V2)?;
    if successor_history_bytes.is_empty() {
        return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
    }
    let successor_identity_history = decode_canonical_identity_history_v2(
        successor_history_bytes,
        identity_limits(limits, MAX_IDENTITY_HISTORY_BYTES_V2)?,
    )
    .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    decoder.exact_key(5)?;
    let authorizing_device_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&authorizing_device_bytes)?;
    let source_authorizing_device = DeviceId::from_bytes(authorizing_device_bytes);
    decoder.exact_key(6)?;
    let contact_count = decoder.array_len(2)?;
    if contact_count > MAX_RECOVERY_CONTACT_HISTORIES_V2 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::ContactHistoryLimit,
        ));
    }
    let recovering_root = successor_identity_history
        .current_manifest()
        .manifest()
        .identity_root()
        .to_bytes();
    let mut contact_histories = Vec::with_capacity(contact_count);
    let mut previous_root: Option<[u8; 32]> = None;
    for _ in 0..contact_count {
        let history_bytes = decoder.byte_string(MAX_IDENTITY_HISTORY_BYTES_V2)?;
        if history_bytes.is_empty() {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::FieldLimit));
        }
        let history = decode_canonical_identity_history_v2(
            history_bytes,
            identity_limits(limits, MAX_IDENTITY_HISTORY_BYTES_V2)?,
        )
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
        let root = history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes();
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
    if (item_count == 0) != selection.is_none()
        || item_count > limits.max_payload_items
        || item_count > MAX_RECOVERY_PAYLOAD_ITEMS_V2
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

    let payload = RecoveryPayloadV2::from_signed_parts(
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
    let canonical = encode_recovery_payload_v2(offer, &payload)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

fn validate_successor_history(
    offer: &CanonicalRecoveryOfferV1,
    history: &CanonicalIdentityHistoryV2,
    source_authorizing_device: DeviceId,
) -> Result<DeviceBoundManifestV1, RecoveryWireError> {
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
    let mut source_manifest = DeviceBoundManifestV1::from_genesis(history.genesis_manifest())
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    for transition in prefix {
        source_manifest = apply_device_transition_v3(&source_manifest, transition)
            .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    }
    let expected_generation = source_manifest
        .manifest()
        .generation()
        .checked_add(1)
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::HistoryMismatch))?;
    if final_transition.generation() != expected_generation
        || final_transition.predecessor() != source_manifest.manifest().manifest_hash()
        || history.current_manifest().manifest().generation() != expected_generation
        || history.current_manifest().manifest().identity_root()
            != source_manifest.manifest().identity_root()
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::HistoryMismatch,
        ));
    }
    let target = history
        .current_manifest()
        .manifest()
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
    mut histories: Vec<CanonicalIdentityHistoryV2>,
    recovering_identity: IdentityRoot,
) -> Result<Vec<CanonicalIdentityHistoryV2>, RecoveryWireError> {
    if histories.len() > MAX_RECOVERY_CONTACT_HISTORIES_V2 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::ContactHistoryLimit,
        ));
    }
    histories.sort_by_key(|history| {
        history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes()
    });
    let recovering_root = recovering_identity.to_bytes();
    let mut previous: Option<[u8; 32]> = None;
    for history in &histories {
        let root = history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes();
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

fn validate_payload_items(
    selection: Option<&RecoverySelectionV1>,
    recovering_identity: IdentityRoot,
    contact_histories: &[CanonicalIdentityHistoryV2],
    items: &[RecoveryPayloadItemV1],
) -> Result<(), RecoveryWireError> {
    let Some(selection) = selection else {
        return if items.is_empty() && contact_histories.is_empty() {
            Ok(())
        } else {
            Err(RecoveryWireError::new(
                RecoveryWireErrorCode::SelectionMismatch,
            ))
        };
    };
    if items.is_empty() || items.len() > MAX_RECOVERY_PAYLOAD_ITEMS_V2 {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::PayloadItemLimit,
        ));
    }
    let mut targets = BTreeSet::new();
    let mut events = BTreeSet::new();
    let recovering_root = recovering_identity.to_bytes();
    let contact_roots = contact_histories
        .iter()
        .map(|history| {
            history
                .current_manifest()
                .manifest()
                .identity_root()
                .to_bytes()
        })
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

fn selection_bytes(selection: Option<&CanonicalRecoverySelectionV1>) -> &[u8] {
    selection.map_or(&[], CanonicalRecoverySelectionV1::as_bytes)
}

fn payload_encoded_len(
    selection: Option<&CanonicalRecoverySelectionV1>,
    successor_identity_history: &CanonicalIdentityHistoryV2,
    contact_histories: &[CanonicalIdentityHistoryV2],
    items: &[RecoveryPayloadItemV1],
) -> Result<usize, RecoveryWireError> {
    let mut total = encoded_head_len_usize(9); // root map
    checked_add_len(&mut total, 9)?; // single-octet integer keys 0 through 8
    checked_add_len(
        &mut total,
        encoded_head_len_usize(usize::from(RECOVERY_PAYLOAD_SCHEMA_ID_V2)),
    )?; // schema 27
    checked_add_len(
        &mut total,
        encoded_head_len_usize(usize::from(RECOVERY_HPKE_PROFILE_ID_V2)),
    )?; // profile 7
    checked_add_len(&mut total, encoded_byte_string_len(32)?)?; // claim
    checked_add_len(
        &mut total,
        encoded_byte_string_len(selection_bytes(selection).len())?,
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
    if total > MAX_RECOVERY_PAYLOAD_BYTES_V2 {
        Err(RecoveryWireError::new(RecoveryWireErrorCode::ObjectLimit))
    } else {
        Ok(total)
    }
}

fn encoded_contact_histories_array_len(
    histories: &[CanonicalIdentityHistoryV2],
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

fn payload_authorization_statement_unchecked(
    claim: [u8; 32],
    selection: Option<&CanonicalRecoverySelectionV1>,
    successor_identity_history: &CanonicalIdentityHistoryV2,
    contact_histories: &[CanonicalIdentityHistoryV2],
    source_authorizing_device: DeviceId,
    items: &[RecoveryPayloadItemV1],
) -> Result<Vec<u8>, RecoveryWireError> {
    let mut contact_array = Vec::new();
    encode_contact_histories_array(contact_histories, &mut contact_array);
    let items_array = encode_protected_payload_items_array(items)?;
    let mut output = Vec::with_capacity(PAYLOAD_AUTH_DOMAIN.len() + 2 + 2 + 32 * 5);
    output.extend_from_slice(PAYLOAD_AUTH_DOMAIN);
    output.extend_from_slice(&RECOVERY_PAYLOAD_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&RECOVERY_HPKE_PROFILE_ID_V2.to_be_bytes());
    output.extend_from_slice(&IDENTITY_HISTORY_SCHEMA_ID_V2.to_be_bytes());
    output.extend_from_slice(&DEVICE_BOUND_PROFILE_ID_V1.to_be_bytes());
    output.extend_from_slice(&claim);
    output.extend_from_slice(&Sha256::digest(selection_bytes(selection)));
    output.extend_from_slice(&Sha256::digest(successor_identity_history.as_bytes()));
    output.extend_from_slice(&Sha256::digest(&contact_array));
    output.extend_from_slice(&source_authorizing_device.to_bytes());
    output.extend_from_slice(&Sha256::digest(&items_array));
    Ok(output)
}

fn append_chunk_binding(output: &mut Vec<u8>, header: &RecoveryTransferChunkHeaderV2) {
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
    contact_histories: &[CanonicalIdentityHistoryV2],
    output: &mut Vec<u8>,
) {
    encode_array_len(contact_histories.len(), output);
    for history in contact_histories {
        encode_bytes(history.as_bytes(), output);
    }
}
