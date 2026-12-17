//! Bounded schema-10 plaintext decoding for integration evidence only.
//!
//! A canonical event is **not** an authenticated or received message. Callers
//! must still verify its device authorization against retained contact/history
//! state, bind its conversation and session, and commit receive state atomically.
//! No carrier may accept these plaintext bytes. This module has no repository,
//! network, key-unlock, or production-enable operation.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use zeroize::Zeroizing;

use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode};

use crate::{ConversationId, DmTextEventV1, EventId, MAX_TEXT_BODY_BYTES};

/// Registered maximum size of a complete schema-10 DM event, in bytes.
pub const MAX_DM_TEXT_EVENT_BYTES_V1: usize = 8_704;

/// Caller-selected byte ceilings, capped by the registered hard limits.
///
/// The only accepted shape is a flat nine-entry map (depth one, 19 CBOR items).
/// Nested collections are never visited and the decoder allocates no text or
/// collection buffers. Limits apply before parsing or borrowing the text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmTextDecodeLimits {
    max_event_bytes: usize,
    max_body_bytes: usize,
}

impl DmTextDecodeLimits {
    /// Selects smaller positive ceilings without relaxing the v1 hard limits.
    ///
    /// # Errors
    ///
    /// Returns [`DmTextWireErrorCode::InvalidLimits`] for zero or excessive limits.
    pub const fn new(
        max_event_bytes: usize,
        max_body_bytes: usize,
    ) -> Result<Self, DmTextWireError> {
        if max_event_bytes == 0
            || max_event_bytes > MAX_DM_TEXT_EVENT_BYTES_V1
            || max_body_bytes == 0
            || max_body_bytes > MAX_TEXT_BODY_BYTES
        {
            return Err(DmTextWireError::new(DmTextWireErrorCode::InvalidLimits));
        }
        Ok(Self {
            max_event_bytes,
            max_body_bytes,
        })
    }
}

impl Default for DmTextDecodeLimits {
    fn default() -> Self {
        Self {
            max_event_bytes: MAX_DM_TEXT_EVENT_BYTES_V1,
            max_body_bytes: MAX_TEXT_BODY_BYTES,
        }
    }
}

/// Content-free rejection categories; none imply signature verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmTextWireErrorCode {
    /// A caller attempted to disable or enlarge a hard limit.
    InvalidLimits,
    /// The complete input exceeds its byte budget.
    ObjectLimit,
    /// A value is truncated, has an unexpected type, or has the wrong shape.
    MalformedEncoding,
    /// A value uses an indefinite, non-shortest, or otherwise ambiguous encoding.
    NonCanonicalEncoding,
    /// The object is not registered DM schema 10.
    UnsupportedSchema,
    /// The object is not Olm endpoint profile 2.
    UnsupportedProfile,
    /// A field violates the existing event constructor's shape constraints.
    InvalidField,
    /// The text is empty or exceeds its UTF-8 byte budget.
    TextBounds,
    /// The text is not valid UTF-8.
    InvalidUtf8,
    /// Bytes remain after the complete event.
    TrailingBytes,
}

/// A bounded error with no input, plaintext, identifiers, or parser offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmTextWireError {
    code: DmTextWireErrorCode,
}

impl DmTextWireError {
    const fn new(code: DmTextWireErrorCode) -> Self {
        Self { code }
    }

    /// Returns a content-free rejection category.
    #[must_use]
    pub const fn code(self) -> DmTextWireErrorCode {
        self.code
    }
}

impl Display for DmTextWireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "DM wire rejected: {:?}", self.code)
    }
}

impl Error for DmTextWireError {}

/// Borrowed, shape-validated canonical bytes, **not** verified authorship.
///
/// The backing plaintext remains owned by the caller. The caller must protect
/// and erase that buffer according to its endpoint lifecycle. This view does
/// not make zeroization or durability claims. Incidental diagnostics reveal no
/// body, signature, identifiers, or raw wire bytes.
pub struct CanonicalDmTextV1<'a> {
    bytes: &'a [u8],
    event_id: EventId,
    author_identity: IdentityRoot,
    author_device: DeviceId,
    conversation_id: ConversationId,
    author_manifest_generation: u64,
    body: &'a str,
    authorization_signature: [u8; 64],
}

impl<'a> CanonicalDmTextV1<'a> {
    /// Returns the exact borrowed canonical plaintext. Never pass it to a carrier.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns borrowed, unauthenticated UTF-8 text without allocating a copy.
    #[must_use]
    pub const fn body(&self) -> &'a str {
        self.body
    }

    /// Returns the declared logical event identifier.
    #[must_use]
    pub const fn event_id(&self) -> EventId {
        self.event_id
    }

    /// Returns the declared conversation identifier.
    #[must_use]
    pub const fn conversation_id(&self) -> ConversationId {
        self.conversation_id
    }

    /// Returns the declared author, not an authenticated contact.
    #[must_use]
    pub const fn author_identity(&self) -> IdentityRoot {
        self.author_identity
    }

    /// Returns the declared device, not an authorized device binding.
    #[must_use]
    pub const fn author_device(&self) -> DeviceId {
        self.author_device
    }

    /// Returns the declared nonzero manifest generation.
    #[must_use]
    pub const fn author_manifest_generation(&self) -> u64 {
        self.author_manifest_generation
    }

    /// Returns the unverified signature for explicit endpoint verification.
    #[must_use]
    pub const fn authorization_signature(&self) -> [u8; 64] {
        self.authorization_signature
    }

    /// Makes an explicit bounded plaintext copy for existing evidence consumers.
    ///
    /// Like [`DmTextEventV1::from_signed_parts`], this supplies no authentication,
    /// session binding, replay protection, or permission to display the body.
    #[must_use]
    pub fn to_event(&self) -> DmTextEventV1 {
        DmTextEventV1 {
            conversation_id: self.conversation_id,
            event_id: self.event_id,
            author_identity: self.author_identity,
            author_device: self.author_device,
            author_manifest_generation: self.author_manifest_generation,
            body: zeroize::Zeroizing::new(self.body.to_owned()),
            authorization_signature: self.authorization_signature,
        }
    }
}

impl Debug for CanonicalDmTextV1<'_> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CanonicalDmTextV1")
            .field("plaintext_and_identifiers", &"[redacted]")
            .finish()
    }
}

/// Owned endpoint plaintext with redacted diagnostics and zeroization on drop.
///
/// This guard owns only its allocation. It cannot erase the source event,
/// caller-made copies, operating-system copies, or the recipient's plaintext.
pub struct EncodedDmTextV1 {
    bytes: Zeroizing<Vec<u8>>,
}

impl EncodedDmTextV1 {
    /// Explicitly borrows the encoded plaintext. Never pass it to a carrier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl Debug for EncodedDmTextV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EncodedDmTextV1")
            .field("plaintext_and_identifiers", &"[redacted]")
            .finish()
    }
}

/// Encodes the existing signed-but-unverified event as schema 10/profile 2.
///
/// These are endpoint plaintext bytes, not a sealed envelope. The returned
/// allocation is zeroized on drop; this does not erase the source event or any
/// copies made by a caller. Signature statements and wire bytes are unchanged.
#[must_use]
pub fn encode_canonical_dm_text_v1(event: &DmTextEventV1) -> EncodedDmTextV1 {
    EncodedDmTextV1 {
        bytes: Zeroizing::new(super::encode_dm_text_event(event)),
    }
}

/// Borrows a complete canonical DM, checking its shape but **not** its signature.
///
/// The parser rejects unknown fields, reordered or duplicate keys, non-shortest
/// encodings, indefinite values, tags, nested collections, and trailing bytes.
/// It never normalizes Unicode. Text limits count UTF-8 bytes, not characters.
/// A nonzero signature can still be forged; authorization remains a separate
/// endpoint operation against authenticated, retained device/history state.
///
/// # Errors
///
/// Returns a bounded [`DmTextWireError`] for malformed or unsupported bytes,
/// invalid constructor fields, or exceeded caller/hard limits. No state changes.
pub fn decode_canonical_dm_text_v1(
    bytes: &[u8],
    limits: DmTextDecodeLimits,
) -> Result<CanonicalDmTextV1<'_>, DmTextWireError> {
    if bytes.len() > limits.max_event_bytes {
        return Err(DmTextWireError::new(DmTextWireErrorCode::ObjectLimit));
    }
    let mut decoder = Decoder::new(bytes);
    if decoder.head(5)? != 9 {
        return Err(DmTextWireError::new(DmTextWireErrorCode::MalformedEncoding));
    }
    decoder.key(0)?;
    if decoder.head(0)? != super::DM_TEXT_SCHEMA_ID {
        return Err(DmTextWireError::new(DmTextWireErrorCode::UnsupportedSchema));
    }
    decoder.key(1)?;
    if decoder.head(0)? != super::OLM_ENDPOINT_PROFILE_ID {
        return Err(DmTextWireError::new(
            DmTextWireErrorCode::UnsupportedProfile,
        ));
    }
    decoder.key(2)?;
    let event_id = EventId::from_bytes(decoder.fixed_bytes()?);
    decoder.key(3)?;
    let author_identity = IdentityRoot::from_bytes(decoder.fixed_bytes()?)
        .map_err(|_| DmTextWireError::new(DmTextWireErrorCode::InvalidField))?;
    decoder.key(4)?;
    let author_device = DeviceId::from_bytes(decoder.fixed_bytes()?);
    decoder.key(5)?;
    let conversation_id = ConversationId::from_bytes(decoder.fixed_bytes()?);
    decoder.key(6)?;
    let author_manifest_generation = decoder.head(0)?;
    if author_manifest_generation == 0 {
        return Err(DmTextWireError::new(DmTextWireErrorCode::InvalidField));
    }
    decoder.key(7)?;
    let body_length = decoder.head(3)?;
    if body_length == 0 || body_length > limits.max_body_bytes as u64 {
        return Err(DmTextWireError::new(DmTextWireErrorCode::TextBounds));
    }
    // Conversion happens only after the platform-sized hard ceiling check.
    let body_length = usize::try_from(body_length)
        .map_err(|_| DmTextWireError::new(DmTextWireErrorCode::TextBounds))?;
    let body = std::str::from_utf8(decoder.take(body_length)?)
        .map_err(|_| DmTextWireError::new(DmTextWireErrorCode::InvalidUtf8))?;
    decoder.key(8)?;
    let authorization_signature = decoder.fixed_bytes()?;
    if authorization_signature == [0; 64] {
        return Err(DmTextWireError::new(DmTextWireErrorCode::InvalidField));
    }
    if decoder.position != bytes.len() {
        return Err(DmTextWireError::new(DmTextWireErrorCode::TrailingBytes));
    }
    Ok(CanonicalDmTextV1 {
        bytes,
        event_id,
        author_identity,
        author_device,
        conversation_id,
        author_manifest_generation,
        body,
        authorization_signature,
    })
}

impl From<EndpointWireError> for DmTextWireError {
    fn from(error: EndpointWireError) -> Self {
        let code = match error.code() {
            EndpointWireErrorCode::InvalidLimits => DmTextWireErrorCode::InvalidLimits,
            EndpointWireErrorCode::ObjectLimit => DmTextWireErrorCode::ObjectLimit,
            EndpointWireErrorCode::MalformedEncoding => DmTextWireErrorCode::MalformedEncoding,
            EndpointWireErrorCode::NonCanonicalEncoding => {
                DmTextWireErrorCode::NonCanonicalEncoding
            }
            EndpointWireErrorCode::UnsupportedSchema => DmTextWireErrorCode::UnsupportedSchema,
            EndpointWireErrorCode::UnsupportedProfile => DmTextWireErrorCode::UnsupportedProfile,
            EndpointWireErrorCode::InvalidField => DmTextWireErrorCode::InvalidField,
            EndpointWireErrorCode::TrailingBytes => DmTextWireErrorCode::TrailingBytes,
        };
        Self::new(code)
    }
}
