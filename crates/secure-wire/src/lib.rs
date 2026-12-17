//! Strict bounded deterministic-CBOR carrier envelopes for Secure Text v1.
//!
//! This crate begins and ends at an opaque ciphertext boundary. It does not
//! encrypt, decrypt, inspect inner Olm or MLS encodings, persist delivery state,
//! or authorize a carrier operation. Production sending remains disabled until
//! the repository's complete secure-foundation promotion gates pass.

use std::error::Error;
use std::fmt::{Display, Formatter};

/// Numeric schema ID for [`CarrierEnvelopeV1`].
pub const CARRIER_ENVELOPE_SCHEMA_ID_V1: u16 = 1;
/// Maximum accepted logical direct-message text bytes before endpoint
/// encryption. This crate does not inspect or enforce the inner text itself.
pub const HARD_MAX_DM_TEXT_BYTES: usize = 8 * 1_024;
/// Maximum complete canonical carrier-envelope bytes.
pub const HARD_MAX_ENVELOPE_BYTES: usize = 64 * 1_024;
/// Maximum opaque sealed payload bytes before envelope overhead and padding.
pub const HARD_MAX_CIPHERTEXT_BYTES: usize = HARD_MAX_ENVELOPE_BYTES;
/// Fixed opaque route-handle width.
pub const ROUTE_HANDLE_BYTES: usize = 32;

const MAP_ENTRIES_V1: u64 = 7;
const DECODE_ITEMS_V1: usize = 15;
const DECODE_DEPTH_V1: usize = 1;
const PADDING_CLASSES: [usize; 4] = [1_024, 4_096, 16_384, 65_536];

/// An immutable numeric wire-profile identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WireProfileId(u16);

impl WireProfileId {
    /// RFC 9180 Base mode with X25519, HKDF-SHA-256, and AES-128-GCM.
    pub const PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM: Self = Self(1);

    /// Resolves an ID registered for carrier-envelope v1.
    ///
    /// # Errors
    ///
    /// Returns [`WireErrorCode::UnsupportedProfile`] for an unregistered ID.
    pub const fn from_u16(value: u16) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self(value)),
            _ => Err(WireError::new(WireErrorCode::UnsupportedProfile)),
        }
    }

    /// Returns the registered numeric value.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }
}

/// Carrier scheduling lane registered for Secure Text v1.
///
/// V1 deliberately exposes one undifferentiated lane so acknowledgement,
/// deletion, key-state, text, and attachment traffic do not acquire visible
/// semantic labels. A future `QoS` distinction requires a new wire profile and
/// metadata review.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Lane {
    /// The only Secure Text v1 lane.
    Standard = 0,
}

impl Lane {
    const fn from_u8(value: u8) -> Result<Self, WireError> {
        match value {
            0 => Ok(Self::Standard),
            _ => Err(WireError::new(WireErrorCode::UnsupportedLane)),
        }
    }
}

/// Caller-selected decoder ceilings, always capped by the v1 hard limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct DecodeLimits {
    max_envelope_bytes: usize,
    max_ciphertext_bytes: usize,
    max_depth: usize,
    max_items: usize,
}

impl DecodeLimits {
    /// Constructs decoder limits no larger than the compiled v1 ceilings.
    ///
    /// Smaller depth or item limits are valid and cause the fixed v1 shape to
    /// be rejected without parsing it.
    ///
    /// # Errors
    ///
    /// Returns [`WireErrorCode::InvalidLimits`] for a zero limit or a byte
    /// limit above the compiled hard ceiling.
    pub const fn new(
        max_envelope_bytes: usize,
        max_ciphertext_bytes: usize,
        max_depth: usize,
        max_items: usize,
    ) -> Result<Self, WireError> {
        if max_envelope_bytes == 0
            || max_envelope_bytes > HARD_MAX_ENVELOPE_BYTES
            || max_ciphertext_bytes == 0
            || max_ciphertext_bytes > HARD_MAX_CIPHERTEXT_BYTES
            || max_depth == 0
            || max_items == 0
        {
            return Err(WireError::new(WireErrorCode::InvalidLimits));
        }
        Ok(Self {
            max_envelope_bytes,
            max_ciphertext_bytes,
            max_depth,
            max_items,
        })
    }

    /// Maximum complete input bytes accepted by this decoder invocation.
    #[must_use]
    pub const fn max_envelope_bytes(self) -> usize {
        self.max_envelope_bytes
    }

    /// Maximum opaque ciphertext bytes accepted by this decoder invocation.
    #[must_use]
    pub const fn max_ciphertext_bytes(self) -> usize {
        self.max_ciphertext_bytes
    }

    /// Maximum nested collection depth accepted by this decoder invocation.
    #[must_use]
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }

    /// Maximum decoded data items accepted by this decoder invocation.
    #[must_use]
    pub const fn max_items(self) -> usize {
        self.max_items
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_envelope_bytes: HARD_MAX_ENVELOPE_BYTES,
            max_ciphertext_bytes: HARD_MAX_CIPHERTEXT_BYTES,
            max_depth: DECODE_DEPTH_V1,
            max_items: DECODE_ITEMS_V1,
        }
    }
}

/// A bounded v1 carrier envelope.
///
/// Fields are private so callers cannot construct an unvalidated value. This
/// type deliberately does not implement `Debug`: the ciphertext and route
/// handle must not appear in incidental diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct CarrierEnvelopeV1 {
    profile: WireProfileId,
    lane: Lane,
    expiry_bucket: u64,
    opaque_route_handle: [u8; ROUTE_HANDLE_BYTES],
    exact_canonical_ciphertext_bytes: Vec<u8>,
}

impl CarrierEnvelopeV1 {
    /// Constructs a validated envelope and verifies that its canonical form
    /// fits one of the registered whole-envelope padding classes.
    ///
    /// The route handle must be generated randomly by the reviewed endpoint
    /// cryptography layer. This constructor can reject the all-zero sentinel,
    /// but cannot establish randomness.
    ///
    /// # Errors
    ///
    /// Returns a bounded [`WireError`] for an empty ciphertext, all-zero route
    /// handle, zero expiry bucket, unsupported profile, or value that cannot
    /// fit the 64 KiB envelope ceiling.
    pub fn new(
        profile: WireProfileId,
        lane: Lane,
        expiry_bucket: u64,
        opaque_route_handle: [u8; ROUTE_HANDLE_BYTES],
        exact_canonical_ciphertext_bytes: Vec<u8>,
    ) -> Result<Self, WireError> {
        WireProfileId::from_u16(profile.as_u16())?;
        if expiry_bucket == 0 {
            return Err(WireError::new(WireErrorCode::InvalidExpiryBucket));
        }
        if opaque_route_handle == [0; ROUTE_HANDLE_BYTES] {
            return Err(WireError::new(WireErrorCode::ZeroRouteHandle));
        }
        if exact_canonical_ciphertext_bytes.is_empty() {
            return Err(WireError::new(WireErrorCode::EmptyCiphertext));
        }
        if exact_canonical_ciphertext_bytes.len() > HARD_MAX_CIPHERTEXT_BYTES {
            return Err(WireError::new(WireErrorCode::CiphertextLimit));
        }

        let envelope = Self {
            profile,
            lane,
            expiry_bucket,
            opaque_route_handle,
            exact_canonical_ciphertext_bytes,
        };
        canonical_layout(&envelope)?;
        Ok(envelope)
    }

    /// Wire profile used by the outer sealed payload.
    #[must_use]
    pub const fn profile(&self) -> WireProfileId {
        self.profile
    }

    /// Coarse carrier scheduling lane.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Coarse expiry bucket. It is not an authorization clock by itself.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry_bucket
    }

    /// Path-scoped random route handle visible to the carrier.
    #[must_use]
    pub const fn opaque_route_handle(&self) -> &[u8; ROUTE_HANDLE_BYTES] {
        &self.opaque_route_handle
    }

    /// Exact sealed payload bytes. Inner Olm and MLS values remain opaque.
    #[must_use]
    pub fn exact_canonical_ciphertext_bytes(&self) -> &[u8] {
        &self.exact_canonical_ciphertext_bytes
    }
}

/// A validated envelope paired with its exact canonical bytes.
///
/// This type deliberately does not implement `Debug` because it retains the
/// ciphertext and route handle.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalEnvelope {
    envelope: CarrierEnvelopeV1,
    bytes: Vec<u8>,
}

impl CanonicalEnvelope {
    /// Returns the validated structured view.
    #[must_use]
    pub const fn envelope(&self) -> &CarrierEnvelopeV1 {
        &self.envelope
    }

    /// Returns the exact bytes that may be persisted and handed to a carrier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper and returns the exact canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Stable public error categories. They contain no input detail.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WireErrorCode {
    /// Decoder or constructor limits are invalid.
    InvalidLimits,
    /// The complete envelope exceeds the active byte limit.
    EnvelopeLimit,
    /// The sealed payload exceeds the active ciphertext limit.
    CiphertextLimit,
    /// The fixed schema exceeds the active item limit.
    ItemLimit,
    /// The fixed schema exceeds the active depth limit.
    DepthLimit,
    /// Input ended before the declared bounded value was complete.
    Truncated,
    /// Input contains bytes after the one complete envelope.
    TrailingBytes,
    /// A CBOR major type does not match the schema.
    UnexpectedType,
    /// A map key is duplicated, unknown, missing, or out of order.
    UnexpectedKey,
    /// The map shape is not the exact v1 shape.
    InvalidMap,
    /// The input has an alternate or otherwise noncanonical representation.
    NonCanonical,
    /// The schema identifier is not supported.
    UnsupportedSchema,
    /// The cryptographic wire profile is not supported.
    UnsupportedProfile,
    /// The carrier lane is not supported.
    UnsupportedLane,
    /// The expiry bucket uses the reserved zero value.
    InvalidExpiryBucket,
    /// The opaque route handle uses the reserved all-zero value.
    ZeroRouteHandle,
    /// The sealed ciphertext is empty.
    EmptyCiphertext,
    /// An integer cannot be represented by the schema's target type.
    IntegerRange,
}

impl WireErrorCode {
    const fn label(self) -> &'static str {
        match self {
            Self::InvalidLimits => "E_LIMITS_INVALID",
            Self::EnvelopeLimit => "E_ENVELOPE_LIMIT",
            Self::CiphertextLimit => "E_CIPHERTEXT_LIMIT",
            Self::ItemLimit => "E_ITEM_LIMIT",
            Self::DepthLimit => "E_DEPTH_LIMIT",
            Self::Truncated => "E_TRUNCATED",
            Self::TrailingBytes => "E_TRAILING_BYTES",
            Self::UnexpectedType => "E_UNEXPECTED_TYPE",
            Self::UnexpectedKey => "E_UNEXPECTED_KEY",
            Self::InvalidMap => "E_INVALID_MAP",
            Self::NonCanonical => "E_NONCANONICAL",
            Self::UnsupportedSchema => "E_SCHEMA_UNSUPPORTED",
            Self::UnsupportedProfile => "E_PROFILE_UNSUPPORTED",
            Self::UnsupportedLane => "E_LANE_UNSUPPORTED",
            Self::InvalidExpiryBucket => "E_EXPIRY_INVALID",
            Self::ZeroRouteHandle => "E_ROUTE_HANDLE_ZERO",
            Self::EmptyCiphertext => "E_CIPHERTEXT_EMPTY",
            Self::IntegerRange => "E_INTEGER_RANGE",
        }
    }
}

/// A bounded error containing only a stable code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireError {
    code: WireErrorCode,
}

impl WireError {
    const fn new(code: WireErrorCode) -> Self {
        Self { code }
    }

    /// Returns the stable machine-readable category.
    #[must_use]
    pub const fn code(self) -> WireErrorCode {
        self.code
    }
}

impl Display for WireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "secure-wire: {}", self.code.label())
    }
}

impl Error for WireError {}

/// Encodes an envelope into its unique v1 deterministic-CBOR representation.
///
/// # Errors
///
/// Returns [`WireErrorCode::EnvelopeLimit`] when the value cannot fit a
/// registered padding class.
pub fn encode_v1(envelope: &CarrierEnvelopeV1) -> Result<CanonicalEnvelope, WireError> {
    let layout = canonical_layout(envelope)?;
    let bytes = encode_with_layout(envelope, layout);
    Ok(CanonicalEnvelope {
        envelope: envelope.clone(),
        bytes,
    })
}

/// Validates and decodes one exact canonical v1 envelope.
///
/// Canonical validation precedes return of any structured value. There is no
/// normalization path for alternate encodings.
///
/// # Errors
///
/// Returns a bounded [`WireError`] when input violates caller limits, hard
/// limits, schema shape, canonical rules, or the registered profile.
pub fn decode_canonical_v1(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<CanonicalEnvelope, WireError> {
    if bytes.len() > HARD_MAX_ENVELOPE_BYTES || bytes.len() > limits.max_envelope_bytes {
        return Err(WireError::new(WireErrorCode::EnvelopeLimit));
    }
    if limits.max_depth < DECODE_DEPTH_V1 {
        return Err(WireError::new(WireErrorCode::DepthLimit));
    }
    if limits.max_items < DECODE_ITEMS_V1 {
        return Err(WireError::new(WireErrorCode::ItemLimit));
    }
    if !PADDING_CLASSES.contains(&bytes.len()) {
        return Err(WireError::new(WireErrorCode::NonCanonical));
    }

    let mut decoder = Decoder::new(bytes);
    if decoder.map_len()? != MAP_ENTRIES_V1 {
        return Err(WireError::new(WireErrorCode::InvalidMap));
    }

    decoder.exact_key(0)?;
    let schema_id = decoder.unsigned()?;
    if schema_id != u64::from(CARRIER_ENVELOPE_SCHEMA_ID_V1) {
        return Err(WireError::new(WireErrorCode::UnsupportedSchema));
    }

    decoder.exact_key(1)?;
    let profile_id = u16::try_from(decoder.unsigned()?)
        .map_err(|_| WireError::new(WireErrorCode::IntegerRange))?;
    let profile = WireProfileId::from_u16(profile_id)?;

    decoder.exact_key(2)?;
    let lane_id = u8::try_from(decoder.unsigned()?)
        .map_err(|_| WireError::new(WireErrorCode::IntegerRange))?;
    let lane = Lane::from_u8(lane_id)?;

    decoder.exact_key(3)?;
    let expiry_bucket = decoder.unsigned()?;
    if expiry_bucket == 0 {
        return Err(WireError::new(WireErrorCode::InvalidExpiryBucket));
    }

    decoder.exact_key(4)?;
    let route_bytes = decoder.byte_string(ROUTE_HANDLE_BYTES)?;
    if route_bytes.len() != ROUTE_HANDLE_BYTES {
        return Err(WireError::new(WireErrorCode::NonCanonical));
    }
    let mut opaque_route_handle = [0; ROUTE_HANDLE_BYTES];
    opaque_route_handle.copy_from_slice(route_bytes);

    decoder.exact_key(5)?;
    let ciphertext = decoder.byte_string(limits.max_ciphertext_bytes)?;
    if ciphertext.is_empty() {
        return Err(WireError::new(WireErrorCode::EmptyCiphertext));
    }

    decoder.exact_key(6)?;
    let padding = decoder.byte_string(HARD_MAX_ENVELOPE_BYTES)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(WireError::new(WireErrorCode::NonCanonical));
    }
    if !decoder.is_finished() {
        return Err(WireError::new(WireErrorCode::TrailingBytes));
    }

    let envelope = CarrierEnvelopeV1::new(
        profile,
        lane,
        expiry_bucket,
        opaque_route_handle,
        ciphertext.to_vec(),
    )?;
    let canonical = encode_v1(&envelope)?;
    if canonical.as_bytes() != bytes {
        return Err(WireError::new(WireErrorCode::NonCanonical));
    }
    Ok(canonical)
}

/// Returns the complete canonical padded byte length without retaining bytes.
///
/// # Errors
///
/// Returns [`WireErrorCode::EnvelopeLimit`] when the value cannot fit a
/// registered v1 padding class.
pub fn encoded_len(envelope: &CarrierEnvelopeV1) -> Result<usize, WireError> {
    Ok(canonical_layout(envelope)?.target_bytes)
}

#[derive(Clone, Copy)]
struct Layout {
    target_bytes: usize,
    padding_bytes: usize,
}

fn canonical_layout(envelope: &CarrierEnvelopeV1) -> Result<Layout, WireError> {
    let prefix_bytes = encoded_head_len(MAP_ENTRIES_V1)
        + encoded_unsigned_len(0)
        + encoded_unsigned_len(u64::from(CARRIER_ENVELOPE_SCHEMA_ID_V1))
        + encoded_unsigned_len(1)
        + encoded_unsigned_len(u64::from(envelope.profile.as_u16()))
        + encoded_unsigned_len(2)
        + encoded_unsigned_len(envelope.lane as u64)
        + encoded_unsigned_len(3)
        + encoded_unsigned_len(envelope.expiry_bucket)
        + encoded_unsigned_len(4)
        + encoded_head_len(ROUTE_HANDLE_BYTES as u64)
        + ROUTE_HANDLE_BYTES
        + encoded_unsigned_len(5)
        + encoded_head_len(envelope.exact_canonical_ciphertext_bytes.len() as u64)
        + envelope.exact_canonical_ciphertext_bytes.len()
        + encoded_unsigned_len(6);

    for target_bytes in PADDING_CLASSES {
        if let Some(remaining) = target_bytes.checked_sub(prefix_bytes) {
            for header_bytes in [1, 2, 3, 5, 9] {
                if let Some(padding_bytes) = remaining.checked_sub(header_bytes)
                    && encoded_head_len(padding_bytes as u64) == header_bytes
                {
                    return Ok(Layout {
                        target_bytes,
                        padding_bytes,
                    });
                }
            }
        }
    }
    Err(WireError::new(WireErrorCode::EnvelopeLimit))
}

fn encode_with_layout(envelope: &CarrierEnvelopeV1, layout: Layout) -> Vec<u8> {
    let mut output = Vec::with_capacity(layout.target_bytes);
    encode_head(5, MAP_ENTRIES_V1, &mut output);
    encode_unsigned(0, &mut output);
    encode_unsigned(u64::from(CARRIER_ENVELOPE_SCHEMA_ID_V1), &mut output);
    encode_unsigned(1, &mut output);
    encode_unsigned(u64::from(envelope.profile.as_u16()), &mut output);
    encode_unsigned(2, &mut output);
    encode_unsigned(envelope.lane as u64, &mut output);
    encode_unsigned(3, &mut output);
    encode_unsigned(envelope.expiry_bucket, &mut output);
    encode_unsigned(4, &mut output);
    encode_bytes(&envelope.opaque_route_handle, &mut output);
    encode_unsigned(5, &mut output);
    encode_bytes(&envelope.exact_canonical_ciphertext_bytes, &mut output);
    encode_unsigned(6, &mut output);
    encode_head(2, layout.padding_bytes as u64, &mut output);
    output.resize(layout.target_bytes, 0);
    output
}

const fn encoded_unsigned_len(value: u64) -> usize {
    encoded_head_len(value)
}

const fn encoded_head_len(value: u64) -> usize {
    match value {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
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
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn map_len(&mut self) -> Result<u64, WireError> {
        self.value_for_major(5)
    }

    fn exact_key(&mut self, expected: u64) -> Result<(), WireError> {
        if self.unsigned()? == expected {
            Ok(())
        } else {
            Err(WireError::new(WireErrorCode::UnexpectedKey))
        }
    }

    fn unsigned(&mut self) -> Result<u64, WireError> {
        self.value_for_major(0)
    }

    fn byte_string(&mut self, max_bytes: usize) -> Result<&'a [u8], WireError> {
        let length = usize::try_from(self.value_for_major(2)?)
            .map_err(|_| WireError::new(WireErrorCode::IntegerRange))?;
        if length > max_bytes {
            return Err(WireError::new(WireErrorCode::CiphertextLimit));
        }
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| WireError::new(WireErrorCode::IntegerRange))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| WireError::new(WireErrorCode::Truncated))?;
        self.position = end;
        Ok(value)
    }

    fn value_for_major(&mut self, expected_major: u8) -> Result<u64, WireError> {
        let first = self.take_one()?;
        let major = first >> 5;
        if major != expected_major {
            return Err(WireError::new(WireErrorCode::UnexpectedType));
        }
        let additional = first & 0x1f;
        match additional {
            value @ 0..=23 => Ok(u64::from(value)),
            24 => {
                let value = u64::from(self.take_one()?);
                if value < 24 {
                    Err(WireError::new(WireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            25 => {
                let value = u64::from(u16::from_be_bytes(self.take_array()?));
                if value <= 0xff {
                    Err(WireError::new(WireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            26 => {
                let value = u64::from(u32::from_be_bytes(self.take_array()?));
                if value <= 0xffff {
                    Err(WireError::new(WireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            27 => {
                let value = u64::from_be_bytes(self.take_array()?);
                if value <= 0xffff_ffff {
                    Err(WireError::new(WireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            _ => Err(WireError::new(WireErrorCode::NonCanonical)),
        }
    }

    fn take_one(&mut self) -> Result<u8, WireError> {
        let value = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| WireError::new(WireErrorCode::Truncated))?;
        self.position += 1;
        Ok(value)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let end = self
            .position
            .checked_add(N)
            .ok_or_else(|| WireError::new(WireErrorCode::IntegerRange))?;
        let source = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| WireError::new(WireErrorCode::Truncated))?;
        let mut value = [0; N];
        value.copy_from_slice(source);
        self.position = end;
        Ok(value)
    }

    const fn is_finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(ciphertext: Vec<u8>) -> CarrierEnvelopeV1 {
        match CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            42,
            [0x11; ROUTE_HANDLE_BYTES],
            ciphertext,
        ) {
            Ok(value) => value,
            Err(error) => panic!("unexpected constructor error: {error}"),
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn error_code<T>(result: Result<T, WireError>) -> WireErrorCode {
        match result {
            Ok(_) => panic!("expected a bounded wire error"),
            Err(error) => error.code(),
        }
    }

    #[test]
    fn registered_padding_classes_are_selected_deterministically() {
        for (ciphertext_bytes, target_bytes) in [
            (3, 1_024),
            (1_100, 4_096),
            (4_100, 16_384),
            (16_400, 65_536),
        ] {
            let envelope = example(vec![0xa5; ciphertext_bytes]);
            let canonical = match encode_v1(&envelope) {
                Ok(value) => value,
                Err(error) => panic!("unexpected encode error: {error}"),
            };
            assert_eq!(canonical.as_bytes().len(), target_bytes);
            assert_eq!(encoded_len(&envelope), Ok(target_bytes));
        }
    }

    #[test]
    fn over_padding_is_not_an_alternate_canonical_form() {
        let envelope = example(vec![0xaa, 0xbb, 0xcc]);
        let canonical_layout = match canonical_layout(&envelope) {
            Ok(value) => value,
            Err(error) => panic!("unexpected layout error: {error}"),
        };
        assert_eq!(canonical_layout.target_bytes, 1_024);

        let prefix_bytes = canonical_layout.target_bytes
            - canonical_layout.padding_bytes
            - encoded_head_len(canonical_layout.padding_bytes as u64);
        let remaining = 4_096 - prefix_bytes;
        let padding_bytes = remaining - encoded_head_len((remaining - 3) as u64);
        let over_padded = encode_with_layout(
            &envelope,
            Layout {
                target_bytes: 4_096,
                padding_bytes,
            },
        );
        assert_eq!(
            error_code(decode_canonical_v1(&over_padded, DecodeLimits::default())),
            WireErrorCode::NonCanonical
        );
    }
}
