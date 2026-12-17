//! Bounded schemas 23/24; cryptographic authentication is a separate operation.
//! No carrier, key unlock, persistence, receive transaction, or downgrade fallback.

use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode, check_input};
use super::{encode_bytes, encode_head, encode_unsigned};
use std::fmt::{Debug, Formatter};

/// Schema 23 implies exactly path HPKE profile 1, also bound by the carrier/context.
pub const PATH_HPKE_FRAME_SCHEMA_ID_V1: u16 = 23;
/// Schema 24 carries exact opaque native Olm bytes under endpoint profile 2.
pub const OLM_MESSAGE_FRAME_SCHEMA_ID_V1: u16 = 24;
/// Complete canonical path-frame maximum at the existing recovery envelope bound.
pub const MAX_PATH_HPKE_FRAME_BYTES_V1: usize = 65_478;
/// Maximum nonempty path HPKE plaintext, including any inner frame overhead.
pub const MAX_PATH_INNER_BYTES_V1: usize = 65_423;
/// Complete canonical Olm-frame maximum; fits one path plaintext.
pub const MAX_OLM_MESSAGE_FRAME_BYTES_V1: usize = MAX_PATH_INNER_BYTES_V1;
/// Native Olm bytes remain opaque and have twelve bytes of worst-case framing.
pub const MAX_OLM_NATIVE_BYTES_V1: usize = 65_411;
const ENCAP_BYTES: usize = 32;
const TAG_BYTES: usize = 16;
const MAX_COMBINED_BYTES: usize = ENCAP_BYTES + MAX_PATH_INNER_BYTES_V1 + TAG_BYTES;

/// Owned bounded frame bytes with redacted diagnostics.
///
/// A structurally valid frame is not an authenticated/sealed carrier capability.
/// Arbitrary caller-supplied bytes may be well formed and still fail cryptography.
pub struct EncodedTransportFrameV1 {
    bytes: Vec<u8>,
}
impl EncodedTransportFrameV1 {
    /// Borrows the exact frame. Only a reviewed endpoint may wrap it for transport.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}
impl Debug for EncodedTransportFrameV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedTransportFrameV1([redacted])")
    }
}

/// Borrowed schema-23 path frame, not successful HPKE decryption.
pub struct CanonicalPathHpkeFrameV1<'a> {
    bytes: &'a [u8],
    combined: &'a [u8],
}
impl<'a> CanonicalPathHpkeFrameV1<'a> {
    /// Exact canonical bytes; no normalization or legacy fallback.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// The fixed-width unverified HPKE encapsulation, copied without allocation.
    #[must_use]
    pub fn encapsulated_key(&self) -> [u8; 32] {
        let mut key = [0; 32];
        key.copy_from_slice(&self.combined[..ENCAP_BYTES]);
        key
    }
    /// Opaque ciphertext including its 16-byte authentication tag.
    #[must_use]
    pub fn ciphertext(&self) -> &'a [u8] {
        &self.combined[ENCAP_BYTES..]
    }
}
impl Debug for CanonicalPathHpkeFrameV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalPathHpkeFrameV1([redacted])")
    }
}

/// Borrows schema 24 without parsing, canonicalizing, or authenticating native Olm.
pub struct CanonicalOlmMessageFrameV1<'a> {
    bytes: &'a [u8],
    message_type: usize,
    native: &'a [u8],
}
impl<'a> CanonicalOlmMessageFrameV1<'a> {
    /// Exact canonical container bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Library message discriminator: 0 prekey or 1 normal message.
    #[must_use]
    pub const fn message_type(&self) -> usize {
        self.message_type
    }
    /// Exact borrowed opaque library bytes, unchanged.
    #[must_use]
    pub const fn native_bytes(&self) -> &'a [u8] {
        self.native
    }
}
impl Debug for CanonicalOlmMessageFrameV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalOlmMessageFrameV1([redacted])")
    }
}

/// Encodes profile-1 encapsulation and ciphertext in the fixed schema-23 container.
/// # Errors
/// Rejects ciphertext outside 17..=65439 bytes before allocating a frame.
pub fn encode_path_hpke_frame_v1(
    encapped: [u8; 32],
    ciphertext: &[u8],
) -> Result<EncodedTransportFrameV1, EndpointWireError> {
    if !(TAG_BYTES + 1..=MAX_PATH_INNER_BYTES_V1 + TAG_BYTES).contains(&ciphertext.len()) {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
    }
    let mut bytes = Vec::with_capacity(7 + ENCAP_BYTES + ciphertext.len());
    encode_head(5, 2, &mut bytes);
    encode_unsigned(0, &mut bytes);
    encode_unsigned(u64::from(PATH_HPKE_FRAME_SCHEMA_ID_V1), &mut bytes);
    encode_unsigned(1, &mut bytes);
    encode_head(2, (ENCAP_BYTES + ciphertext.len()) as u64, &mut bytes);
    bytes.extend_from_slice(&encapped);
    bytes.extend_from_slice(ciphertext);
    Ok(EncodedTransportFrameV1 { bytes })
}

/// Decodes the exact two-entry schema-23 map (depth one, five CBOR items).
/// # Errors
/// Rejects caller/object/field bounds, noncanonical shapes and unsupported schemas.
pub fn decode_canonical_path_hpke_frame_v1(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<CanonicalPathHpkeFrameV1<'_>, EndpointWireError> {
    check_input(bytes, max_bytes, MAX_PATH_HPKE_FRAME_BYTES_V1)?;
    let mut d = Decoder::new(bytes);
    if d.head(5)? != 2 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::MalformedEncoding,
        ));
    }
    d.key(0)?;
    if d.head(0)? != u64::from(PATH_HPKE_FRAME_SCHEMA_ID_V1) {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedSchema,
        ));
    }
    d.key(1)?;
    let combined = d.bounded_bytes(MAX_COMBINED_BYTES)?;
    if combined.len() < ENCAP_BYTES + TAG_BYTES + 1 {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
    }
    d.finish()?;
    Ok(CanonicalPathHpkeFrameV1 { bytes, combined })
}

/// Encodes opaque library bytes without examining or translating their internals.
/// # Errors
/// Rejects message types other than 0/1 and native lengths outside 1..=65411.
pub fn encode_olm_message_frame_v1(
    message_type: usize,
    native: &[u8],
) -> Result<EncodedTransportFrameV1, EndpointWireError> {
    if message_type > 1 || native.is_empty() || native.len() > MAX_OLM_NATIVE_BYTES_V1 {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
    }
    let mut bytes = Vec::with_capacity(12 + native.len());
    encode_head(5, 4, &mut bytes);
    for (key, value) in [
        (0, u64::from(OLM_MESSAGE_FRAME_SCHEMA_ID_V1)),
        (1, 2),
        (2, message_type as u64),
    ] {
        encode_unsigned(key, &mut bytes);
        encode_unsigned(value, &mut bytes);
    }
    encode_unsigned(3, &mut bytes);
    encode_bytes(native, &mut bytes);
    Ok(EncodedTransportFrameV1 { bytes })
}

/// Decodes a flat four-entry schema-24 map (depth one, nine CBOR items).
/// # Errors
/// Rejects malformed/noncanonical bytes, unsupported schema/profile/type, bounds,
/// and trailing bytes before the endpoint invokes the selected Olm library.
pub fn decode_canonical_olm_message_frame_v1(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<CanonicalOlmMessageFrameV1<'_>, EndpointWireError> {
    check_input(bytes, max_bytes, MAX_OLM_MESSAGE_FRAME_BYTES_V1)?;
    let mut d = Decoder::new(bytes);
    if d.head(5)? != 4 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::MalformedEncoding,
        ));
    }
    d.key(0)?;
    if d.head(0)? != u64::from(OLM_MESSAGE_FRAME_SCHEMA_ID_V1) {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedSchema,
        ));
    }
    d.key(1)?;
    if d.head(0)? != 2 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedProfile,
        ));
    }
    d.key(2)?;
    let message_type = d.head(0)?;
    if message_type > 1 {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
    }
    d.key(3)?;
    let native = d.bounded_bytes(MAX_OLM_NATIVE_BYTES_V1)?;
    if native.is_empty() {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
    }
    d.finish()?;
    Ok(CanonicalOlmMessageFrameV1 {
        bytes,
        message_type: usize::try_from(message_type)
            .map_err(|_| EndpointWireError::new(EndpointWireErrorCode::InvalidField))?,
        native,
    })
}
