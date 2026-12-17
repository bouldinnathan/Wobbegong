//! Canonical schema-12 owned-delete evidence. Parsing grants no deletion authority.

use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode, check_input};
use super::{encode_bytes, encode_head, encode_unsigned};
use crate::{DeleteOwnedEventV1, EventId};
use std::fmt::{Debug, Formatter};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use zeroize::Zeroizing;

/// Registered schema-12 complete-object bound.
pub const MAX_DELETE_OWNED_EVENT_BYTES_V1: usize = 1_024;
const DELETE_SCHEMA: u64 = 12;
const OLM_PROFILE: u64 = 2;

/// Owned endpoint plaintext with redacted diagnostics and zeroization on drop.
///
/// This erases only this allocation, not the source event or caller-made copies.
pub struct EncodedDeleteOwnedV1 {
    bytes: Zeroizing<Vec<u8>>,
}

impl EncodedDeleteOwnedV1 {
    /// Explicitly borrows endpoint plaintext; never submit this to a carrier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl Debug for EncodedDeleteOwnedV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedDeleteOwnedV1([redacted])")
    }
}

/// Borrowed canonical bytes and their bounded, signed-but-unverified event.
///
/// Canonical shape and point parsing do not authenticate an identity or device.
/// Target ownership, current device history/revocation, commitment pinning,
/// signature verification, replay checks, and atomic effects are separate
/// endpoint responsibilities. No repository, key, or carrier is accessed here.
pub struct CanonicalDeleteOwnedV1<'a> {
    bytes: &'a [u8],
    event: DeleteOwnedEventV1,
}

impl<'a> CanonicalDeleteOwnedV1<'a> {
    /// Borrows the exact unverified endpoint plaintext bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Copies the bounded signed-but-unverified event for explicit authorization.
    #[must_use]
    pub fn to_event(&self) -> DeleteOwnedEventV1 {
        self.event.clone()
    }
}

impl Debug for CanonicalDeleteOwnedV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalDeleteOwnedV1([redacted])")
    }
}

/// Encodes schema 12/profile 2 without verifying the supplied signature.
///
/// This does not change the existing raw, domain-separated
/// [`super::delete_owned_authorization_statement`] projection into a CBOR
/// signing projection. Encoding is not authorization to erase owned content.
#[must_use]
pub fn encode_canonical_delete_owned_v1(event: &DeleteOwnedEventV1) -> EncodedDeleteOwnedV1 {
    let mut bytes = Zeroizing::new(Vec::with_capacity(257));
    encode_head(5, 9, &mut bytes);
    for (key, value) in [(0, DELETE_SCHEMA), (1, OLM_PROFILE)] {
        encode_unsigned(key, &mut bytes);
        encode_unsigned(value, &mut bytes);
    }
    for (key, value) in [
        (2, event.delete_event_id.to_bytes()),
        (3, event.target_event_id.to_bytes()),
        (4, event.author_identity.to_bytes()),
        (5, event.requesting_device.to_bytes()),
    ] {
        encode_unsigned(key, &mut bytes);
        encode_bytes(&value, &mut bytes);
    }
    encode_unsigned(6, &mut bytes);
    encode_unsigned(event.author_manifest_generation, &mut bytes);
    encode_unsigned(7, &mut bytes);
    encode_bytes(
        &event.delete_owned_content_capability_commitment,
        &mut bytes,
    );
    encode_unsigned(8, &mut bytes);
    encode_bytes(&event.authorization_signature, &mut bytes);
    EncodedDeleteOwnedV1 { bytes }
}

/// Decodes one bounded flat nine-entry schema-12 map (19 CBOR items).
///
/// No normalization or fallback profile is accepted. The caller limit is
/// checked before parsing; fixed-size fields need no variable allocation.
///
/// # Errors
/// Rejects invalid limits, malformed/noncanonical bytes, unsupported schemas or
/// profiles, zero generation/commitment/signature, invalid identity points,
/// and trailing bytes. These are shape checks, not signature verification.
pub fn decode_canonical_delete_owned_v1(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<CanonicalDeleteOwnedV1<'_>, EndpointWireError> {
    check_input(bytes, max_bytes, MAX_DELETE_OWNED_EVENT_BYTES_V1)?;
    let mut decoder = Decoder::new(bytes);
    if decoder.head(5)? != 9 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::MalformedEncoding,
        ));
    }
    decoder.key(0)?;
    if decoder.head(0)? != DELETE_SCHEMA {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedSchema,
        ));
    }
    decoder.key(1)?;
    if decoder.head(0)? != OLM_PROFILE {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedProfile,
        ));
    }
    decoder.key(2)?;
    let delete = EventId::from_bytes(decoder.fixed_bytes()?);
    decoder.key(3)?;
    let target = EventId::from_bytes(decoder.fixed_bytes()?);
    decoder.key(4)?;
    let identity = IdentityRoot::from_bytes(decoder.fixed_bytes()?)
        .map_err(|_| EndpointWireError::new(EndpointWireErrorCode::InvalidField))?;
    decoder.key(5)?;
    let device = DeviceId::from_bytes(decoder.fixed_bytes()?);
    decoder.key(6)?;
    let generation = decoder.head(0)?;
    decoder.key(7)?;
    let commitment = decoder.fixed_bytes()?;
    decoder.key(8)?;
    let signature = decoder.fixed_bytes()?;
    decoder.finish()?;
    let event = DeleteOwnedEventV1::from_signed_parts(
        delete, target, identity, device, generation, commitment, signature,
    )
    .map_err(|_| EndpointWireError::new(EndpointWireErrorCode::InvalidField))?;
    Ok(CanonicalDeleteOwnedV1 { bytes, event })
}
