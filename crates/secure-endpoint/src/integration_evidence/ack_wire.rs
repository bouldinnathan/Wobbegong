//! Canonical schema-11 ACK evidence. Parsing never authorizes a delivery receipt.

use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode, check_input};
use super::{encode_bytes, encode_head, encode_unsigned};
use crate::{DeviceAckEventV1, EventId};
use std::fmt::{Debug, Formatter};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use zeroize::Zeroizing;

/// Registered schema-11 complete-object bound.
pub const MAX_DEVICE_ACK_EVENT_BYTES_V1: usize = 1_024;
const ACK_SCHEMA: u64 = 11;
const OLM_PROFILE: u64 = 2;
const ACK_AUTH_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-ack-authorization\0";

/// Owned ACK plaintext with redacted diagnostics and zeroization on drop.
///
/// This erases only this allocation, not the source event or caller-made copies.
pub struct EncodedDeviceAckV1 {
    bytes: Zeroizing<Vec<u8>>,
}
impl EncodedDeviceAckV1 {
    /// Explicitly borrows endpoint plaintext; never submit this to a carrier.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}
impl Debug for EncodedDeviceAckV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedDeviceAckV1([redacted])")
    }
}

/// Canonical, shape-validated ACK, not verified device acknowledgement.
///
/// The source bytes are borrowed. Device history, target/outbox and membership
/// binding, revocation policy, replay/deduplication and atomic effects remain
/// separate endpoint responsibilities. No delivery status changes here.
pub struct CanonicalDeviceAckV1<'a> {
    bytes: &'a [u8],
    event: DeviceAckEventV1,
}
impl<'a> CanonicalDeviceAckV1<'a> {
    /// Borrows the exact unverified endpoint plaintext bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Copies the bounded signed-but-unverified event for explicit verification.
    #[must_use]
    pub fn to_event(&self) -> DeviceAckEventV1 {
        self.event.clone()
    }
}
impl Debug for CanonicalDeviceAckV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalDeviceAckV1([redacted])")
    }
}

fn encode_fields(output: &mut Vec<u8>, event: &DeviceAckEventV1, with_signature: bool) {
    encode_head(5, if with_signature { 8 } else { 7 }, output);
    for (key, value) in [(0, ACK_SCHEMA), (1, OLM_PROFILE)] {
        encode_unsigned(key, output);
        encode_unsigned(value, output);
    }
    for (key, value) in [
        (2, event.ack_event_id.to_bytes()),
        (3, event.acknowledged_event_id.to_bytes()),
        (4, event.acknowledging_identity.to_bytes()),
        (5, event.acknowledging_device.to_bytes()),
    ] {
        encode_unsigned(key, output);
        encode_bytes(&value, output);
    }
    encode_unsigned(6, output);
    encode_unsigned(event.acknowledging_manifest_generation, output);
    if with_signature {
        encode_unsigned(7, output);
        encode_bytes(&event.authorization_signature, output);
    }
}

/// Encodes schema 11/profile 2 without verifying the supplied signature.
#[must_use]
pub fn encode_canonical_device_ack_v1(event: &DeviceAckEventV1) -> EncodedDeviceAckV1 {
    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    encode_fields(&mut bytes, event, true);
    EncodedDeviceAckV1 { bytes }
}

/// Exact domain-separated signing statement: unsigned canonical keys 0 through 6.
///
/// The signature already in `event` is omitted, not replaced with a zero field.
/// This is not a receipt verifier and never changes an outbox or repository.
#[must_use]
pub fn device_ack_authorization_statement(event: &DeviceAckEventV1) -> Vec<u8> {
    let mut bytes = ACK_AUTH_DOMAIN.to_vec();
    encode_fields(&mut bytes, event, false);
    bytes
}

/// Decodes one bounded flat eight-entry schema-11 map (17 CBOR items).
///
/// Signature shape is checked; authenticity and delivery are not established.
///
/// # Errors
/// Rejects invalid limits, malformed/noncanonical bytes, unsupported schemas or
/// profiles, zero generation/signature, invalid identity points and trailing bytes.
pub fn decode_canonical_device_ack_v1(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<CanonicalDeviceAckV1<'_>, EndpointWireError> {
    check_input(bytes, max_bytes, MAX_DEVICE_ACK_EVENT_BYTES_V1)?;
    let mut decoder = Decoder::new(bytes);
    if decoder.head(5)? != 8 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::MalformedEncoding,
        ));
    }
    decoder.key(0)?;
    if decoder.head(0)? != ACK_SCHEMA {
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
    let ack = EventId::from_bytes(decoder.fixed_bytes()?);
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
    let signature = decoder.fixed_bytes()?;
    decoder.finish()?;
    let event =
        DeviceAckEventV1::from_signed_parts(ack, target, identity, device, generation, signature)
            .map_err(|_| EndpointWireError::new(EndpointWireErrorCode::InvalidField))?;
    Ok(CanonicalDeviceAckV1 { bytes, event })
}
