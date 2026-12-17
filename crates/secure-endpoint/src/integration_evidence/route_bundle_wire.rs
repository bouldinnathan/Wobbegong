//! Fixed canonical schema-9 envelope and schema-32 signed payload.
use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode, check_input};
use super::{encode_bytes, encode_head, encode_unsigned};
use crate::{ExpiryBucket, OpaqueRouteHandle, RouteDirection};
use wobbegong_secure_identity::{DeviceId, IdentityRoot, ManifestHash};
use zeroize::Zeroizing;

/// Immutable schema-9 complete-object ceiling; structural parsing is not trust.
pub const MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1: usize = 8704;
/// Complete schema-32 signed plaintext ceiling, before HPKE encapsulation/tag.
pub const MAX_ROUTE_BUNDLE_PAYLOAD_BYTES_V1: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding {
    pub root: IdentityRoot,
    pub device: DeviceId,
    pub generation: u64,
    pub manifest: ManifestHash,
}
pub(super) struct Header {
    pub recipient_key: [u8; 32],
    pub epoch: u64,
    pub direction: RouteDirection,
    pub expiry: ExpiryBucket,
}
pub(super) struct Outer<'a> {
    pub header: Header,
    pub combined: &'a [u8],
}
pub(super) struct Payload<'a> {
    pub issuer: Binding,
    pub recipient: Binding,
    pub handle: OpaqueRouteHandle,
    pub prekey: &'a [u8],
    pub signature: [u8; 64],
    pub signed_fields: &'a [u8],
}
fn invalid() -> EndpointWireError {
    EndpointWireError::new(EndpointWireErrorCode::InvalidField)
}
fn uint(out: &mut Vec<u8>, key: u64, value: u64) {
    encode_unsigned(key, out);
    encode_unsigned(value, out);
}
fn bytes(out: &mut Vec<u8>, key: u64, value: &[u8]) {
    encode_unsigned(key, out);
    encode_bytes(value, out);
}
pub(super) fn header_fields(h: &Header) -> Vec<u8> {
    let mut out = Vec::new();
    uint(&mut out, 0, 9);
    uint(&mut out, 1, 1);
    bytes(&mut out, 2, &h.recipient_key);
    uint(&mut out, 3, h.epoch);
    uint(
        &mut out,
        4,
        match h.direction {
            RouteDirection::Outbound => 0,
            RouteDirection::Inbound => 1,
        },
    );
    uint(&mut out, 5, h.expiry.get());
    out
}
pub(super) fn encode_outer(h: &Header, combined: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa7];
    out.extend_from_slice(&header_fields(h));
    bytes(&mut out, 6, combined);
    out
}
pub(super) fn decode_outer(data: &[u8], limit: usize) -> Result<Outer<'_>, EndpointWireError> {
    check_input(data, limit, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1)?;
    let mut d = Decoder::new(data);
    if d.head(5)? != 7 {
        return Err(invalid());
    }
    d.key(0)?;
    if d.head(0)? != 9 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedSchema,
        ));
    }
    d.key(1)?;
    if d.head(0)? != 1 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedProfile,
        ));
    }
    d.key(2)?;
    let recipient_key = d.fixed_bytes()?;
    d.key(3)?;
    let epoch = d.head(0)?;
    d.key(4)?;
    let direction = match d.head(0)? {
        0 => RouteDirection::Outbound,
        1 => RouteDirection::Inbound,
        _ => return Err(invalid()),
    };
    d.key(5)?;
    let expiry = ExpiryBucket::new(d.head(0)?).map_err(|_| invalid())?;
    d.key(6)?;
    let combined = d.bounded_bytes(8192)?;
    d.finish()?;
    // Preserve schema 9's existing structural meaning. Cryptographic opening
    // imposes the new payload framing and nonzero recipient commitment separately.
    if epoch == 0 || combined.is_empty() {
        return Err(invalid());
    }
    Ok(Outer {
        header: Header {
            recipient_key,
            epoch,
            direction,
            expiry,
        },
        combined,
    })
}
fn write_binding(out: &mut Vec<u8>, first: u64, b: Binding) {
    bytes(out, first, &b.root.to_bytes());
    bytes(out, first + 1, &b.device.to_bytes());
    uint(out, first + 2, b.generation);
    bytes(out, first + 3, &b.manifest.to_bytes());
}
pub(super) fn payload_fields(
    issuer: Binding,
    recipient: Binding,
    handle: OpaqueRouteHandle,
    prekey: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    uint(&mut out, 0, 32);
    uint(&mut out, 1, 4);
    write_binding(&mut out, 2, issuer);
    write_binding(&mut out, 6, recipient);
    bytes(&mut out, 10, &handle.to_bytes());
    uint(&mut out, 11, 0);
    bytes(&mut out, 12, prekey);
    out
}
pub(super) fn encode_payload(fields: &[u8], signature: [u8; 64]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    encode_head(5, 14, &mut out);
    out.extend_from_slice(fields);
    bytes(&mut out, 13, &signature);
    out
}
fn read_binding(d: &mut Decoder<'_>, first: u64) -> Result<Binding, EndpointWireError> {
    d.key(first)?;
    let root = IdentityRoot::from_bytes(d.fixed_bytes()?).map_err(|_| invalid())?;
    d.key(first + 1)?;
    let device = d.fixed_bytes()?;
    d.key(first + 2)?;
    let generation = d.head(0)?;
    d.key(first + 3)?;
    let manifest = d.fixed_bytes()?;
    if device == [0; 32] || generation == 0 || manifest == [0; 32] {
        return Err(invalid());
    }
    Ok(Binding {
        root,
        device: DeviceId::from_bytes(device),
        generation,
        manifest: ManifestHash::from_bytes(manifest),
    })
}
pub(super) fn decode_payload(data: &[u8]) -> Result<Payload<'_>, EndpointWireError> {
    check_input(
        data,
        MAX_ROUTE_BUNDLE_PAYLOAD_BYTES_V1,
        MAX_ROUTE_BUNDLE_PAYLOAD_BYTES_V1,
    )?;
    let mut d = Decoder::new(data);
    if d.head(5)? != 14 {
        return Err(invalid());
    }
    let start = d.position;
    d.key(0)?;
    if d.head(0)? != 32 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedSchema,
        ));
    }
    d.key(1)?;
    if d.head(0)? != 4 {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedProfile,
        ));
    }
    let issuer = read_binding(&mut d, 2)?;
    let recipient = read_binding(&mut d, 6)?;
    d.key(10)?;
    let handle = d.fixed_bytes()?;
    if handle == [0; 32] {
        return Err(invalid());
    }
    d.key(11)?;
    if d.head(0)? != 0 {
        return Err(invalid());
    }
    d.key(12)?;
    let prekey = d.bounded_bytes(512)?;
    if !prekey.is_empty() {
        super::decode_canonical_olm_one_time_prekey_v1(prekey, 512)?;
    }
    let end = d.position;
    d.key(13)?;
    let signature = d.fixed_bytes()?;
    if signature == [0; 64] {
        return Err(invalid());
    }
    d.finish()?;
    Ok(Payload {
        issuer,
        recipient,
        handle: OpaqueRouteHandle::from_bytes(handle),
        prekey,
        signature,
        signed_fields: &data[start..end],
    })
}
