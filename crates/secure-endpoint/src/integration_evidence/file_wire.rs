//! Bounded file containers. Canonical parsing is never authentication or delivery.
use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode, check_input};
use super::{encode_bytes, encode_head, encode_unsigned};
use std::fmt::{Debug, Formatter};
use wobbegong_secure_wire::{DecodeLimits, decode_canonical_v1};

/// Complete schema-14 and schema-30 ceiling, including all framing.
pub const MAX_FILE_PACKAGE_BYTES_V1: usize = 16_777_216;
/// Independent count ceiling; 256 maximum-size envelopes do not fit the byte cap.
pub const MAX_FILE_ENVELOPES_V1: usize = 256;
/// Conservative ceiling after worst-case outer header and HPKE tag.
pub const MAX_FILE_PAYLOAD_BYTES_V1: usize = MAX_FILE_PACKAGE_BYTES_V1 - 75 - 16;
/// Ciphertext including the HPKE tag, excluding the outer header.
pub const MAX_FILE_CIPHERTEXT_BYTES_V1: usize = MAX_FILE_PACKAGE_BYTES_V1 - 75;
/// Disjoint file HPKE profile, never accepted as path or recovery HPKE.
pub const FILE_HPKE_PROFILE_ID_V1: u16 = 8;

fn err() -> EndpointWireError {
    EndpointWireError::new(EndpointWireErrorCode::InvalidField)
}
fn count(value: u64, limit: usize) -> Result<usize, EndpointWireError> {
    if limit == 0 || limit > MAX_FILE_ENVELOPES_V1 {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidLimits));
    }
    if value == 0 || value > limit as u64 {
        return Err(err());
    }
    usize::try_from(value).map_err(|_| err())
}
fn prefix(
    d: &mut Decoder<'_>,
    fields: u64,
    schema: u64,
    profile: u64,
) -> Result<(), EndpointWireError> {
    if d.head(5)? != fields {
        return Err(err());
    }
    d.key(0)?;
    if d.head(0)? != schema {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedSchema,
        ));
    }
    d.key(1)?;
    if d.head(0)? != profile {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::UnsupportedProfile,
        ));
    }
    Ok(())
}
fn start(fields: u64, schema: u64, profile: u64, bytes: &mut Vec<u8>) {
    encode_head(5, fields, bytes);
    encode_unsigned(0, bytes);
    encode_unsigned(schema, bytes);
    encode_unsigned(1, bytes);
    encode_unsigned(profile, bytes);
}
fn carrier(bytes: &[u8]) -> Result<(), EndpointWireError> {
    // The canonical wire decoder owns a bounded copy, discarded per envelope.
    decode_canonical_v1(bytes, DecodeLimits::default()).map_err(|_| err())?;
    Ok(())
}

/// Owned structural schema 14. Its digest/MAC have not been verified.
pub struct EncodedPhysicalFileBundleV1(pub(super) Vec<u8>);
impl EncodedPhysicalFileBundleV1 {
    /// Exact bytes; never use this unencrypted container as a new transport path.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl Debug for EncodedPhysicalFileBundleV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedPhysicalFileBundleV1([redacted])")
    }
}
/// Borrowed schema 14 with a bounded envelope index, not a verified manifest.
pub struct CanonicalPhysicalFileBundleV1<'a> {
    bytes: &'a [u8],
    handle: [u8; 16],
    expiry: u64,
    envelopes: Vec<&'a [u8]>,
    digest: [u8; 32],
    authenticator: [u8; 32],
    digest_end: usize,
    auth_end: usize,
}
impl<'a> CanonicalPhysicalFileBundleV1<'a> {
    /// Exact canonical bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Unverified random handle.
    #[must_use]
    pub const fn bundle_handle(&self) -> [u8; 16] {
        self.handle
    }
    /// Unverified coarse expiry.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry
    }
    /// Exact canonical opaque envelopes in original order.
    #[must_use]
    pub fn envelopes(&self) -> &[&'a [u8]] {
        &self.envelopes
    }
    /// Unverified manifest digest.
    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.digest
    }
    /// Unverified manifest authenticator.
    #[must_use]
    pub const fn manifest_authenticator(&self) -> [u8; 32] {
        self.authenticator
    }
    pub(super) fn digest_fields(&self) -> &[u8] {
        &self.bytes[1..self.digest_end]
    }
    pub(super) fn auth_fields(&self) -> &[u8] {
        &self.bytes[1..self.auth_end]
    }
}
impl Debug for CanonicalPhysicalFileBundleV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalPhysicalFileBundleV1([redacted])")
    }
}

/// Parses registered schema 14 without normalizing envelopes or checking a MAC.
/// # Errors
/// Rejects invalid caller limits, framing, envelope bytes, count and total size.
pub fn decode_canonical_physical_file_bundle_v1(
    bytes: &[u8],
    max_bytes: usize,
    max_envelopes: usize,
) -> Result<CanonicalPhysicalFileBundleV1<'_>, EndpointWireError> {
    check_input(bytes, max_bytes, MAX_FILE_PACKAGE_BYTES_V1)?;
    count(1, max_envelopes)?;
    let mut d = Decoder::new(bytes);
    prefix(&mut d, 7, 14, 1)?;
    d.key(2)?;
    let handle = d.fixed_bytes()?;
    d.key(3)?;
    let expiry = d.head(0)?;
    if expiry == 0 {
        return Err(err());
    }
    d.key(4)?;
    let n = count(d.head(4)?, max_envelopes)?;
    let mut envelopes = Vec::with_capacity(n);
    for _ in 0..n {
        let envelope = d.bounded_bytes(65_536)?;
        carrier(envelope)?;
        envelopes.push(envelope);
    }
    let digest_end = d.position;
    d.key(5)?;
    let digest = d.fixed_bytes()?;
    let auth_end = d.position;
    d.key(6)?;
    let authenticator = d.fixed_bytes()?;
    d.finish()?;
    Ok(CanonicalPhysicalFileBundleV1 {
        bytes,
        handle,
        expiry,
        envelopes,
        digest,
        authenticator,
        digest_end,
        auth_end,
    })
}

/// Encodes schema 14; caller-provided digest/MAC bytes remain unverified.
/// # Errors
/// Rejects invalid envelopes/count/expiry and complete objects over 16 MiB.
pub fn encode_canonical_physical_file_bundle_v1(
    handle: [u8; 16],
    expiry: u64,
    envelopes: &[&[u8]],
    digest: [u8; 32],
    authenticator: [u8; 32],
) -> Result<EncodedPhysicalFileBundleV1, EndpointWireError> {
    count(envelopes.len() as u64, MAX_FILE_ENVELOPES_V1)?;
    if expiry == 0 {
        return Err(err());
    }
    // Exact encoded length, checked before allocation (including short expiry).
    let mut header = Vec::new();
    start(7, 14, 1, &mut header);
    encode_unsigned(2, &mut header);
    encode_bytes(&handle, &mut header);
    encode_unsigned(3, &mut header);
    encode_unsigned(expiry, &mut header);
    encode_unsigned(4, &mut header);
    encode_head(4, envelopes.len() as u64, &mut header);
    let mut total = header.len() + 70;
    for envelope in envelopes {
        carrier(envelope)?;
        let overhead = if envelope.len() < 65_536 { 3 } else { 5 };
        total = total
            .checked_add(envelope.len() + overhead)
            .ok_or_else(err)?;
        if total > MAX_FILE_PACKAGE_BYTES_V1 {
            return Err(err());
        }
    }
    header.reserve(total - header.len());
    for envelope in envelopes {
        encode_bytes(envelope, &mut header);
    }
    encode_unsigned(5, &mut header);
    encode_bytes(&digest, &mut header);
    encode_unsigned(6, &mut header);
    encode_bytes(&authenticator, &mut header);
    Ok(EncodedPhysicalFileBundleV1(header))
}

/// Opaque schema-30 bytes. Structural construction alone is not HPKE success.
pub struct EncodedEncryptedFilePackageV1(pub(super) Vec<u8>);
impl EncodedEncryptedFilePackageV1 {
    /// Exact external encrypted-package bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl Debug for EncodedEncryptedFilePackageV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedEncryptedFilePackageV1([redacted])")
    }
}
/// Borrowed outer header/ciphertext, not authenticated metadata.
pub struct CanonicalEncryptedFilePackageV1<'a> {
    bytes: &'a [u8],
    handle: [u8; 16],
    expiry: u64,
    encapped: [u8; 32],
    ciphertext: &'a [u8],
    header_end: usize,
}
impl<'a> CanonicalEncryptedFilePackageV1<'a> {
    /// Exact canonical bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Unverified bundle handle.
    #[must_use]
    pub const fn bundle_handle(&self) -> [u8; 16] {
        self.handle
    }
    /// Unverified expiry.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry
    }
    /// Unverified public encapsulation.
    #[must_use]
    pub const fn encapsulated_key(&self) -> [u8; 32] {
        self.encapped
    }
    /// Ciphertext with authentication tag.
    #[must_use]
    pub const fn ciphertext(&self) -> &'a [u8] {
        self.ciphertext
    }
    pub(super) fn header_fields(&self) -> &[u8] {
        &self.bytes[1..self.header_end]
    }
}
impl Debug for CanonicalEncryptedFilePackageV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalEncryptedFilePackageV1([redacted])")
    }
}

pub(super) fn file_header(handle: [u8; 16], expiry: u64, encapped: [u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    start(6, 30, 8, &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_bytes(&handle, &mut bytes);
    encode_unsigned(3, &mut bytes);
    encode_unsigned(expiry, &mut bytes);
    encode_unsigned(4, &mut bytes);
    encode_bytes(&encapped, &mut bytes);
    bytes
}
/// Encodes the outer package without asserting the ciphertext authenticates.
/// # Errors
/// Rejects zero handle/expiry/encapsulation and invalid ciphertext size.
pub fn encode_encrypted_file_package_v1(
    handle: [u8; 16],
    expiry: u64,
    encapped: [u8; 32],
    ciphertext: &[u8],
) -> Result<EncodedEncryptedFilePackageV1, EndpointWireError> {
    if handle == [0; 16]
        || expiry == 0
        || encapped == [0; 32]
        || !(17..=MAX_FILE_CIPHERTEXT_BYTES_V1).contains(&ciphertext.len())
    {
        return Err(err());
    }
    let mut bytes = file_header(handle, expiry, encapped);
    encode_unsigned(5, &mut bytes);
    encode_bytes(ciphertext, &mut bytes);
    Ok(EncodedEncryptedFilePackageV1(bytes))
}
/// Parses schema 30 only. No legacy WBGF, path-frame or plaintext fallback.
/// # Errors
/// Rejects malformed/noncanonical headers and caller/field/whole-object bounds.
pub fn decode_canonical_encrypted_file_package_v1(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<CanonicalEncryptedFilePackageV1<'_>, EndpointWireError> {
    check_input(bytes, max_bytes, MAX_FILE_PACKAGE_BYTES_V1)?;
    let mut d = Decoder::new(bytes);
    prefix(&mut d, 6, 30, 8)?;
    d.key(2)?;
    let handle = d.fixed_bytes()?;
    d.key(3)?;
    let expiry = d.head(0)?;
    d.key(4)?;
    let encapped = d.fixed_bytes()?;
    let header_end = d.position;
    d.key(5)?;
    let ciphertext = d.bounded_bytes(MAX_FILE_CIPHERTEXT_BYTES_V1)?;
    if handle == [0; 16] || expiry == 0 || encapped == [0; 32] || ciphertext.len() < 17 {
        return Err(err());
    }
    d.finish()?;
    Ok(CanonicalEncryptedFilePackageV1 {
        bytes,
        handle,
        expiry,
        encapped,
        ciphertext,
        header_end,
    })
}

pub(super) struct FilePayload<'a> {
    pub(super) bundle: CanonicalPhysicalFileBundleV1<'a>,
    pub(super) operations: Vec<[u8; 32]>,
}
pub(super) fn decode_payload(bytes: &[u8]) -> Result<FilePayload<'_>, EndpointWireError> {
    check_input(bytes, MAX_FILE_PAYLOAD_BYTES_V1, MAX_FILE_PAYLOAD_BYTES_V1)?;
    let mut d = Decoder::new(bytes);
    prefix(&mut d, 4, 31, 8)?;
    d.key(2)?;
    let bundle = decode_canonical_physical_file_bundle_v1(
        d.bounded_bytes(MAX_FILE_PACKAGE_BYTES_V1)?,
        MAX_FILE_PACKAGE_BYTES_V1,
        MAX_FILE_ENVELOPES_V1,
    )?;
    d.key(3)?;
    let n = count(d.head(4)?, MAX_FILE_ENVELOPES_V1)?;
    if n != bundle.envelopes.len() {
        return Err(err());
    }
    let mut operations = Vec::with_capacity(n);
    for _ in 0..n {
        let operation = d.fixed_bytes::<32>()?;
        if operation == [0; 32] || operations.last().is_some_and(|last| *last >= operation) {
            return Err(err());
        }
        operations.push(operation);
    }
    d.finish()?;
    Ok(FilePayload { bundle, operations })
}
pub(super) fn encode_payload(
    bundle: &[u8],
    operations: &[[u8; 32]],
) -> Result<zeroize::Zeroizing<Vec<u8>>, EndpointWireError> {
    let parsed = decode_canonical_physical_file_bundle_v1(
        bundle,
        MAX_FILE_PACKAGE_BYTES_V1,
        MAX_FILE_ENVELOPES_V1,
    )?;
    if operations.len() != parsed.envelopes.len()
        || operations.contains(&[0; 32])
        || operations.windows(2).any(|p| p[0] >= p[1])
    {
        return Err(err());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    start(4, 31, 8, &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_head(2, bundle.len() as u64, &mut bytes);
    let total = bytes.len()
        + bundle.len()
        + 1
        + if operations.len() < 24 {
            1
        } else if operations.len() < 256 {
            2
        } else {
            3
        }
        + operations.len() * 34;
    if total > MAX_FILE_PAYLOAD_BYTES_V1 {
        return Err(err());
    }
    let additional = total - bytes.len();
    bytes.reserve(additional);
    bytes.extend_from_slice(bundle);
    encode_unsigned(3, &mut bytes);
    encode_head(4, operations.len() as u64, &mut bytes);
    for operation in operations {
        encode_bytes(operation, &mut bytes);
    }
    Ok(bytes)
}
