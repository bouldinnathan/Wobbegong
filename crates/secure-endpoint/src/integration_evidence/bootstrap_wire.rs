//! Canonical public bootstrap records. Parsing is never contact/prekey trust.
use super::cbor::{Decoder, EndpointWireError, EndpointWireErrorCode, check_input};
use super::{OlmOneTimePrekeyBundleV1, encode_bytes, encode_head, encode_unsigned};
use crate::ExpiryBucket;
use std::fmt::{Debug, Formatter};
use wobbegong_secure_identity::{
    DeviceId, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, ManifestHash,
};

/// Complete registered schema-6 ceiling (one map, fifteen CBOR items).
pub const MAX_CONTACT_INVITE_BYTES_V1: usize = 512;
/// Complete registered schema-29 ceiling (one map, twenty-one CBOR items).
pub const MAX_OLM_ONE_TIME_PREKEY_BYTES_V1: usize = 512;

/// Explicit bounded input to native invite issuance, never an arbitrary signer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContactInviteRequestV1 {
    current: ExpiryBucket,
    expiry: ExpiryBucket,
    direction: InviteDirectionV1,
}
impl ContactInviteRequestV1 {
    /// Requests fresh endpoint-generated material with a caller-selected lifetime.
    /// # Errors
    /// Refuses an expiry not strictly later than the supplied current bucket.
    pub fn new(
        current: ExpiryBucket,
        expiry: ExpiryBucket,
        direction: InviteDirectionV1,
    ) -> Result<Self, crate::EndpointError> {
        if expiry <= current {
            return Err(crate::EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            current,
            expiry,
            direction,
        })
    }
    /// Caller-supplied time, not a trusted clock or stored replay floor.
    #[must_use]
    pub const fn current_bucket(self) -> ExpiryBucket {
        self.current
    }
    /// Signed expiry; renewal requires another explicit issuance operation.
    #[must_use]
    pub const fn expiry_bucket(self) -> ExpiryBucket {
        self.expiry
    }
    /// Signed ceremony direction.
    #[must_use]
    pub const fn direction(self) -> InviteDirectionV1 {
        self.direction
    }
}

impl OlmOneTimePrekeyBundleV1 {
    /// Claimed recipient root; not contact trust.
    #[must_use]
    pub const fn recipient_identity(&self) -> IdentityRoot {
        self.recipient_identity
    }
    /// Claimed recipient device; not membership authority.
    #[must_use]
    pub const fn recipient_device(&self) -> DeviceId {
        self.recipient_device
    }
    /// Claimed identity-history generation.
    #[must_use]
    pub const fn manifest_generation(&self) -> u64 {
        self.manifest_generation
    }
    /// Claimed current manifest hash; not a rollback witness.
    #[must_use]
    pub const fn manifest_hash(&self) -> ManifestHash {
        self.manifest_hash
    }
    /// Public Olm identity key; never account secret material.
    #[must_use]
    pub const fn olm_identity_key(&self) -> [u8; 32] {
        self.olm_identity_key
    }
    /// Public one-time key; consumption is separately persisted by its owner.
    #[must_use]
    pub const fn one_time_key(&self) -> [u8; 32] {
        self.one_time_key
    }
    /// Signed public prekey expiry.
    #[must_use]
    pub const fn expiry(&self) -> ExpiryBucket {
        self.expiry
    }
    /// Public device signature, not a signing capability.
    #[must_use]
    pub const fn authorization_signature(&self) -> [u8; 64] {
        self.authorization_signature
    }
}

/// Authenticates a decoded public prekey against an explicitly pinned contact/history.
///
/// This never pins a history or proves network freshness. Sending repeats these
/// checks and atomically binds the retained session; verification alone sends nothing.
/// # Errors
/// Refuses wrong root/device/manifest/Olm key, revocation, expiry and bad signature.
pub fn verify_olm_one_time_prekey_v1(
    contact: wobbegong_secure_identity::VerifiedContact,
    history: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
    bundle: &OlmOneTimePrekeyBundleV1,
    current: ExpiryBucket,
) -> Result<(), crate::EndpointError> {
    verify_pinned_prekey(contact.identity_root(), history, bundle, current)
}

// The internal stored-route path has authenticated an actual pin, not a newly
// completed human ceremony. Keep identical root/membership/expiry/signature checks.
pub(super) fn verify_pinned_prekey(
    root: wobbegong_secure_identity::IdentityRoot,
    history: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
    bundle: &OlmOneTimePrekeyBundleV1,
    current: ExpiryBucket,
) -> Result<(), crate::EndpointError> {
    let manifest = history.current_manifest().manifest();
    if root != manifest.identity_root() || bundle.expiry <= current {
        return Err(crate::EndpointError::AuthorizationRejected);
    }
    let record = manifest
        .device(bundle.recipient_device)
        .ok_or(crate::EndpointError::AuthorizationRejected)?;
    let binding = super::authorize_recipient_device(
        manifest,
        bundle.recipient_device,
        bundle.olm_identity_key,
        record.credential().keys().route_prekey_x25519(),
    )
    .map_err(|_| crate::EndpointError::AuthorizationRejected)?;
    super::validate_prekey_bundle(manifest, bundle, binding)
}

/// Owned canonical public invite. Contains ceremony material, not a private key.
pub struct EncodedContactInviteV1(Vec<u8>);
impl EncodedContactInviteV1 {
    /// Borrows exact canonical ceremony bytes; not a carrier envelope.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl Debug for EncodedContactInviteV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedContactInviteV1([redacted])")
    }
}
/// Borrowed canonical schema-6 invite, not a verified contact.
pub struct CanonicalContactInviteV1<'a> {
    bytes: &'a [u8],
    invite: ExpiringContactInviteV1,
}
impl<'a> CanonicalContactInviteV1<'a> {
    /// Borrows the exact accepted bytes without normalization.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Copies signed-but-unverified fields for an explicit verification ceremony.
    #[must_use]
    pub fn to_invite(&self) -> ExpiringContactInviteV1 {
        self.invite.clone()
    }
}
impl Debug for CanonicalContactInviteV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalContactInviteV1([redacted])")
    }
}
/// Owned canonical schema-29 public prekey. Never a private Olm account pickle.
pub struct EncodedOlmOneTimePrekeyV1(Vec<u8>);
impl EncodedOlmOneTimePrekeyV1 {
    /// Borrows public prekey bytes; network carriage still requires encryption.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
impl Debug for EncodedOlmOneTimePrekeyV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedOlmOneTimePrekeyV1([redacted])")
    }
}
/// Borrowed canonical public prekey; signature and current history remain unverified.
pub struct CanonicalOlmOneTimePrekeyV1<'a> {
    bytes: &'a [u8],
    bundle: OlmOneTimePrekeyBundleV1,
}
impl<'a> CanonicalOlmOneTimePrekeyV1<'a> {
    /// Borrows exact schema-29 bytes, never reinterpreted schema-7 native data.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
    /// Copies fields for the endpoint's existing manifest/prekey verification.
    #[must_use]
    pub fn to_bundle(&self) -> OlmOneTimePrekeyBundleV1 {
        self.bundle.clone()
    }
}
impl Debug for CanonicalOlmOneTimePrekeyV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("CanonicalOlmOneTimePrekeyV1([redacted])")
    }
}
fn uint(key: u64, value: u64, out: &mut Vec<u8>) {
    encode_unsigned(key, out);
    encode_unsigned(value, out);
}
fn bytes(key: u64, value: &[u8], out: &mut Vec<u8>) {
    encode_unsigned(key, out);
    encode_bytes(value, out);
}
fn invalid() -> EndpointWireError {
    EndpointWireError::new(EndpointWireErrorCode::InvalidField)
}
fn header(
    data: &[u8],
    max: usize,
    schema: u64,
    count: u64,
    profile: u64,
) -> Result<Decoder<'_>, EndpointWireError> {
    check_input(data, max, 512)?;
    let mut d = Decoder::new(data);
    if d.head(5)? != count {
        return Err(EndpointWireError::new(
            EndpointWireErrorCode::MalformedEncoding,
        ));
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
    Ok(d)
}

/// Encodes exact schema 6/profile 4 without authenticating its signature.
#[must_use]
pub fn encode_canonical_contact_invite_v1(
    invite: &ExpiringContactInviteV1,
) -> EncodedContactInviteV1 {
    let mut out = Vec::with_capacity(152);
    encode_head(5, 7, &mut out);
    uint(0, 6, &mut out);
    uint(1, 4, &mut out);
    bytes(2, &invite.identity_root().to_bytes(), &mut out);
    bytes(3, &invite.material(), &mut out);
    uint(4, invite.expiry_bucket(), &mut out);
    uint(5, u64::from(invite.direction().wire_value()), &mut out);
    bytes(6, &invite.signature(), &mut out);
    EncodedContactInviteV1(out)
}
/// Parses canonical schema 6. This does not verify expiry, direction or contact trust.
/// # Errors
/// Refuses limits, alternate encoding, unknown schema/profile/keys, zero fields,
/// invalid root encoding and trailing bytes before authentication is attempted.
pub fn decode_canonical_contact_invite_v1(
    data: &[u8],
    max: usize,
) -> Result<CanonicalContactInviteV1<'_>, EndpointWireError> {
    let mut d = header(data, max, 6, 7, 4)?;
    d.key(2)?;
    let root = IdentityRoot::from_bytes(d.fixed_bytes()?).map_err(|_| invalid())?;
    d.key(3)?;
    let material = d.fixed_bytes()?;
    d.key(4)?;
    let expiry = d.head(0)?;
    d.key(5)?;
    let direction = InviteDirectionV1::from_wire(u8::try_from(d.head(0)?).map_err(|_| invalid())?)
        .map_err(|_| invalid())?;
    d.key(6)?;
    let signature = d.fixed_bytes()?;
    d.finish()?;
    let invite =
        ExpiringContactInviteV1::from_signed_parts(root, material, expiry, direction, signature)
            .map_err(|_| invalid())?;
    Ok(CanonicalContactInviteV1 {
        bytes: data,
        invite,
    })
}

/// Encodes explicit fields as schema 29; schema 7 remains opaque native bytes.
/// # Errors
/// Refuses a zero device identifier; existing bundle construction enforces other fields.
pub fn encode_canonical_olm_one_time_prekey_v1(
    value: &OlmOneTimePrekeyBundleV1,
) -> Result<EncodedOlmOneTimePrekeyV1, EndpointWireError> {
    if value.recipient_device.to_bytes() == [0; 32] {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(263);
    encode_head(5, 10, &mut out);
    uint(0, 29, &mut out);
    uint(1, 2, &mut out);
    bytes(2, &value.recipient_identity.to_bytes(), &mut out);
    bytes(3, &value.recipient_device.to_bytes(), &mut out);
    uint(4, value.manifest_generation, &mut out);
    bytes(5, &value.manifest_hash.to_bytes(), &mut out);
    bytes(6, &value.olm_identity_key, &mut out);
    bytes(7, &value.one_time_key, &mut out);
    uint(8, value.expiry.get(), &mut out);
    bytes(9, &value.authorization_signature, &mut out);
    Ok(EncodedOlmOneTimePrekeyV1(out))
}
/// Parses one bounded canonical schema-29 record without verifying its signature.
///
/// Sending still verifies the complete current manifest, pinned contact, expiry,
/// recipient/device binding and existing prekey authorization statement.
/// # Errors
/// Refuses limits, malformed/noncanonical data, unknown IDs and zero fixed fields.
pub fn decode_canonical_olm_one_time_prekey_v1(
    data: &[u8],
    max: usize,
) -> Result<CanonicalOlmOneTimePrekeyV1<'_>, EndpointWireError> {
    let mut d = header(data, max, 29, 10, 2)?;
    d.key(2)?;
    let root = IdentityRoot::from_bytes(d.fixed_bytes()?).map_err(|_| invalid())?;
    d.key(3)?;
    let device = d.fixed_bytes()?;
    if device == [0; 32] {
        return Err(invalid());
    }
    d.key(4)?;
    let generation = d.head(0)?;
    d.key(5)?;
    let hash = ManifestHash::from_bytes(d.fixed_bytes()?);
    d.key(6)?;
    let identity = d.fixed_bytes()?;
    d.key(7)?;
    let one_time = d.fixed_bytes()?;
    d.key(8)?;
    let expiry = ExpiryBucket::new(d.head(0)?).map_err(|_| invalid())?;
    d.key(9)?;
    let signature = d.fixed_bytes()?;
    d.finish()?;
    let bundle = OlmOneTimePrekeyBundleV1::from_signed_parts(
        root,
        DeviceId::from_bytes(device),
        generation,
        hash,
        identity,
        one_time,
        expiry,
        signature,
    )
    .map_err(|_| invalid())?;
    Ok(CanonicalOlmOneTimePrekeyV1 {
        bytes: data,
        bundle,
    })
}
