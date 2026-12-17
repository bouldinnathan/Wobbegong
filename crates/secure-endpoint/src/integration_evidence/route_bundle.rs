//! Signed route evidence encrypted to one explicit verified-contact device.
//! No native key access, persistent replay floor, probe, transport or send grant.
use super::route_bundle_wire::{self as wire, Binding, Header};
use super::{
    OlmOneTimePrekeyBundleV1, RouteAead, RouteKdf, RouteKem,
    decode_canonical_olm_one_time_prekey_v1, encode_canonical_olm_one_time_prekey_v1,
};
use crate::{ExpiryBucket, Lane, RecipientRoute};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, kem::Kem as KemTrait, setup_receiver,
    setup_sender_with_rng,
};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::fmt::{Debug, Display, Formatter};
use wobbegong_secure_identity::{
    DeviceId, IdentityRoot, ManifestHash, VerifiedContact, verify_device_authorization,
};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use zeroize::{Zeroize, Zeroizing};

pub use wire::{MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1, MAX_ROUTE_BUNDLE_PAYLOAD_BYTES_V1};
/// Authentication evidence cannot enable a production route or endpoint.
pub const PRODUCTION_ROUTE_BUNDLES_ENABLED: bool = false;
/// Maximum remaining lifetime at issuance/opening, in Unix-millisecond buckets.
/// Caller-observed evidence time is not a trusted clock or a replay witness.
pub const MAX_ROUTE_BUNDLE_LIFETIME_MS_V1: u64 = 300_000;
const INFO: &[u8] = b"wobbegong/route-bundle/info/v1\0";
const AAD: &[u8] = b"wobbegong/route-bundle/aad/v1\0";
const SIGN: &[u8] = b"wobbegong/route-bundle/authorization/v1\0";
const KEY: &[u8] = b"wobbegong/route-bundle/recipient-key/v1\0";
const COMMITMENT: &[u8] = b"wobbegong/route-bundle/commitment/v1\0";

/// Uniform content-free rejection; never includes keys, routes or parser input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteBundleError;
impl Display for RouteBundleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("route bundle rejected")
    }
}
impl std::error::Error for RouteBundleError {}

/// Explicit contact/history/device context. No constructor creates contact trust.
/// A verified contact is not a freshness witness; native callers must restore
/// and authenticate their own persisted pin and current histories separately.
pub struct RouteBundlePeerV1<'a> {
    root: IdentityRoot,
    history: &'a CanonicalIdentityHistoryV2,
    binding: Binding,
    key: [u8; 32],
}
impl<'a> RouteBundlePeerV1<'a> {
    /// Bind an existing contact to one currently active device in that history.
    /// # Errors
    /// Refuses a different root, missing/revoked device or invalid public key.
    pub fn new(
        contact: VerifiedContact,
        history: &'a CanonicalIdentityHistoryV2,
        device: DeviceId,
    ) -> Result<Self, RouteBundleError> {
        Self::from_pinned_root(contact.identity_root(), history, device)
    }

    // Private data binding after storage authentication. No fresh contact token.
    pub(super) fn from_pinned_root(
        root: IdentityRoot,
        history: &'a CanonicalIdentityHistoryV2,
        device: DeviceId,
    ) -> Result<Self, RouteBundleError> {
        let (binding, key) = endpoint(history, device)?;
        if binding.root != root {
            return Err(RouteBundleError);
        }
        Ok(Self {
            root,
            history,
            binding,
            key,
        })
    }
}

/// Exact schema-9 encrypted bytes. No plaintext route or signature is exposed.
pub struct EncodedRouteBundleV1(Vec<u8>);
impl EncodedRouteBundleV1 {
    #[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
    pub(super) fn native_backing_bytes(&self) -> Result<usize, super::EndpointError> {
        self.0
            .capacity()
            .checked_add(64)
            .ok_or(super::EndpointError::EnvelopeBounds)
    }

    // Only the fixed issuer ledger may reconstruct retained encrypted output.
    // Canonical parsing is structural; the caller must authenticate its AEAD record.
    pub(super) fn retained(bytes: Vec<u8>) -> Result<Self, RouteBundleError> {
        wire::decode_outer(&bytes, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1)
            .map_err(|_| RouteBundleError)?;
        Ok(Self(bytes))
    }
    /// Carrier-independent encrypted exchange bytes; not a sealed DM envelope.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
/// Borrowed canonical schema-9 structure. Parsing does not authenticate anything.
pub struct CanonicalRouteBundleV1<'a>(&'a [u8]);
impl<'a> CanonicalRouteBundleV1<'a> {
    /// Exact received bytes, never normalized or re-encoded by the parser.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}
/// Parse only the immutable outer schema, including historical structural inputs.
/// # Errors
/// Refuses unsupported schema/profile, bounds, noncanonical or trailing bytes.
pub fn decode_canonical_route_bundle_v1(
    bytes: &[u8],
    limit: usize,
) -> Result<CanonicalRouteBundleV1<'_>, super::EndpointWireError> {
    wire::decode_outer(bytes, limit)?;
    Ok(CanonicalRouteBundleV1(bytes))
}

/// Cryptographically opened route for the named recipient and exact manifests.
/// Nonconstructible and noncloneable; it grants no persistence or sending right.
/// Reopening a valid bundle is allowed here. A persisted epoch/conflict floor,
/// trusted time, current custody, privacy policy and explicit intent remain required.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::AuthenticatedRouteBundleV1;
/// fn duplicate(r: &AuthenticatedRouteBundleV1) -> AuthenticatedRouteBundleV1 { r.clone() }
/// ```
pub struct AuthenticatedRouteBundleV1 {
    route: RecipientRoute,
    bootstrap: Option<OlmOneTimePrekeyBundleV1>,
    issuer: Binding,
    recipient: Binding,
    commitment: [u8; 32],
}
impl AuthenticatedRouteBundleV1 {
    /// Authenticated return route to the issuing device, not permission to probe it.
    #[must_use]
    pub const fn route(&self) -> &RecipientRoute {
        &self.route
    }
    /// Optional independently signed bootstrap material; not remote key consumption.
    #[must_use]
    pub const fn bootstrap_prekey(&self) -> Option<&OlmOneTimePrekeyBundleV1> {
        self.bootstrap.as_ref()
    }
    /// Contact root whose active device signed this bundle.
    #[must_use]
    pub const fn issuer_identity(&self) -> IdentityRoot {
        self.issuer.root
    }
    /// Exact signer manifest, not a claim of latest remote membership.
    #[must_use]
    pub const fn issuer_manifest(&self) -> ManifestHash {
        self.issuer.manifest
    }
    /// Account allowed to decrypt and use this routing context.
    #[must_use]
    pub const fn recipient_identity(&self) -> IdentityRoot {
        self.recipient.root
    }
    /// Exact intended local device, authenticated independently of HPKE success.
    #[must_use]
    pub const fn recipient_device(&self) -> DeviceId {
        self.recipient.device
    }
    /// Exact intended local manifest; enrollment requires a newly bound bundle.
    #[must_use]
    pub const fn recipient_manifest(&self) -> ManifestHash {
        self.recipient.manifest
    }
    /// Deterministic signed-content commitment, independent of HPKE randomness.
    /// Future persistence must reject a conflicting commitment at the same epoch.
    #[must_use]
    pub const fn commitment(&self) -> [u8; 32] {
        self.commitment
    }
}
macro_rules! redacted {
    ($($ty:ty),+ $(,)?) => {$(impl Debug for $ty {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { f.write_str(concat!(stringify!($ty), "([redacted])")) }
    })+};
}
redacted!(
    RouteBundlePeerV1<'_>,
    EncodedRouteBundleV1,
    CanonicalRouteBundleV1<'_>,
    AuthenticatedRouteBundleV1
);

fn endpoint(
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
) -> Result<(Binding, [u8; 32]), RouteBundleError> {
    let manifest = history.current_manifest().manifest();
    let record = manifest.device(device).ok_or(RouteBundleError)?;
    let key = record.credential().keys().route_prekey_x25519();
    if record.is_revoked() || device.to_bytes() == [0; 32] || key == [0; 32] {
        return Err(RouteBundleError);
    }
    <RouteKem as KemTrait>::PublicKey::from_bytes(&key).map_err(|_| RouteBundleError)?;
    Ok((
        Binding {
            root: manifest.identity_root(),
            device,
            generation: manifest.generation(),
            manifest: manifest.manifest_hash(),
        },
        key,
    ))
}
fn recipient_key(binding: Binding, key: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(KEY);
    hash.update(binding.root.to_bytes());
    hash.update(binding.device.to_bytes());
    hash.update(binding.generation.to_be_bytes());
    hash.update(binding.manifest.to_bytes());
    hash.update(key);
    hash.finalize().into()
}
fn live(expiry: ExpiryBucket, current: ExpiryBucket) -> bool {
    expiry
        .get()
        .checked_sub(current.get())
        .is_some_and(|remaining| (1..=MAX_ROUTE_BUNDLE_LIFETIME_MS_V1).contains(&remaining))
}
fn context(h: &Header) -> Vec<u8> {
    let mut out = INFO.to_vec();
    for id in [9u16, 32, 1, 4, 0x20, 1, 1] {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out.push(0xa6);
    out.extend_from_slice(&wire::header_fields(h));
    out
}
fn aad(h: &Header, enc: &[u8; 32]) -> Vec<u8> {
    let mut out = AAD.to_vec();
    out.push(0xa6);
    out.extend_from_slice(&wire::header_fields(h));
    out.extend_from_slice(enc);
    out
}
fn statement(h: &Header, fields: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(SIGN.to_vec());
    out.push(0xa6);
    out.extend_from_slice(&wire::header_fields(h));
    out.push(0xad);
    out.extend_from_slice(fields);
    out
}
// Same pinned hpke 0.14 X25519 single-draw contract as file-package evidence.
pub(super) struct OneDraw {
    bytes: Zeroizing<[u8; 32]>,
    consumed: bool,
}
#[cfg(feature = "native-linux-integration-evidence")]
impl OneDraw {
    pub(super) fn from_system() -> Result<Self, RouteBundleError> {
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| RouteBundleError)?;
        Ok(Self {
            bytes,
            consumed: false,
        })
    }

    pub(super) const fn consumed(&self) -> bool {
        self.consumed
    }
}
impl hpke::rand_core::TryRng for OneDraw {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("route HPKE entropy contract changed")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("route HPKE entropy contract changed")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(
            !self.consumed && dst.len() == 32,
            "route HPKE entropy contract changed"
        );
        self.consumed = true;
        dst.copy_from_slice(self.bytes.as_ref());
        self.bytes.zeroize();
        Ok(())
    }
}
impl hpke::rand_core::TryCryptoRng for OneDraw {}

fn seal_payload(
    h: &Header,
    plain: &[u8],
    public: [u8; 32],
    mut fill: impl FnMut(&mut [u8]) -> Result<(), RouteBundleError>,
) -> Result<EncodedRouteBundleV1, RouteBundleError> {
    if plain.is_empty() || plain.len() > MAX_ROUTE_BUNDLE_PAYLOAD_BYTES_V1 {
        return Err(RouteBundleError);
    }
    let public =
        <RouteKem as KemTrait>::PublicKey::from_bytes(&public).map_err(|_| RouteBundleError)?;
    let mut entropy = OneDraw {
        bytes: Zeroizing::new([0; 32]),
        consumed: false,
    };
    fill(entropy.bytes.as_mut())?;
    let (enc, mut sender) = setup_sender_with_rng::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public,
        &context(h),
        &mut entropy,
    )
    .map_err(|_| RouteBundleError)?;
    if !entropy.consumed {
        return Err(RouteBundleError);
    }
    let enc: [u8; 32] = enc
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| RouteBundleError)?;
    let ciphertext = sender
        .seal(plain, &aad(h, &enc))
        .map_err(|_| RouteBundleError)?;
    let mut combined = enc.to_vec();
    combined.extend_from_slice(&ciphertext);
    Ok(EncodedRouteBundleV1(wire::encode_outer(h, &combined)))
}

/// Sign one current device's route and encrypt it to an explicit contact device.
/// Portable evidence accepts caller-custodied signing material and time. It neither
/// extracts native secrets nor issues/persists route epochs or bootstrap keys.
/// # Errors
/// Refuses wrong signer/route/device, self-contact, invalid or expired bootstrap,
/// expiry, RNG, bounds and HPKE failures. No carrier or repository is accessed.
pub fn seal_route_bundle_for_evidence_v1(
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    authorization: &SigningKey,
    recipient: &RouteBundlePeerV1<'_>,
    route: &RecipientRoute,
    bootstrap: Option<&OlmOneTimePrekeyBundleV1>,
    current: ExpiryBucket,
) -> Result<EncodedRouteBundleV1, RouteBundleError> {
    seal_committed(
        history,
        device,
        authorization,
        recipient,
        route,
        bootstrap,
        current,
    )
    .map(|(bundle, _)| bundle)
}

pub(super) fn seal_committed(
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    authorization: &SigningKey,
    recipient: &RouteBundlePeerV1<'_>,
    route: &RecipientRoute,
    bootstrap: Option<&OlmOneTimePrekeyBundleV1>,
    current: ExpiryBucket,
) -> Result<(EncodedRouteBundleV1, [u8; 32]), RouteBundleError> {
    let (header, plain) = signed_payload(
        history,
        device,
        authorization,
        recipient,
        route,
        bootstrap,
        current,
    )?;
    let commitment = content_commitment(&header, &plain);
    let bundle = seal_payload(&header, &plain, recipient.key, |bytes| {
        getrandom::fill(bytes).map_err(|_| RouteBundleError)
    })?;
    Ok((bundle, commitment))
}

pub(super) fn issuer_commitment(
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    authorization: &SigningKey,
    recipient: &RouteBundlePeerV1<'_>,
    route: &RecipientRoute,
    bootstrap: Option<&OlmOneTimePrekeyBundleV1>,
    current: ExpiryBucket,
) -> Result<[u8; 32], RouteBundleError> {
    let (header, plain) = signed_payload(
        history,
        device,
        authorization,
        recipient,
        route,
        bootstrap,
        current,
    )?;
    Ok(content_commitment(&header, &plain))
}

fn signed_payload(
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    authorization: &SigningKey,
    recipient: &RouteBundlePeerV1<'_>,
    route: &RecipientRoute,
    bootstrap: Option<&OlmOneTimePrekeyBundleV1>,
    current: ExpiryBucket,
) -> Result<(Header, Zeroizing<Vec<u8>>), RouteBundleError> {
    let (issuer, key) = endpoint(history, device)?;
    let manifest = history.current_manifest().manifest();
    let record = manifest.device(device).ok_or(RouteBundleError)?;
    if issuer.root == recipient.binding.root
        || route.recipient_device() != device
        || route.recipient_prekey() != key
        || !live(route.expiry(), current)
        || record.credential().keys().authorization_ed25519()
            != authorization.verifying_key().to_bytes()
    {
        return Err(RouteBundleError);
    }
    let prekey = match bootstrap {
        None => Vec::new(),
        Some(bundle) => {
            if bundle.recipient_device() != device || bundle.expiry() < route.expiry() {
                return Err(RouteBundleError);
            }
            let binding = super::authorize_recipient_device(
                manifest,
                device,
                record.credential().keys().olm_curve25519(),
                key,
            )
            .map_err(|_| RouteBundleError)?;
            super::validate_prekey_bundle(manifest, bundle, binding)
                .map_err(|_| RouteBundleError)?;
            encode_canonical_olm_one_time_prekey_v1(bundle)
                .map_err(|_| RouteBundleError)?
                .as_bytes()
                .to_vec()
        }
    };
    let h = Header {
        recipient_key: recipient_key(recipient.binding, recipient.key),
        epoch: route.route_epoch(),
        direction: route.direction(),
        expiry: route.expiry(),
    };
    let fields = wire::payload_fields(issuer, recipient.binding, route.route_handle(), &prekey);
    let signature = authorization.sign(&statement(&h, &fields)).to_bytes();
    let plain = wire::encode_payload(&fields, signature);
    Ok((h, plain))
}

fn content_commitment(header: &Header, plain: &[u8]) -> [u8; 32] {
    let mut commitment = Sha256::new();
    commitment.update(COMMITMENT);
    commitment.update([0xa6]);
    commitment.update(wire::header_fields(header));
    commitment.update(plain);
    commitment.finalize().into()
}

/// Decrypt and authenticate one contact device's route for this exact recipient.
/// The raw key and history are portable evidence inputs, not a native custody API.
/// No epoch floor or trusted clock is stored, and repeated opening is allowed.
/// # Errors
/// Rejects wrong recipient/key/issuer/history, revoked devices, expiry, malformed
/// encoding, unauthenticated HPKE, bad device signature and invalid bootstrap.
pub fn open_route_bundle_for_evidence_v1(
    bytes: &[u8],
    local: &CanonicalIdentityHistoryV2,
    local_device: DeviceId,
    local_route_private: &[u8; 32],
    issuer: &RouteBundlePeerV1<'_>,
    current: ExpiryBucket,
) -> Result<AuthenticatedRouteBundleV1, RouteBundleError> {
    let outer = wire::decode_outer(bytes, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1)
        .map_err(|_| RouteBundleError)?;
    let h = &outer.header;
    let (recipient, key) = endpoint(local, local_device)?;
    if recipient.root == issuer.binding.root
        || !live(h.expiry, current)
        || h.recipient_key != recipient_key(recipient, key)
        || !(49..=MAX_ROUTE_BUNDLE_PAYLOAD_BYTES_V1 + 48).contains(&outer.combined.len())
    {
        return Err(RouteBundleError);
    }
    let private = <RouteKem as KemTrait>::PrivateKey::from_bytes(local_route_private)
        .map_err(|_| RouteBundleError)?;
    if RouteKem::sk_to_pk(&private).to_bytes().as_slice() != key {
        return Err(RouteBundleError);
    }
    let enc: [u8; 32] = outer.combined[..32]
        .try_into()
        .map_err(|_| RouteBundleError)?;
    let encapsulated =
        <RouteKem as KemTrait>::EncappedKey::from_bytes(&enc).map_err(|_| RouteBundleError)?;
    let mut receiver = setup_receiver::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &private,
        &encapsulated,
        &context(h),
    )
    .map_err(|_| RouteBundleError)?;
    let plain = Zeroizing::new(
        receiver
            .open(&outer.combined[32..], &aad(h, &enc))
            .map_err(|_| RouteBundleError)?,
    );
    let payload = wire::decode_payload(&plain).map_err(|_| RouteBundleError)?;
    if payload.issuer != issuer.binding || payload.recipient != recipient {
        return Err(RouteBundleError);
    }
    verify_device_authorization(
        issuer.history.current_manifest().manifest(),
        issuer.binding.device,
        &statement(h, payload.signed_fields),
        payload.signature,
    )
    .map_err(|_| RouteBundleError)?;
    let route = RecipientRoute::from_parts(
        issuer.binding.device,
        issuer.key,
        h.epoch,
        h.direction,
        payload.handle,
        Lane::Standard,
        h.expiry,
    )
    .map_err(|_| RouteBundleError)?;
    let bootstrap = if payload.prekey.is_empty() {
        None
    } else {
        let bundle = decode_canonical_olm_one_time_prekey_v1(payload.prekey, 512)
            .map_err(|_| RouteBundleError)?
            .to_bundle();
        if bundle.recipient_device() != issuer.binding.device || bundle.expiry() < h.expiry {
            return Err(RouteBundleError);
        }
        super::bootstrap_wire::verify_pinned_prekey(issuer.root, issuer.history, &bundle, current)
            .map_err(|_| RouteBundleError)?;
        Some(bundle)
    };
    let commitment = content_commitment(h, &plain);
    Ok(AuthenticatedRouteBundleV1 {
        route,
        bootstrap,
        issuer: payload.issuer,
        recipient,
        commitment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const VECTORS: &str =
        include_str!("../../../../docs/schemas/secure-v1/vectors/route-bundle-v1.json");
    fn field<'a>(text: &'a str, key: &str) -> &'a str {
        let prefix = format!("\"{key}\": ");
        text.lines()
            .map(str::trim)
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap()
            .trim_end_matches(',')
            .trim_matches('"')
    }
    fn hex(text: &str) -> Vec<u8> {
        assert!(text.len() <= 18000 && text.len().is_multiple_of(2));
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }
    fn cases() -> impl Iterator<Item = &'static str> {
        VECTORS.split("    {\n").skip(1)
    }
    #[test]
    fn exact_published_route_vectors_preserve_canonical_bytes_and_statement() {
        let mut count = 0;
        for row in cases() {
            let schema: u16 = field(row, "schema").parse().unwrap();
            let bytes = hex(field(row, "hex"));
            let accepts = field(row, "accept") == "true";
            let result = if schema == 9 {
                wire::decode_outer(&bytes, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1).map(|outer| {
                    assert_eq!(wire::encode_outer(&outer.header, outer.combined), bytes);
                })
            } else {
                wire::decode_payload(&bytes).map(|payload| {
                    let fields = wire::payload_fields(
                        payload.issuer,
                        payload.recipient,
                        payload.handle,
                        payload.prekey,
                    );
                    assert_eq!(fields.as_slice(), payload.signed_fields);
                    assert_eq!(
                        wire::encode_payload(&fields, payload.signature).as_slice(),
                        bytes
                    );
                })
            };
            assert_eq!(result.is_ok(), accepts, "published structural expectation");
            if accepts {
                for end in 0..bytes.len() {
                    let rejected = if schema == 9 {
                        wire::decode_outer(&bytes[..end], MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1)
                            .is_err()
                    } else {
                        wire::decode_payload(&bytes[..end]).is_err()
                    };
                    assert!(rejected, "every truncated object must refuse");
                }
            }
            count += 1;
        }
        assert_eq!(count, 25);
        let outer = hex(field(cases().next().unwrap(), "hex"));
        let outer = wire::decode_outer(&outer, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1).unwrap();
        let payload = hex(field(cases().nth(2).unwrap(), "hex"));
        let payload = wire::decode_payload(&payload).unwrap();
        assert_eq!(
            statement(&outer.header, payload.signed_fields).as_slice(),
            hex(field(VECTORS, "signature_preimage"))
        );
        assert_eq!(context(&outer.header), hex(field(VECTORS, "info")));
        assert_eq!(aad(&outer.header, &[26; 32]), hex(field(VECTORS, "aad")));
        let public: [u8; 32] = hex(field(VECTORS, "authorization_public_key"))
            .try_into()
            .unwrap();
        let signature: [u8; 64] = hex(field(VECTORS, "signature")).try_into().unwrap();
        assert_eq!(signature, payload.signature);
        ed25519_dalek::VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify_strict(
                &statement(&outer.header, payload.signed_fields),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .unwrap();
    }
    #[test]
    fn route_entropy_failure_and_caller_bounds_refuse_without_fallback() {
        let now = ExpiryBucket::new(800).unwrap();
        assert!(!live(now, now));
        assert!(!live(ExpiryBucket::new(799).unwrap(), now));
        assert!(live(ExpiryBucket::new(300_800).unwrap(), now));
        assert!(!live(ExpiryBucket::new(300_801).unwrap(), now));
        assert!(!live(ExpiryBucket::new(u64::MAX).unwrap(), now));
        let bytes = hex(field(cases().next().unwrap(), "hex"));
        let outer = wire::decode_outer(&bytes, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1).unwrap();
        assert!(decode_canonical_route_bundle_v1(&bytes, 0).is_err());
        assert!(
            decode_canonical_route_bundle_v1(&bytes, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1 + 1)
                .is_err()
        );
        assert!(decode_canonical_route_bundle_v1(&bytes, bytes.len() - 1).is_err());
        let private = <RouteKem as KemTrait>::PrivateKey::from_bytes(&[4; 32]).unwrap();
        let public: [u8; 32] = RouteKem::sk_to_pk(&private)
            .to_bytes()
            .as_slice()
            .try_into()
            .unwrap();
        let plain = hex(field(cases().nth(2).unwrap(), "hex"));
        let mut draws = 0;
        assert!(
            seal_payload(&outer.header, &plain, public, |_| {
                draws += 1;
                Err(RouteBundleError)
            })
            .is_err()
        );
        assert_eq!(draws, 1);
        assert!(
            seal_payload(&outer.header, &vec![1; 1025], public, |_| panic!(
                "oversized input reached entropy"
            ))
            .is_err()
        );
        let mut draw = OneDraw {
            bytes: Zeroizing::new([42; 32]),
            consumed: false,
        };
        let mut destination = [0; 32];
        hpke::rand_core::TryRng::try_fill_bytes(&mut draw, &mut destination).unwrap();
        assert_eq!(destination, [42; 32]);
        assert!(draw.consumed);
        assert_eq!(*draw.bytes, [0; 32]);
    }
}
