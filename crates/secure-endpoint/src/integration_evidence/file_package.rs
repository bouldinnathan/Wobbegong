//! Evidence-only file HPKE composition, without filesystem or receive authority.
use super::file_wire::{decode_payload, encode_payload, file_header};
use super::{
    CanonicalPhysicalFileBundleV1, CarrierOperationId, EncodedEncryptedFilePackageV1, ExpiryBucket,
    MAX_FILE_ENVELOPES_V1, MAX_FILE_PACKAGE_BYTES_V1, RecipientRoute, RouteAead, RouteKdf,
    RouteKem, SealedSubmission, carrier_submission, decode_canonical_encrypted_file_package_v1,
    decode_canonical_physical_file_bundle_v1, encode_canonical_physical_file_bundle_v1,
    encode_encrypted_file_package_v1,
};
use hmac::{Hmac, Mac};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, kem::Kem as KemTrait, setup_receiver,
    setup_sender_with_rng,
};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use zeroize::{Zeroize, Zeroizing};

/// No product file-package constructor, transport or native unlock is enabled.
pub const PRODUCTION_ENCRYPTED_FILE_PACKAGE_ENABLED: bool = false;
const INFO: &[u8] = b"wobbegong/file-package/info/v1\0";
const AAD: &[u8] = b"wobbegong/file-package/aad/v1\0";
const EXPORT: &[u8] = b"wobbegong/file-package/manifest-key/v1\0";
const DIGEST: &[u8] = b"wobbegong/file-bundle/digest/v1\0";
const AUTH: &[u8] = b"wobbegong/file-bundle/auth/v1\0";

/// Uniform content-free rejection, including entropy, route, wire and HPKE errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilePackageError;
impl Display for FilePackageError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("encrypted file package rejected")
    }
}
impl Error for FilePackageError {}

/// Opened opaque submissions only: no plaintext, sender authentication or delivery.
pub struct OpenedEncryptedFilePackageV1(Vec<SealedSubmission>);
impl OpenedEncryptedFilePackageV1 {
    /// Pass candidates through the normal authenticated, atomic endpoint receive.
    /// Opening this container alone does not authorize any message or ACK.
    #[must_use]
    pub fn submissions(&self) -> &[SealedSubmission] {
        &self.0
    }
}
impl Debug for OpenedEncryptedFilePackageV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenedEncryptedFilePackageV1([redacted])")
    }
}

// Pinned hpke 0.14 X25519 setup consumes one 32-byte IKM draw. Acquire it
// fallibly first; never wrap getrandom in the library's panic-on-error adapter.
// A dependency changing this contract fails closed with a fixed invariant panic,
// never a second draw, repeated bytes or a deterministic production fallback.
struct OneDraw {
    bytes: Zeroizing<[u8; 32]>,
    consumed: bool,
}
impl hpke::rand_core::TryRng for OneDraw {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("file HPKE entropy contract changed")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("file HPKE entropy contract changed")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(
            !self.consumed && dst.len() == 32,
            "file HPKE entropy contract changed"
        );
        self.consumed = true;
        dst.copy_from_slice(self.bytes.as_ref());
        self.bytes.zeroize();
        Ok(())
    }
}
impl hpke::rand_core::TryCryptoRng for OneDraw {}

fn context(route: &RecipientRoute, handle: [u8; 16]) -> Vec<u8> {
    let mut bytes = INFO.to_vec();
    // Fixed big-endian u16 schema/profile/suite IDs, then fixed-width route fields.
    for id in [30u16, 31, 14, 8, 1, 0x20, 1, 1] {
        bytes.extend_from_slice(&id.to_be_bytes());
    }
    bytes.extend_from_slice(&route.recipient_device.to_bytes());
    bytes.extend_from_slice(&route.recipient_prekey);
    bytes.extend_from_slice(&route.route_epoch.to_be_bytes());
    bytes.push(route.direction as u8);
    bytes.extend_from_slice(&route.route_handle.to_bytes());
    bytes.push(route.lane as u8);
    bytes.extend_from_slice(&route.expiry.get().to_be_bytes());
    bytes.extend_from_slice(&handle);
    bytes
}
fn aad(fields: &[u8]) -> Vec<u8> {
    let mut bytes = AAD.to_vec();
    bytes.push(0xa5);
    bytes.extend_from_slice(fields);
    bytes
}
fn export_context(info: &[u8]) -> Vec<u8> {
    let mut bytes = EXPORT.to_vec();
    bytes.extend_from_slice(info);
    bytes
}
fn manifest_digest(bundle: &CanonicalPhysicalFileBundleV1<'_>) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DIGEST);
    hash.update([0xa5]);
    hash.update(bundle.digest_fields());
    hash.finalize().into()
}
fn manifest_mac(key: &[u8; 32], fields: &[u8]) -> Result<Hmac<Sha256>, FilePackageError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| FilePackageError)?;
    mac.update(AUTH);
    mac.update(&[0xa6]);
    mac.update(fields);
    Ok(mac)
}
fn same_route(
    submission: &SealedSubmission,
    route: &RecipientRoute,
) -> Result<(), FilePackageError> {
    if submission.opaque_route_handle().as_bytes() != route.route_handle.to_bytes()
        || submission.expiry().unix_ms_bucket() != route.expiry.get()
        || submission.lane() != route.lane
    {
        return Err(FilePackageError);
    }
    let canonical = wobbegong_secure_wire::decode_canonical_v1(
        submission.ciphertext().as_bytes(),
        wobbegong_secure_wire::DecodeLimits::default(),
    )
    .map_err(|_| FilePackageError)?;
    // This package composes existing path-sealed submissions, not arbitrary profiles.
    if canonical.envelope().profile().as_u16() != 1 {
        return Err(FilePackageError);
    }
    Ok(())
}
fn time(route: &RecipientRoute, current: ExpiryBucket) -> Result<(), FilePackageError> {
    if current.get() == 0 || current >= route.expiry {
        return Err(FilePackageError);
    }
    Ok(())
}

/// Encrypts one route's opaque submissions in a fresh, single-use HPKE context.
///
/// The caller must supply an already verified/pinned recipient route. This API
/// provides no contact bootstrap, filesystem write, queue commit or delivery claim.
/// Inner sealed bytes are preserved, with operation IDs encrypted in schema 31.
/// # Errors
/// Rejects entropy failure, expired/mixed routes, duplicate IDs, bounds and HPKE errors.
pub fn seal_encrypted_file_package_for_evidence_v1(
    submissions: &[SealedSubmission],
    expected_route: &RecipientRoute,
    current: ExpiryBucket,
) -> Result<EncodedEncryptedFilePackageV1, FilePackageError> {
    seal_with_entropy(submissions, expected_route, current, |bytes| {
        getrandom::fill(bytes).map_err(|_| FilePackageError)
    })
}

fn seal_with_entropy(
    submissions: &[SealedSubmission],
    route: &RecipientRoute,
    current: ExpiryBucket,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), FilePackageError>,
) -> Result<EncodedEncryptedFilePackageV1, FilePackageError> {
    time(route, current)?;
    if submissions.is_empty() || submissions.len() > MAX_FILE_ENVELOPES_V1 {
        return Err(FilePackageError);
    }
    let mut ordered: Vec<_> = submissions.iter().collect();
    ordered.sort_unstable_by_key(|s| s.durable_operation_id().as_bytes());
    let operations: Vec<_> = ordered
        .iter()
        .map(|s| s.durable_operation_id().as_bytes())
        .collect();
    if operations.windows(2).any(|p| p[0] == p[1]) {
        return Err(FilePackageError);
    }
    for submission in &ordered {
        same_route(submission, route)?;
    }
    let envelopes: Vec<_> = ordered.iter().map(|s| s.ciphertext().as_bytes()).collect();
    let mut handle = [0; 16];
    fill(&mut handle)?;
    if handle == [0; 16] {
        return Err(FilePackageError);
    }
    // Bound the complete nested object before acquiring any HPKE context.
    let mut bundle = encode_canonical_physical_file_bundle_v1(
        handle,
        route.expiry.get(),
        &envelopes,
        [0; 32],
        [0; 32],
    )
    .map_err(|_| FilePackageError)?;
    drop(encode_payload(bundle.as_bytes(), &operations).map_err(|_| FilePackageError)?);
    let mut entropy = OneDraw {
        bytes: Zeroizing::new([0; 32]),
        consumed: false,
    };
    fill(entropy.bytes.as_mut())?;
    let public = <RouteKem as KemTrait>::PublicKey::from_bytes(&route.recipient_prekey)
        .map_err(|_| FilePackageError)?;
    let info = context(route, handle);
    let (encapped, mut sender) = setup_sender_with_rng::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public,
        &info,
        &mut entropy,
    )
    .map_err(|_| FilePackageError)?;
    if !entropy.consumed {
        return Err(FilePackageError);
    }
    let encapped: [u8; 32] = encapped
        .to_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| FilePackageError)?;
    let mut key = Zeroizing::new([0u8; 32]);
    sender
        .export(&export_context(&info), key.as_mut())
        .map_err(|_| FilePackageError)?;
    let digest = manifest_digest(
        &decode_canonical_physical_file_bundle_v1(
            bundle.as_bytes(),
            MAX_FILE_PACKAGE_BYTES_V1,
            MAX_FILE_ENVELOPES_V1,
        )
        .map_err(|_| FilePackageError)?,
    );
    // Exact validated schema14 has two final 35-byte key/bstr fields.
    let len = bundle.0.len();
    bundle.0[len - 67..len - 35].copy_from_slice(&digest);
    let parsed = decode_canonical_physical_file_bundle_v1(
        bundle.as_bytes(),
        MAX_FILE_PACKAGE_BYTES_V1,
        MAX_FILE_ENVELOPES_V1,
    )
    .map_err(|_| FilePackageError)?;
    let tag = manifest_mac(&key, parsed.auth_fields())?
        .finalize()
        .into_bytes();
    bundle.0[len - 32..].copy_from_slice(&tag);
    let payload = encode_payload(bundle.as_bytes(), &operations).map_err(|_| FilePackageError)?;
    let header = file_header(handle, route.expiry.get(), encapped);
    let ciphertext = sender
        .seal(&payload, &aad(&header[1..]))
        .map_err(|_| FilePackageError)?;
    encode_encrypted_file_package_v1(handle, route.expiry.get(), encapped, &ciphertext)
        .map_err(|_| FilePackageError)
}

/// Opens only schema30 with a caller-custodied route key and already pinned context.
///
/// Caller-owned private bytes are an evidence seam, not native key extraction.
/// HPKE Base does not authenticate the sender, prevent replay, or prove freshness.
/// No message is applied here; every candidate still requires authenticated atomic
/// endpoint receive. Physical key/data separation is not implemented by this API.
/// # Errors
/// Uniformly rejects wire/size/context/key/expiry/authentication/manifest failures.
pub fn open_encrypted_file_package_for_evidence_v1(
    bytes: &[u8],
    expected_route: &RecipientRoute,
    route_private: &[u8; 32],
    current: ExpiryBucket,
    max_bytes: usize,
) -> Result<OpenedEncryptedFilePackageV1, FilePackageError> {
    if *route_private == [0; 32] {
        return Err(FilePackageError);
    }
    let private = <RouteKem as KemTrait>::PrivateKey::from_bytes(route_private)
        .map_err(|_| FilePackageError)?;
    open_with_private(bytes, expected_route, &private, current, max_bytes)
}

// Native custody borrows its existing typed private key inside the scoped
// callback. No native serialization, exported private bytes or callback escapes.
pub(super) fn open_with_private(
    bytes: &[u8],
    expected_route: &RecipientRoute,
    private: &<RouteKem as KemTrait>::PrivateKey,
    current: ExpiryBucket,
    max_bytes: usize,
) -> Result<OpenedEncryptedFilePackageV1, FilePackageError> {
    time(expected_route, current)?;
    let package = decode_canonical_encrypted_file_package_v1(bytes, max_bytes)
        .map_err(|_| FilePackageError)?;
    if package.expiry_bucket() != expected_route.expiry.get() {
        return Err(FilePackageError);
    }
    if RouteKem::sk_to_pk(private).to_bytes().as_slice() != expected_route.recipient_prekey {
        return Err(FilePackageError);
    }
    let encapped = <RouteKem as KemTrait>::EncappedKey::from_bytes(&package.encapsulated_key())
        .map_err(|_| FilePackageError)?;
    let info = context(expected_route, package.bundle_handle());
    let mut receiver =
        setup_receiver::<RouteAead, RouteKdf, RouteKem>(&OpModeR::Base, private, &encapped, &info)
            .map_err(|_| FilePackageError)?;
    // Decrypt in place in zeroizing storage: failed authentication also scrubs
    // any partially decrypted output instead of relying on library Vec drop.
    let ciphertext = package.ciphertext();
    let split = ciphertext.len() - 16;
    let mut plaintext = Zeroizing::new(ciphertext[..split].to_vec());
    let tag = hpke::aead::AeadTag::<RouteAead>::from_bytes(&ciphertext[split..])
        .map_err(|_| FilePackageError)?;
    receiver
        .open_inout_detached(
            plaintext.as_mut_slice().into(),
            &aad(package.header_fields()),
            &tag,
        )
        .map_err(|_| FilePackageError)?;
    let payload = decode_payload(&plaintext).map_err(|_| FilePackageError)?;
    if payload.bundle.bundle_handle() != package.bundle_handle()
        || payload.bundle.expiry_bucket() != package.expiry_bucket()
        || manifest_digest(&payload.bundle) != payload.bundle.manifest_digest()
    {
        return Err(FilePackageError);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    receiver
        .export(&export_context(&info), key.as_mut())
        .map_err(|_| FilePackageError)?;
    manifest_mac(&key, payload.bundle.auth_fields())?
        .verify_slice(&payload.bundle.manifest_authenticator())
        .map_err(|_| FilePackageError)?;
    let mut submissions = Vec::with_capacity(payload.operations.len());
    for (operation, envelope) in payload.operations.iter().zip(payload.bundle.envelopes()) {
        let operation =
            CarrierOperationId::from_opaque_bytes(*operation).map_err(|_| FilePackageError)?;
        let submission = carrier_submission(operation, expected_route, envelope)
            .map_err(|_| FilePackageError)?;
        same_route(&submission, expected_route)?;
        submissions.push(submission);
    }
    Ok(OpenedEncryptedFilePackageV1(submissions))
}

#[cfg(test)]
#[path = "file_package_tests.rs"]
mod tests;
