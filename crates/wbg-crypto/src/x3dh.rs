//! Signal-style `X3DH` asynchronous prekey handshake (`3-DH` and `4-DH`).

use std::fmt;

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::framing::{
    SUITE_TAG, decode_wbg0_cbor, decode_wbg0_cbor_string, encode_wbg0_cbor,
    encode_wbg0_cbor_string, random_array, serde_sig64,
};
use crate::identity::{IdentityDescriptor, IdentityKeyPair, x25519_dh, x25519_public_from_secret};

const SIGNED_PREKEY_DOMAIN: &[u8] = b"wbg.v0.signed-prekey";
const X3DH_HKDF_SALT: &[u8] = b"WBG0-X3DH-SHA256-SALT";
const X3DH_HKDF_INFO: &[u8] = b"wbg.v0.x3dh-hkdf";
const X3DH_ROOT_DOMAIN: &str = "wbg.v0.x3dh-root";

/// Shared 32-byte root key output by `X3DH` to seed a [`crate::DoubleRatchetSession`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedRootKey([u8; 32]);

impl SharedRootKey {
    /// Construct a `SharedRootKey` from raw 32-byte secret material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the 32-byte shared root secret.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ConstantTimeEq for SharedRootKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SharedRootKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SharedRootKey {}

impl fmt::Debug for SharedRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedRootKey([REDACTED])")
    }
}

/// Signed medium-term `X25519` prekey pair bound to an [`IdentityKeyPair`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SignedPreKeyPair {
    #[zeroize(skip)]
    prekey_id: u32,
    secret_key: [u8; 32],
    #[zeroize(skip)]
    public_key: [u8; 32],
    #[zeroize(skip)]
    signature: [u8; 64],
}

impl SignedPreKeyPair {
    fn signing_transcript(
        identity_ed25519_pk: &[u8; 32],
        prekey_id: u32,
        prekey_x25519_pk: &[u8; 32],
    ) -> [u8; 88] {
        let mut buf = [0u8; 88];
        buf[..20].copy_from_slice(SIGNED_PREKEY_DOMAIN);
        buf[20..52].copy_from_slice(identity_ed25519_pk);
        buf[52..56].copy_from_slice(&prekey_id.to_be_bytes());
        buf[56..88].copy_from_slice(prekey_x25519_pk);
        buf
    }

    /// Generate and sign a fresh `SignedPreKeyPair` using OS CSPRNG entropy.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EntropyUnavailable`] if OS CSPRNG fails.
    pub fn generate(identity: &IdentityKeyPair, prekey_id: u32) -> Result<Self> {
        let secret = Zeroizing::new(random_array::<32>()?);
        Ok(Self::from_secret_bytes(identity, prekey_id, *secret))
    }

    /// Deterministically construct and sign a `SignedPreKeyPair` from a 32-byte secret.
    #[must_use]
    pub fn from_secret_bytes(
        identity: &IdentityKeyPair,
        prekey_id: u32,
        secret_key: [u8; 32],
    ) -> Self {
        let public_key = x25519_public_from_secret(&secret_key);
        let transcript =
            Self::signing_transcript(&identity.ed25519_public_bytes(), prekey_id, &public_key);
        let signature = identity.sign(&transcript);
        Self {
            prekey_id,
            secret_key,
            public_key,
            signature,
        }
    }

    /// Restore a persisted `SignedPreKeyPair` from its components.
    #[must_use]
    pub fn from_parts(prekey_id: u32, secret_key: [u8; 32], signature: [u8; 64]) -> Self {
        let public_key = x25519_public_from_secret(&secret_key);
        Self {
            prekey_id,
            secret_key,
            public_key,
            signature,
        }
    }

    /// Prekey numeric identifier.
    #[must_use]
    pub const fn prekey_id(&self) -> u32 {
        self.prekey_id
    }

    /// Public `X25519` key bytes.
    #[must_use]
    pub const fn public_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    /// `Ed25519` signature bytes binding this prekey to the identity key.
    #[must_use]
    pub const fn signature_bytes(&self) -> [u8; 64] {
        self.signature
    }

    /// Export the 32-byte secret key wrapped in [`Zeroizing`].
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret_key)
    }

    pub(crate) const fn raw_secret(&self) -> &[u8; 32] {
        &self.secret_key
    }
}

impl fmt::Debug for SignedPreKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedPreKeyPair")
            .field("prekey_id", &self.prekey_id)
            .field("public_key", &hex::encode(self.public_key))
            .field("secret_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Single-use `X25519` prekey pair for 4-DH forward-secret `X3DH` session initiation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OneTimePreKeyPair {
    #[zeroize(skip)]
    prekey_id: u32,
    secret_key: [u8; 32],
    #[zeroize(skip)]
    public_key: [u8; 32],
}

impl OneTimePreKeyPair {
    /// Generate a fresh `OneTimePreKeyPair` from OS CSPRNG entropy.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EntropyUnavailable`] if OS CSPRNG fails.
    pub fn generate(prekey_id: u32) -> Result<Self> {
        let secret = Zeroizing::new(random_array::<32>()?);
        Ok(Self::from_secret_bytes(prekey_id, *secret))
    }

    /// Construct a `OneTimePreKeyPair` from a 32-byte secret.
    #[must_use]
    pub fn from_secret_bytes(prekey_id: u32, secret_key: [u8; 32]) -> Self {
        let public_key = x25519_public_from_secret(&secret_key);
        Self {
            prekey_id,
            secret_key,
            public_key,
        }
    }

    /// Prekey numeric identifier.
    #[must_use]
    pub const fn prekey_id(&self) -> u32 {
        self.prekey_id
    }

    /// Public `X25519` key bytes.
    #[must_use]
    pub const fn public_bytes(&self) -> [u8; 32] {
        self.public_key
    }

    /// Export the 32-byte secret key wrapped in [`Zeroizing`].
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.secret_key)
    }

    pub(crate) const fn raw_secret(&self) -> &[u8; 32] {
        &self.secret_key
    }
}

impl fmt::Debug for OneTimePreKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OneTimePreKeyPair")
            .field("prekey_id", &self.prekey_id)
            .field("public_key", &hex::encode(self.public_key))
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// Published `WBG0` prekey bundle enabling asynchronous `X3DH` session setup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreKeyBundle {
    /// Recipient's self-certified identity descriptor.
    pub identity: IdentityDescriptor,
    /// Recipient's active signed prekey ID.
    pub signed_prekey_id: u32,
    /// Recipient's active signed prekey `X25519` public key.
    pub signed_prekey_x25519: [u8; 32],
    /// `Ed25519` signature by `identity` over `signed_prekey_id` and `signed_prekey_x25519`.
    #[serde(with = "serde_sig64")]
    pub signed_prekey_sig: [u8; 64],
    /// Optional `(one_time_prekey_id, one_time_prekey_x25519)` for 4-DH initiation.
    pub one_time_prekey: Option<(u32, [u8; 32])>,
}

impl PreKeyBundle {
    /// Build a `PreKeyBundle` from an identity descriptor, signed prekey, and optional one-time prekey.
    #[must_use]
    pub fn new(
        identity: IdentityDescriptor,
        signed_prekey: &SignedPreKeyPair,
        one_time_prekey: Option<&OneTimePreKeyPair>,
    ) -> Self {
        Self {
            identity,
            signed_prekey_id: signed_prekey.prekey_id(),
            signed_prekey_x25519: signed_prekey.public_bytes(),
            signed_prekey_sig: signed_prekey.signature_bytes(),
            one_time_prekey: one_time_prekey.map(|opk| (opk.prekey_id(), opk.public_bytes())),
        }
    }

    /// Verify the embedded [`IdentityDescriptor`] and the signed prekey `Ed25519` signature.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPublicKey`] or [`CryptoError::SignatureVerificationFailed`]
    /// if any key or signature is invalid.
    pub fn verify(&self) -> Result<()> {
        self.identity.verify()?;
        if bool::from(self.signed_prekey_x25519.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidPublicKey);
        }
        if let Some((_, opk_pk)) = &self.one_time_prekey
            && bool::from(opk_pk.ct_eq(&[0u8; 32]))
        {
            return Err(CryptoError::InvalidPublicKey);
        }
        let transcript = SignedPreKeyPair::signing_transcript(
            &self.identity.ed25519_pk,
            self.signed_prekey_id,
            &self.signed_prekey_x25519,
        );
        self.identity
            .verify_message(&transcript, &self.signed_prekey_sig)
    }

    /// Encode this verified bundle as a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if verification or CBOR encoding fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.verify()?;
        encode_wbg0_cbor(self)
    }

    /// Decode and verify a `PreKeyBundle` from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, CBOR decoding, or signature verification fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bundle: Self = decode_wbg0_cbor(bytes)?;
        bundle.verify()?;
        Ok(bundle)
    }

    /// Encode this verified bundle as a canonical `"WBG0:<base64url_no_pad>"` string.
    ///
    /// # Errors
    ///
    /// Returns an error if verification or CBOR encoding fails.
    pub fn to_wbg0_string(&self) -> Result<String> {
        self.verify()?;
        encode_wbg0_cbor_string(self)
    }

    /// Decode and verify a `PreKeyBundle` from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, base64url, CBOR, or signature verification fails.
    pub fn from_wbg0_string(encoded: &str) -> Result<Self> {
        let bundle: Self = decode_wbg0_cbor_string(encoded)?;
        bundle.verify()?;
        Ok(bundle)
    }
}

/// Initial `X3DH` handshake header sent from initiator to responder alongside the first message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct X3dhHeader {
    /// Suite tag (`*b"WBG0"`).
    pub suite: [u8; 4],
    /// Initiator's self-signed identity descriptor.
    pub sender_identity: IdentityDescriptor,
    /// Initiator's ephemeral `X25519` public key (`EK_A`).
    pub ephemeral_x25519: [u8; 32],
    /// Responder's signed prekey ID used in `DH1` and `DH3`.
    pub signed_prekey_id: u32,
    /// Responder's optional one-time prekey ID used in `DH4`.
    pub one_time_prekey_id: Option<u32>,
}

/// Alias matching `X3dhInit` in `docs/WBG_E2E_SPEC.md`.
pub type X3dhInit = X3dhHeader;

impl X3dhHeader {
    /// Validate suite tag, sender identity signature, and non-zero ephemeral key.
    ///
    /// # Errors
    ///
    /// Returns an error if the suite tag, sender descriptor, or ephemeral key is invalid.
    pub fn verify(&self) -> Result<()> {
        if self.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        self.sender_identity.verify()?;
        if bool::from(self.ephemeral_x25519.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(())
    }

    /// Encode this header as a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if verification or CBOR encoding fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.verify()?;
        encode_wbg0_cbor(self)
    }

    /// Decode and verify an `X3dhHeader` from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, CBOR decoding, or verification fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let hdr: Self = decode_wbg0_cbor(bytes)?;
        hdr.verify()?;
        Ok(hdr)
    }
}

/// Borrowed responder secret keys used to complete [`x3dh_respond`].
pub struct X3dhRecipientKeys<'a> {
    /// Responder's long-term identity keypair.
    pub identity: &'a IdentityKeyPair,
    /// Responder's signed prekey pair referenced by `signed_prekey_id`.
    pub signed_prekey: &'a SignedPreKeyPair,
    /// Responder's optional one-time prekey pair referenced by `one_time_prekey_id`.
    pub one_time_prekey: Option<&'a OneTimePreKeyPair>,
}

impl fmt::Debug for X3dhRecipientKeys<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X3dhRecipientKeys")
            .field("account_id", &self.identity.account_id())
            .field("signed_prekey_id", &self.signed_prekey.prekey_id())
            .field(
                "one_time_prekey_id",
                &self.one_time_prekey.map(OneTimePreKeyPair::prekey_id),
            )
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_x3dh_root(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    dh4: Option<&[u8; 32]>,
    initiator_desc: &IdentityDescriptor,
    responder_desc: &IdentityDescriptor,
    ephemeral_pk: &[u8; 32],
    signed_prekey_id: u32,
    one_time_prekey_id: Option<u32>,
) -> SharedRootKey {
    // Signal X25519 KDF prefix (32 bytes of 0xFF) followed by 3 or 4 DH outputs.
    let mut ikm = Zeroizing::new(Vec::with_capacity(160));
    ikm.extend_from_slice(&[0xFFu8; 32]);
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    if let Some(dh4_bytes) = dh4 {
        ikm.extend_from_slice(dh4_bytes);
    }

    let hk = Hkdf::<Sha256>::new(Some(X3DH_HKDF_SALT), &ikm);
    let mut hkdf_okm = Zeroizing::new([0u8; 32]);
    // Length 32 <= 255 * 32 is statically valid for HKDF-SHA256.
    let _ = hk.expand(X3DH_HKDF_INFO, &mut *hkdf_okm);

    // Bind full handshake transcript into BLAKE3 domain "wbg.v0.x3dh-root".
    let mut transcript = Zeroizing::new(Vec::with_capacity(256));
    transcript.extend_from_slice(&SUITE_TAG);
    transcript.extend_from_slice(&*hkdf_okm);
    transcript.extend_from_slice(initiator_desc.account_id().as_bytes());
    transcript.extend_from_slice(&initiator_desc.ed25519_pk);
    transcript.extend_from_slice(&initiator_desc.x25519_pk);
    transcript.extend_from_slice(responder_desc.account_id().as_bytes());
    transcript.extend_from_slice(&responder_desc.ed25519_pk);
    transcript.extend_from_slice(&responder_desc.x25519_pk);
    transcript.extend_from_slice(ephemeral_pk);
    transcript.extend_from_slice(&signed_prekey_id.to_be_bytes());
    if let Some(opk_id) = one_time_prekey_id {
        transcript.push(1);
        transcript.extend_from_slice(&opk_id.to_be_bytes());
    } else {
        transcript.push(0);
        transcript.extend_from_slice(&0u32.to_be_bytes());
    }

    SharedRootKey(blake3::derive_key(X3DH_ROOT_DOMAIN, &transcript))
}

/// Initiate an `X3DH` session against a verified [`PreKeyBundle`].
///
/// Performs 4-DH if `recipient_bundle.one_time_prekey` is `Some`, or 3-DH if `None`.
///
/// # Errors
///
/// Returns an error if bundle signature verification fails, OS CSPRNG fails, or any
/// `X25519` Diffie-Hellman output is non-contributory.
pub fn x3dh_initiate(
    sender_identity: &IdentityKeyPair,
    recipient_bundle: &PreKeyBundle,
) -> Result<(SharedRootKey, X3dhHeader)> {
    recipient_bundle.verify()?;

    let eph_secret = Zeroizing::new(random_array::<32>()?);
    x3dh_initiate_deterministic(sender_identity, recipient_bundle, &eph_secret)
}

pub(crate) fn x3dh_initiate_deterministic(
    sender_identity: &IdentityKeyPair,
    recipient_bundle: &PreKeyBundle,
    eph_secret: &[u8; 32],
) -> Result<(SharedRootKey, X3dhHeader)> {
    recipient_bundle.verify()?;

    let eph_public = x25519_public_from_secret(eph_secret);
    let dh1 = sender_identity.diffie_hellman(&recipient_bundle.signed_prekey_x25519)?;
    let dh2 = x25519_dh(eph_secret, &recipient_bundle.identity.x25519_pk)?;
    let dh3 = x25519_dh(eph_secret, &recipient_bundle.signed_prekey_x25519)?;
    let (one_time_prekey_id, dh4) = match &recipient_bundle.one_time_prekey {
        Some((opk_id, opk_pk)) => (Some(*opk_id), Some(x25519_dh(eph_secret, opk_pk)?)),
        None => (None, None),
    };

    let sender_desc = sender_identity.descriptor();
    let root = derive_x3dh_root(
        &dh1,
        &dh2,
        &dh3,
        dh4.as_deref(),
        &sender_desc,
        &recipient_bundle.identity,
        &eph_public,
        recipient_bundle.signed_prekey_id,
        one_time_prekey_id,
    );
    let header = X3dhHeader {
        suite: SUITE_TAG,
        sender_identity: sender_desc,
        ephemeral_x25519: eph_public,
        signed_prekey_id: recipient_bundle.signed_prekey_id,
        one_time_prekey_id,
    };
    Ok((root, header))
}

/// Complete an `X3DH` handshake on the responder using the initiator's [`X3dhHeader`].
///
/// # Errors
///
/// Returns an error if `sender_descriptor` or `header` fails signature verification,
/// prekey IDs or sender descriptors do not match, or any DH output is non-contributory.
pub fn x3dh_respond(
    recipient_keys: &X3dhRecipientKeys<'_>,
    sender_descriptor: &IdentityDescriptor,
    header: &X3dhHeader,
) -> Result<SharedRootKey> {
    sender_descriptor.verify()?;
    header.verify()?;

    if sender_descriptor != &header.sender_identity {
        return Err(CryptoError::PreKeyMismatch);
    }
    if header.signed_prekey_id != recipient_keys.signed_prekey.prekey_id() {
        return Err(CryptoError::PreKeyMismatch);
    }

    let dh4 = match (header.one_time_prekey_id, recipient_keys.one_time_prekey) {
        (Some(expected_id), Some(opk)) if opk.prekey_id() == expected_id => {
            Some(x25519_dh(opk.raw_secret(), &header.ephemeral_x25519)?)
        }
        (None, None) => None,
        _ => return Err(CryptoError::PreKeyMismatch),
    };

    let dh1 = x25519_dh(
        recipient_keys.signed_prekey.raw_secret(),
        &sender_descriptor.x25519_pk,
    )?;
    let dh2 = x25519_dh(
        recipient_keys.identity.x25519_secret_bytes(),
        &header.ephemeral_x25519,
    )?;
    let dh3 = x25519_dh(
        recipient_keys.signed_prekey.raw_secret(),
        &header.ephemeral_x25519,
    )?;

    let responder_desc = recipient_keys.identity.descriptor();
    Ok(derive_x3dh_root(
        &dh1,
        &dh2,
        &dh3,
        dh4.as_deref(),
        sender_descriptor,
        &responder_desc,
        &header.ephemeral_x25519,
        header.signed_prekey_id,
        header.one_time_prekey_id,
    ))
}
