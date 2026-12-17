//! Self-certifying `WBG0` identities (`Ed25519` + `X25519`), `AccountId`, and 60-digit safety codes.

use std::fmt::{self, Write as _};
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::framing::{
    SUITE_TAG, decode_wbg0_cbor, decode_wbg0_cbor_string, decode_wbg0_fixed, encode_wbg0_cbor,
    encode_wbg0_cbor_string, encode_wbg0_string, random_array, serde_sig64,
};

const IDENTITY_DESC_DOMAIN: &[u8] = b"wbg.v0.identity-desc";
const ACCOUNT_ID_DOMAIN: &str = "wbg.v0.account-id";
const SAFETY_CODE_DOMAIN: &str = "wbg.v0.safety-code";
const SEED_ED25519_DOMAIN: &str = "wbg.v0.identity-ed25519";
const SEED_X25519_DOMAIN: &str = "wbg.v0.identity-x25519";

/// Perform an `X25519` Diffie-Hellman agreement and reject non-contributory outputs.
pub(crate) fn x25519_dh(
    secret_bytes: &[u8; 32],
    peer_public_bytes: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    if bool::from(peer_public_bytes.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::InvalidPublicKey);
    }
    let sk = X25519Secret::from(*secret_bytes);
    let pk = X25519PublicKey::from(*peer_public_bytes);
    let shared = sk.diffie_hellman(&pk);
    if !shared.was_contributory() {
        return Err(CryptoError::NonContributoryKeyAgreement);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

/// Derive the `X25519` public key for a 32-byte static secret.
#[must_use]
pub(crate) fn x25519_public_from_secret(secret_bytes: &[u8; 32]) -> [u8; 32] {
    let sk = X25519Secret::from(*secret_bytes);
    X25519PublicKey::from(&sk).to_bytes()
}

/// Validate and parse a non-weak `Ed25519` verifying key.
pub(crate) fn parse_ed25519_pk(bytes: &[u8; 32]) -> Result<VerifyingKey> {
    let vk = VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    if vk.is_weak() {
        return Err(CryptoError::InvalidPublicKey);
    }
    Ok(vk)
}

/// Self-certifying 32-byte pseudonymous account identifier (`"WBG0:<b64url>"`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AccountId(pub [u8; 32]);

impl AccountId {
    /// Derive the canonical `AccountId` from `ed25519_pk || x25519_pk`.
    #[must_use]
    pub fn from_public_keys(ed25519_pk: &[u8; 32], x25519_pk: &[u8; 32]) -> Self {
        let mut material = [0u8; 64];
        material[..32].copy_from_slice(ed25519_pk);
        material[32..].copy_from_slice(x25519_pk);
        Self(blake3::derive_key(ACCOUNT_ID_DOMAIN, &material))
    }

    /// Borrow the underlying 32-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the 32-byte identifier by value.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Format as `"WBG0:<base64url_no_pad>"`.
    #[must_use]
    pub fn to_wbg0_string(&self) -> String {
        encode_wbg0_string(&self.0)
    }

    /// Parse from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns an error if the `"WBG0:"` prefix is missing, base64url decoding fails,
    /// or the decoded length is not 32 bytes.
    pub fn from_wbg0_string(encoded: &str) -> Result<Self> {
        decode_wbg0_fixed::<32>(encoded).map(Self)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wbg0_string())
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({self})")
    }
}

impl FromStr for AccountId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_wbg0_string(s)
    }
}

/// Public self-signed `WBG0` identity descriptor (`Ed25519` + static `X25519`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityDescriptor {
    /// Cryptographic suite tag (`*b"WBG0"`).
    pub suite: [u8; 4],
    /// `Ed25519` verifying key bytes.
    pub ed25519_pk: [u8; 32],
    /// Static `X25519` Diffie-Hellman public key bytes.
    pub x25519_pk: [u8; 32],
    /// Self-signature by `ed25519_pk` over `"wbg.v0.identity-desc" || ed25519_pk || x25519_pk`.
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
}

impl IdentityDescriptor {
    fn signing_transcript(ed25519_pk: &[u8; 32], x25519_pk: &[u8; 32]) -> [u8; 84] {
        let mut buf = [0u8; 84];
        buf[..20].copy_from_slice(IDENTITY_DESC_DOMAIN);
        buf[20..52].copy_from_slice(ed25519_pk);
        buf[52..84].copy_from_slice(x25519_pk);
        buf
    }

    /// Verify suite tag, key validity, and `Ed25519` self-signature.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::InvalidPublicKey`],
    /// or [`CryptoError::SignatureVerificationFailed`].
    pub fn verify(&self) -> Result<()> {
        if self.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        if bool::from(self.x25519_pk.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidPublicKey);
        }
        let vk = parse_ed25519_pk(&self.ed25519_pk)?;
        let sig = Signature::from_bytes(&self.signature);
        let transcript = Self::signing_transcript(&self.ed25519_pk, &self.x25519_pk);
        vk.verify_strict(&transcript, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Compute the [`AccountId`] corresponding to this descriptor's public keys.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::from_public_keys(&self.ed25519_pk, &self.x25519_pk)
    }

    /// Verify a detached `Ed25519` signature produced by this identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the descriptor itself is invalid or `signature` fails strict verification.
    pub fn verify_message(&self, message: &[u8], signature: &[u8; 64]) -> Result<()> {
        self.verify()?;
        let vk = parse_ed25519_pk(&self.ed25519_pk)?;
        let sig = Signature::from_bytes(signature);
        vk.verify_strict(message, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Encode this descriptor as a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if verification or CBOR serialization fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.verify()?;
        encode_wbg0_cbor(self)
    }

    /// Decode and verify an `IdentityDescriptor` from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, CBOR decoding, or signature verification fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let desc: Self = decode_wbg0_cbor(bytes)?;
        desc.verify()?;
        Ok(desc)
    }

    /// Encode this descriptor as a canonical `"WBG0:<base64url_no_pad>"` string.
    ///
    /// # Errors
    ///
    /// Returns an error if verification or CBOR encoding fails.
    pub fn to_wbg0_string(&self) -> Result<String> {
        self.verify()?;
        encode_wbg0_cbor_string(self)
    }

    /// Decode and verify an `IdentityDescriptor` from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, base64url, CBOR, or signature verification fails.
    pub fn from_wbg0_string(encoded: &str) -> Result<Self> {
        let desc: Self = decode_wbg0_cbor_string(encoded)?;
        desc.verify()?;
        Ok(desc)
    }
}

impl fmt::Debug for IdentityDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityDescriptor")
            .field(
                "suite",
                &core::str::from_utf8(&self.suite).unwrap_or("????"),
            )
            .field("account_id", &self.account_id())
            .field("ed25519_pk", &hex::encode(self.ed25519_pk))
            .field("x25519_pk", &hex::encode(self.x25519_pk))
            .finish_non_exhaustive()
    }
}

/// Endpoint secret identity keypair (`Ed25519` signing secret + static `X25519` DH secret).
///
/// Zeroizes all secret key material on drop and redacts secret bytes in `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    ed25519_secret: [u8; 32],
    x25519_secret: [u8; 32],
}

impl IdentityKeyPair {
    /// Generate a fresh `IdentityKeyPair` from OS CSPRNG entropy.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EntropyUnavailable`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random_array::<32>()?);
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive an `IdentityKeyPair` from a 32-byte master seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed25519_secret = blake3::derive_key(SEED_ED25519_DOMAIN, seed);
        let x25519_secret = blake3::derive_key(SEED_X25519_DOMAIN, seed);
        Self {
            ed25519_secret,
            x25519_secret,
        }
    }

    /// Reconstruct an `IdentityKeyPair` from its 64-byte `(ed25519_secret || x25519_secret)` representation.
    #[must_use]
    pub fn from_secret_bytes(bytes: &[u8; 64]) -> Self {
        let mut ed25519_secret = [0u8; 32];
        let mut x25519_secret = [0u8; 32];
        ed25519_secret.copy_from_slice(&bytes[..32]);
        x25519_secret.copy_from_slice(&bytes[32..]);
        Self {
            ed25519_secret,
            x25519_secret,
        }
    }

    /// Export the 64-byte `(ed25519_secret || x25519_secret)` representation wrapped in [`Zeroizing`].
    #[must_use]
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.ed25519_secret);
        out[32..].copy_from_slice(&self.x25519_secret);
        out
    }

    /// Return the public `Ed25519` verifying key bytes.
    #[must_use]
    pub fn ed25519_public_bytes(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.ed25519_secret)
            .verifying_key()
            .to_bytes()
    }

    /// Return the static `X25519` public key bytes.
    #[must_use]
    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        x25519_public_from_secret(&self.x25519_secret)
    }

    /// Return this identity's pseudonymous [`AccountId`].
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::from_public_keys(&self.ed25519_public_bytes(), &self.x25519_public_bytes())
    }

    /// Produce the self-signed public [`IdentityDescriptor`] for this identity.
    #[must_use]
    pub fn descriptor(&self) -> IdentityDescriptor {
        let ed25519_pk = self.ed25519_public_bytes();
        let x25519_pk = self.x25519_public_bytes();
        let transcript = IdentityDescriptor::signing_transcript(&ed25519_pk, &x25519_pk);
        let signature = self.sign(&transcript);
        IdentityDescriptor {
            suite: SUITE_TAG,
            ed25519_pk,
            x25519_pk,
            signature,
        }
    }

    /// Sign an arbitrary message with this identity's `Ed25519` signing key.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let signing_key = SigningKey::from_bytes(&self.ed25519_secret);
        signing_key.sign(message).to_bytes()
    }

    /// Compute static `X25519` Diffie-Hellman key agreement with `peer_x25519_pk`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPublicKey`] or [`CryptoError::NonContributoryKeyAgreement`]
    /// if the peer key is all-zero or low-order.
    pub fn diffie_hellman(&self, peer_x25519_pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        x25519_dh(&self.x25519_secret, peer_x25519_pk)
    }

    pub(crate) const fn x25519_secret_bytes(&self) -> &[u8; 32] {
        &self.x25519_secret
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("account_id", &self.account_id())
            .field("ed25519_secret", &"[REDACTED]")
            .field("x25519_secret", &"[REDACTED]")
            .finish()
    }
}

/// Compute the symmetric, order-independent 60-digit out-of-band safety code for two identities.
///
/// Formats 12 groups of 5 decimal digits separated by hyphens (`"12345-67890-..."`, 60 digits total)
/// derived via `BLAKE3::derive_key("wbg.v0.safety-code", ...)`.
#[must_use]
pub fn safety_code(a: &IdentityDescriptor, b: &IdentityDescriptor) -> String {
    // Rejection-sampling threshold for unbiased mapping into 0..100_000.
    const MODULUS: u64 = 100_000;
    const UNBIASED_LIMIT: u64 = u64::MAX - (u64::MAX % MODULUS);

    let key_a = (&a.ed25519_pk, &a.x25519_pk, &a.signature);
    let key_b = (&b.ed25519_pk, &b.x25519_pk, &b.signature);
    let (first, second) = if key_a <= key_b { (a, b) } else { (b, a) };

    let mut canonical = [0u8; 264];
    canonical[..4].copy_from_slice(&first.suite);
    canonical[4..36].copy_from_slice(&first.ed25519_pk);
    canonical[36..68].copy_from_slice(&first.x25519_pk);
    canonical[68..132].copy_from_slice(&first.signature);
    canonical[132..136].copy_from_slice(&second.suite);
    canonical[136..168].copy_from_slice(&second.ed25519_pk);
    canonical[168..200].copy_from_slice(&second.x25519_pk);
    canonical[200..264].copy_from_slice(&second.signature);

    let derived = blake3::derive_key(SAFETY_CODE_DOMAIN, &canonical);
    let mut xof = blake3::Hasher::new_keyed(&derived).finalize_xof();

    let mut out = String::with_capacity(71);
    for group_idx in 0..12 {
        if group_idx > 0 {
            out.push('-');
        }
        let value = loop {
            let mut word = [0u8; 8];
            xof.fill(&mut word);
            let sample = u64::from_be_bytes(word);
            if sample < UNBIASED_LIMIT {
                break sample % MODULUS;
            }
        };
        let _ = write!(out, "{value:05}");
    }
    out
}

/// Verify both descriptors and compare `candidate_code` against `safety_code(a, b)` in constant time.
///
/// # Errors
///
/// Returns an error if either [`IdentityDescriptor`] fails signature or public-key verification.
pub fn verify_safety_code(
    a: &IdentityDescriptor,
    b: &IdentityDescriptor,
    candidate_code: &str,
) -> Result<bool> {
    a.verify()?;
    b.verify()?;
    let expected = safety_code(a, b);
    Ok(bool::from(
        expected.as_bytes().ct_eq(candidate_code.trim().as_bytes()),
    ))
}
