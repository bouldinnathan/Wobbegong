//! `Argon2id` vault passphrase key derivation and 64 KiB encrypt-before-transfer media AEAD.

use std::fmt;
use std::str::FromStr;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::framing::{
    SUITE_TAG, decode_wbg0_cbor, decode_wbg0_cbor_string, decode_wbg0_fixed, encode_wbg0_cbor,
    encode_wbg0_cbor_string, encode_wbg0_string, random_array,
};

/// Maximum plaintext byte length per encrypted media chunk (`65,536` bytes / 64 KiB).
pub const MEDIA_CHUNK_BYTES: usize = 64 * 1024;

/// Production `Argon2id` memory cost in KiB (`19,456` KiB / 19 MiB).
pub const VAULT_ARGON2_M_COST_KIB: u32 = 19_456;

/// Production `Argon2id` time cost (iterations).
pub const VAULT_ARGON2_T_COST: u32 = 2;

/// Production `Argon2id` parallelism degree (lanes).
pub const VAULT_ARGON2_P_COST: u32 = 1;

const MEDIA_AEAD_KEY_DOMAIN: &str = "wbg.v0.media-aead-key";
const MEDIA_NONCE_DOMAIN: &str = "wbg.v0.media-chunk-nonce";
const MEDIA_AAD_PREFIX: &[u8] = b"wbg.v0.media-chunk-aad";
const AEAD_TAG_BYTES: usize = 16;

/// Parameter set for [`derive_vault_key_with_params`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultKdfParams {
    /// Memory size in 1 KiB blocks (`m_cost`).
    pub m_cost_kib: u32,
    /// Number of passes (`t_cost`).
    pub t_cost: u32,
    /// Degree of parallelism (`p_cost`).
    pub p_cost: u32,
}

impl VaultKdfParams {
    /// Production OWASP-aligned `Argon2id` parameters (`m_cost = 19456`, `t_cost = 2`, `p_cost = 1`).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            m_cost_kib: VAULT_ARGON2_M_COST_KIB,
            t_cost: VAULT_ARGON2_T_COST,
            p_cost: VAULT_ARGON2_P_COST,
        }
    }

    /// Reduced-cost profile intended strictly for rapid unit-test loops when explicitly opted into.
    #[must_use]
    pub const fn fast_test_only() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

impl Default for VaultKdfParams {
    fn default() -> Self {
        Self::production()
    }
}

/// Redacted 32-byte vault encryption key wrapper that zeroizes on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; 32]);

impl VaultKey {
    /// Borrow the 32-byte vault key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ConstantTimeEq for VaultKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for VaultKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for VaultKey {}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

/// Derive a 32-byte `SQLCipher` / backup key from `passphrase` and a 16-byte `salt`
/// using production `Argon2id` (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`).
#[must_use]
pub fn derive_vault_key(passphrase: &[u8], salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // Static constants (19_456 KiB, t=2, p=1, len=32) are guaranteed valid by RFC 9106.
    if let Ok(params) = Params::new(
        VAULT_ARGON2_M_COST_KIB,
        VAULT_ARGON2_T_COST,
        VAULT_ARGON2_P_COST,
        Some(32),
    ) {
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let _ = argon.hash_password_into(passphrase, salt, &mut *out);
    }
    out
}

/// Derive a [`VaultKey`] using explicit [`VaultKdfParams`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKdfParams`] if `params` are outside `Argon2id` bounds.
pub fn derive_vault_key_with_params(
    passphrase: &[u8],
    salt: &[u8; 16],
    params: VaultKdfParams,
) -> Result<VaultKey> {
    let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| CryptoError::InvalidKdfParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, &mut *out)
        .map_err(|_| CryptoError::InvalidKdfParams)?;
    Ok(VaultKey(*out))
}

/// Secret 32-byte symmetric content key for an encrypted attachment.
///
/// Zeroizes on drop and redacts key bytes in `Debug`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct MediaKey([u8; 32]);

impl MediaKey {
    /// Generate a fresh random 32-byte `MediaKey` from OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EntropyUnavailable`] if OS CSPRNG fails.
    pub fn generate() -> Result<Self> {
        let key = Zeroizing::new(random_array::<32>()?);
        Ok(Self(*key))
    }

    /// Construct a `MediaKey` from raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte media key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl ConstantTimeEq for MediaKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for MediaKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for MediaKey {}

impl fmt::Debug for MediaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MediaKey([REDACTED])")
    }
}

/// Content-addressed `BLAKE3` digest over the concatenated encrypted media chunks.
///
/// Safe to share with untrusted storage relays (`BlockStore`) because it commits
/// strictly to ciphertext bytes and reveals nothing about plaintext or `MediaKey`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlobCid(pub [u8; 32]);

impl BlobCid {
    /// Borrow the 32-byte `BLAKE3` digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the 32-byte `BLAKE3` digest by value.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Encode as `"WBG0:<base64url_no_pad>"`.
    #[must_use]
    pub fn to_wbg0_string(&self) -> String {
        encode_wbg0_string(&self.0)
    }

    /// Parse from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::Base64Decode`], or
    /// [`CryptoError::InvalidLength`].
    pub fn from_wbg0_string(encoded: &str) -> Result<Self> {
        decode_wbg0_fixed::<32>(encoded).map(Self)
    }

    /// Format as lowercase 64-character hexadecimal.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for BlobCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wbg0_string())
    }
}

impl fmt::Debug for BlobCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BlobCid({self})")
    }
}

impl FromStr for BlobCid {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self> {
        Self::from_wbg0_string(s)
    }
}

/// Single `<= 64 KiB` encrypted media chunk safe for untrusted `BlockStore` replication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedChunk {
    /// Zero-based chunk index (`0..total_chunks`).
    pub chunk_index: u32,
    /// `true` iff `chunk_index + 1 == total_chunks`.
    pub is_final: bool,
    /// Deterministic 24-byte `XChaCha20-Poly1305` nonce derived from `(MediaKey, chunk_index, is_final)`.
    pub nonce: [u8; 24],
    /// `XChaCha20-Poly1305` ciphertext + 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Endpoint-only capability required to authenticate and decrypt a chunked attachment.
///
/// Zeroizes `media_key` on drop and redacts it in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AttachmentCapability {
    /// Suite tag (`*b"WBG0"`).
    pub suite: [u8; 4],
    /// Content-addressed `BLAKE3` digest over concatenated chunk ciphertexts.
    pub blob_cid: BlobCid,
    /// Secret 32-byte per-attachment encryption key (never sent to `BlockStore` providers).
    pub media_key: MediaKey,
    /// Declared MIME media type (e.g. `"image/png"`, `"video/mp4"`).
    pub mime: String,
    /// Total decrypted plaintext byte length.
    pub total_bytes: u64,
    /// Total number of encrypted chunks (`>= 1`).
    pub chunk_count: u32,
    /// End-to-end `BLAKE3` digest of the reassembled plaintext.
    pub sha256_or_b3: [u8; 32],
}

impl Zeroize for AttachmentCapability {
    fn zeroize(&mut self) {
        self.media_key.zeroize();
    }
}

impl Drop for AttachmentCapability {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for AttachmentCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentCapability")
            .field("blob_cid", &self.blob_cid)
            .field("mime", &self.mime)
            .field("total_bytes", &self.total_bytes)
            .field("chunk_count", &self.chunk_count)
            .field("media_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl AttachmentCapability {
    /// Borrow the `BLAKE3` digest of the original plaintext.
    #[must_use]
    pub const fn plaintext_blake3(&self) -> &[u8; 32] {
        &self.sha256_or_b3
    }

    /// Encode this capability as a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborEncode`].
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        encode_wbg0_cbor(self)
    }

    /// Decode an `AttachmentCapability` from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborDecode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let cap: Self = decode_wbg0_cbor(bytes)?;
        if cap.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        Ok(cap)
    }

    /// Encode this capability as a canonical `"WBG0:<base64url_no_pad>"` string.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborEncode`].
    pub fn to_wbg0_string(&self) -> Result<String> {
        if self.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        encode_wbg0_cbor_string(self)
    }

    /// Decode an `AttachmentCapability` from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::Base64Decode`], or
    /// [`CryptoError::CborDecode`].
    pub fn from_wbg0_string(encoded: &str) -> Result<Self> {
        let cap: Self = decode_wbg0_cbor_string(encoded)?;
        if cap.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        Ok(cap)
    }
}

/// Deterministically derive the 24-byte `XChaCha20-Poly1305` nonce for `(media_key, chunk_index, is_final)`.
#[must_use]
pub fn derive_media_chunk_nonce(
    media_key: &MediaKey,
    chunk_index: u32,
    is_final: bool,
) -> [u8; 24] {
    let mut input = Zeroizing::new([0u8; 37]);
    input[..32].copy_from_slice(media_key.as_bytes());
    input[32..36].copy_from_slice(&chunk_index.to_be_bytes());
    input[36] = u8::from(is_final);
    let derived = Zeroizing::new(blake3::derive_key(MEDIA_NONCE_DOMAIN, &*input));
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&derived[..24]);
    nonce
}

fn derive_media_aead_key(media_key: &MediaKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        MEDIA_AEAD_KEY_DOMAIN,
        media_key.as_bytes(),
    ))
}

fn build_media_chunk_aad(chunk_index: u32, total_chunks: u32, is_final: bool) -> [u8; 35] {
    let mut aad = [0u8; 35];
    aad[..22].copy_from_slice(MEDIA_AAD_PREFIX);
    aad[22..26].copy_from_slice(&SUITE_TAG);
    aad[26..30].copy_from_slice(&chunk_index.to_be_bytes());
    aad[30..34].copy_from_slice(&total_chunks.to_be_bytes());
    aad[34] = u8::from(is_final);
    aad
}

/// Authenticates one media chunk for playback using a capability received in an
/// encrypted message. Use [`decrypt_media`] to verify the complete object digest.
///
/// # Errors
/// Returns an error if the capability geometry, chunk size or tag is invalid.
pub fn decrypt_media_chunk(
    cap: &AttachmentCapability,
    index: u32,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if cap.suite != SUITE_TAG {
        return Err(CryptoError::InvalidSuitePrefix);
    }
    let chunk_bytes = MEDIA_CHUNK_BYTES as u64;
    if u64::from(cap.chunk_count) != cap.total_bytes.div_ceil(chunk_bytes).max(1)
        || index >= cap.chunk_count
    {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "invalid chunk geometry",
        });
    }
    let expected_bytes = (cap.total_bytes - u64::from(index) * chunk_bytes).min(chunk_bytes);
    if ciphertext.len() as u64 != expected_bytes + AEAD_TAG_BYTES as u64 {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "invalid ciphertext chunk length",
        });
    }
    let is_final = index + 1 == cap.chunk_count;
    let nonce = derive_media_chunk_nonce(&cap.media_key, index, is_final);
    let aad = build_media_chunk_aad(index, cap.chunk_count, is_final);
    let key = derive_media_aead_key(&cap.media_key);
    XChaCha20Poly1305::new(Key::from_slice(&*key))
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)
}

/// Split `plaintext` into `<= 64 KiB` chunks, encrypt each chunk before transfer with
/// `XChaCha20-Poly1305` binding `(chunk_index, total_chunks)` as AAD, and compute
/// `BlobCid = BLAKE3(concat_encrypted_chunks)`.
///
/// # Errors
///
/// Returns [`CryptoError::EntropyUnavailable`], [`CryptoError::InvalidMediaChunk`],
/// or [`CryptoError::AeadFailed`].
pub fn encrypt_media(
    plaintext: &[u8],
    mime: &str,
) -> Result<(Vec<EncryptedChunk>, AttachmentCapability)> {
    let media_key = MediaKey::generate()?;
    encrypt_media_with_key(plaintext, mime, media_key)
}

/// Deterministic helper encrypting `plaintext` under a caller-supplied [`MediaKey`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidMediaChunk`] or [`CryptoError::AeadFailed`].
pub fn encrypt_media_with_key(
    plaintext: &[u8],
    mime: &str,
    media_key: MediaKey,
) -> Result<(Vec<EncryptedChunk>, AttachmentCapability)> {
    let raw_slices: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(MEDIA_CHUNK_BYTES).collect()
    };

    let total_chunks =
        u32::try_from(raw_slices.len()).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "media exceeds maximum u32 chunk count",
        })?;
    let total_bytes =
        u64::try_from(plaintext.len()).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "media length overflow",
        })?;

    let aead_key = derive_media_aead_key(&media_key);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*aead_key));
    let mut cid_hasher = blake3::Hasher::new();
    let mut chunks = Vec::with_capacity(raw_slices.len());

    for (idx, slice) in raw_slices.into_iter().enumerate() {
        let chunk_index = u32::try_from(idx).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "chunk index overflow",
        })?;
        let is_final = chunk_index + 1 == total_chunks;
        let nonce = derive_media_chunk_nonce(&media_key, chunk_index, is_final);
        let aad = build_media_chunk_aad(chunk_index, total_chunks, is_final);

        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: slice,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;

        cid_hasher.update(&ciphertext);
        chunks.push(EncryptedChunk {
            chunk_index,
            is_final,
            nonce,
            ciphertext,
        });
    }

    let blob_cid = BlobCid(*cid_hasher.finalize().as_bytes());
    let sha256_or_b3 = *blake3::hash(plaintext).as_bytes();
    let capability = AttachmentCapability {
        suite: SUITE_TAG,
        blob_cid,
        media_key,
        mime: mime.to_owned(),
        total_bytes,
        chunk_count: total_chunks,
        sha256_or_b3,
    };

    Ok((chunks, capability))
}

/// Reconstruct [`EncryptedChunk`] descriptors from raw ciphertext slices fetched from a `BlockStore`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidMediaChunk`] if `raw_ciphertexts.len() != cap.chunk_count`.
pub fn reconstruct_encrypted_chunks(
    raw_ciphertexts: &[Vec<u8>],
    cap: &AttachmentCapability,
) -> Result<Vec<EncryptedChunk>> {
    let expected =
        usize::try_from(cap.chunk_count).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "chunk count overflow",
        })?;
    if raw_ciphertexts.len() != expected || cap.chunk_count == 0 {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "chunk count mismatch",
        });
    }

    let mut out = Vec::with_capacity(expected);
    for (idx, ct) in raw_ciphertexts.iter().enumerate() {
        let chunk_index = u32::try_from(idx).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "chunk index overflow",
        })?;
        let is_final = chunk_index + 1 == cap.chunk_count;
        let nonce = derive_media_chunk_nonce(&cap.media_key, chunk_index, is_final);
        out.push(EncryptedChunk {
            chunk_index,
            is_final,
            nonce,
            ciphertext: ct.clone(),
        });
    }
    Ok(out)
}

/// Verify `BlobCid`, chunk ordering, chunk bounds, and per-chunk AEAD authentication tags,
/// returning the reassembled plaintext.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::InvalidMediaChunk`], or
/// [`CryptoError::AeadFailed`] on any chunk tampering, reordering, truncation, or CID mismatch.
pub fn decrypt_media(chunks: &[EncryptedChunk], cap: &AttachmentCapability) -> Result<Vec<u8>> {
    if cap.suite != SUITE_TAG {
        return Err(CryptoError::InvalidSuitePrefix);
    }
    if cap.chunk_count == 0 || chunks.is_empty() {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "attachment must contain at least one encrypted chunk",
        });
    }
    let expected_count =
        usize::try_from(cap.chunk_count).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "chunk count overflow",
        })?;
    if chunks.len() != expected_count {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "chunk count does not match capability",
        });
    }

    let mut cid_hasher = blake3::Hasher::new();
    for (idx, chunk) in chunks.iter().enumerate() {
        let expected_idx = u32::try_from(idx).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "chunk index overflow",
        })?;
        if chunk.chunk_index != expected_idx {
            return Err(CryptoError::InvalidMediaChunk {
                reason: "out-of-order or duplicate chunk index",
            });
        }
        let expected_final = expected_idx + 1 == cap.chunk_count;
        if chunk.is_final != expected_final {
            return Err(CryptoError::InvalidMediaChunk {
                reason: "invalid is_final chunk flag",
            });
        }
        if chunk.ciphertext.len() < AEAD_TAG_BYTES
            || chunk.ciphertext.len() > MEDIA_CHUNK_BYTES + AEAD_TAG_BYTES
        {
            return Err(CryptoError::InvalidMediaChunk {
                reason: "encrypted chunk size outside valid 64 KiB + tag bounds",
            });
        }
        let expected_nonce = derive_media_chunk_nonce(&cap.media_key, expected_idx, expected_final);
        if !bool::from(chunk.nonce.ct_eq(&expected_nonce)) {
            return Err(CryptoError::InvalidMediaChunk {
                reason: "chunk nonce does not match derived media nonce",
            });
        }
        cid_hasher.update(&chunk.ciphertext);
    }

    let computed_cid = *cid_hasher.finalize().as_bytes();
    if !bool::from(computed_cid.ct_eq(cap.blob_cid.as_bytes())) {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "BlobCid ciphertext digest mismatch",
        });
    }

    let alloc_cap =
        usize::try_from(cap.total_bytes).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "declared total_bytes exceeds addressable memory",
        })?;
    if alloc_cap > expected_count.saturating_mul(MEDIA_CHUNK_BYTES) {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "declared total_bytes exceeds chunk capacity",
        });
    }

    let aead_key = derive_media_aead_key(&cap.media_key);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*aead_key));
    let mut plaintext = Vec::with_capacity(alloc_cap);

    for chunk in chunks {
        let aad = build_media_chunk_aad(chunk.chunk_index, cap.chunk_count, chunk.is_final);
        let part = cipher
            .decrypt(
                XNonce::from_slice(&chunk.nonce),
                Payload {
                    msg: &chunk.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;
        if !chunk.is_final && part.len() != MEDIA_CHUNK_BYTES {
            return Err(CryptoError::InvalidMediaChunk {
                reason: "non-final chunk plaintext shorter than 64 KiB",
            });
        }
        plaintext.extend_from_slice(&part);
    }

    let actual_total =
        u64::try_from(plaintext.len()).map_err(|_| CryptoError::InvalidMediaChunk {
            reason: "reassembled length overflow",
        })?;
    if actual_total != cap.total_bytes {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "reassembled plaintext byte count mismatch",
        });
    }

    let actual_b3 = *blake3::hash(&plaintext).as_bytes();
    if !bool::from(actual_b3.ct_eq(&cap.sha256_or_b3)) {
        return Err(CryptoError::InvalidMediaChunk {
            reason: "reassembled plaintext BLAKE3 digest mismatch",
        });
    }

    Ok(plaintext)
}
