//! Endpoint subkey AEAD sealing/opening (`XChaCha20-Poly1305`) and `Ed25519` signing.

use std::fmt;
use std::io::Cursor;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{DhtError, Result};
use crate::schema::DhtSchema;
use crate::types::{OpaqueRecordId, RecordCapability, RecordSecret};
use crate::{MAX_SUBKEY_CIPHERTEXT_BYTES, SUITE_TAG};

/// `Poly1305` authentication tag overhead in bytes.
pub const AEAD_TAG_BYTES: usize = 16;

/// Maximum plaintext byte size that fits inside [`MAX_SUBKEY_CIPHERTEXT_BYTES`].
pub const MAX_SUBKEY_PLAINTEXT_BYTES: usize = MAX_SUBKEY_CIPHERTEXT_BYTES - AEAD_TAG_BYTES;

/// Domain-separation string for deriving per-subkey `XChaCha20-Poly1305` keys.
pub const DHT_SUBKEY_KDF_DOMAIN: &str = "wbg.v0.dht-subkey";

/// Maximum serialized `SignedSubkey` CBOR frame accepted by `from_cbor_bytes`.
const MAX_SIGNED_SUBKEY_CBOR_BYTES: usize = MAX_SUBKEY_CIPHERTEXT_BYTES + 1024;

/// Custom `serde` adapter for `[u8; 64]` `Ed25519` signatures (supporting both CBOR and JSON).
mod serde_bytes_64 {
    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Bytes64Visitor;

        impl<'de> Visitor<'de> for Bytes64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("64-byte Ed25519 signature")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"64 bytes"))
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                let len = v.len();
                v.try_into()
                    .map_err(|_| E::invalid_length(len, &"64 bytes"))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| DeError::invalid_length(idx, &"64 bytes"))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(DeError::invalid_length(65, &"64 bytes"));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(Bytes64Visitor)
    }
}

/// Custom `serde` adapter for compact CBOR byte-string encoding of `Vec<u8>` ciphertexts
/// (while remaining compatible with `serde_json` integer-sequence representations).
mod serde_byte_vec {
    use serde::de::{Error as DeError, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    use super::MAX_SUBKEY_CIPHERTEXT_BYTES;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ByteVecVisitor;

        impl<'de> Visitor<'de> for ByteVecVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("subkey ciphertext byte buffer")
            }

            fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                if v.len() > MAX_SUBKEY_CIPHERTEXT_BYTES {
                    return Err(E::invalid_length(v.len(), &"at most 32768 bytes"));
                }
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                if v.len() > MAX_SUBKEY_CIPHERTEXT_BYTES {
                    return Err(E::invalid_length(v.len(), &"at most 32768 bytes"));
                }
                Ok(v)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let cap = seq
                    .size_hint()
                    .unwrap_or(0)
                    .min(MAX_SUBKEY_CIPHERTEXT_BYTES);
                let mut out = Vec::with_capacity(cap);
                while let Some(byte) = seq.next_element::<u8>()? {
                    if out.len() >= MAX_SUBKEY_CIPHERTEXT_BYTES {
                        return Err(DeError::invalid_length(
                            out.len() + 1,
                            &"at most 32768 bytes",
                        ));
                    }
                    out.push(byte);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(ByteVecVisitor)
    }
}

/// Encrypt-then-sign DHT subkey entry verifiable zero-knowledge by untrusted storage nodes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSubkey {
    /// Target self-certifying record address.
    pub record_id: OpaqueRecordId,
    /// Subkey slot index within the record's [`DhtSchema`].
    pub subkey: u16,
    /// Strictly monotonic per-subkey sequence counter.
    pub seq: u64,
    /// `Ed25519` public key of the slot writer that signed this entry.
    pub writer_pk: [u8; 32],
    /// 192-bit `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; 24],
    /// AEAD ciphertext + 16-byte `Poly1305` authentication tag.
    #[serde(with = "serde_byte_vec")]
    pub ciphertext: Vec<u8>,
    /// `Ed25519` signature over `(b"WBG0" || record_id || subkey_be || seq_be || nonce || ciphertext)`.
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],
}

impl SignedSubkey {
    /// Serializes this `SignedSubkey` into canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidEncoding`] if CBOR serialization fails.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(140 + self.ciphertext.len());
        ciborium::into_writer(self, &mut buf)
            .map_err(|_| DhtError::InvalidEncoding("failed to serialize SignedSubkey CBOR"))?;
        Ok(buf)
    }

    /// Deserializes a `SignedSubkey` from CBOR bytes and validates payload size bounds.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidEncoding`], [`DhtError::PayloadTooShort`], or
    /// [`DhtError::PayloadTooLarge`] on malformed or out-of-range frames.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SIGNED_SUBKEY_CBOR_BYTES {
            return Err(DhtError::InvalidEncoding("SignedSubkey CBOR size invalid"));
        }
        let mut cursor = Cursor::new(bytes);
        let entry: Self = ciborium::from_reader(&mut cursor)
            .map_err(|_| DhtError::InvalidEncoding("malformed SignedSubkey CBOR"))?;
        if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != bytes.len() {
            return Err(DhtError::InvalidEncoding(
                "trailing bytes after SignedSubkey CBOR",
            ));
        }
        validate_ciphertext_bounds(&entry.ciphertext)?;
        Ok(entry)
    }
}

impl fmt::Debug for SignedSubkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedSubkey")
            .field("record_id", &self.record_id)
            .field("subkey", &self.subkey)
            .field("seq", &self.seq)
            .field("writer_pk_prefix", &&self.writer_pk[..4])
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

/// Validates ciphertext length against `[AEAD_TAG_BYTES, MAX_SUBKEY_CIPHERTEXT_BYTES]`.
pub(crate) fn validate_ciphertext_bounds(ciphertext: &[u8]) -> Result<()> {
    if ciphertext.len() < AEAD_TAG_BYTES {
        return Err(DhtError::PayloadTooShort {
            size: ciphertext.len(),
            min_size: AEAD_TAG_BYTES,
        });
    }
    if ciphertext.len() > MAX_SUBKEY_CIPHERTEXT_BYTES {
        return Err(DhtError::PayloadTooLarge {
            size: ciphertext.len(),
            max_size: MAX_SUBKEY_CIPHERTEXT_BYTES,
        });
    }
    Ok(())
}

/// Derives the per-subkey `XChaCha20-Poly1305` key via
/// `BLAKE3::derive_key("wbg.v0.dht-subkey", &(record_secret || subkey_u16_be))`.
#[must_use]
pub fn derive_subkey_aead_key(secret: &RecordSecret, subkey: u16) -> Zeroizing<[u8; 32]> {
    let mut kdf_material = Zeroizing::new([0u8; 34]);
    kdf_material[..32].copy_from_slice(secret.as_bytes());
    kdf_material[32..34].copy_from_slice(&subkey.to_be_bytes());
    Zeroizing::new(blake3::derive_key(DHT_SUBKEY_KDF_DOMAIN, &*kdf_material))
}

/// Builds the 42-byte AEAD Associated Authenticated Data (`record_id || subkey_u16_be || seq_u64_be`).
#[must_use]
pub fn build_subkey_aad(record_id: OpaqueRecordId, subkey: u16, seq: u64) -> [u8; 42] {
    let mut aad = [0u8; 42];
    aad[..32].copy_from_slice(record_id.as_bytes());
    aad[32..34].copy_from_slice(&subkey.to_be_bytes());
    aad[34..42].copy_from_slice(&seq.to_be_bytes());
    aad
}

/// Builds the exact `Ed25519` signing transcript:
/// `b"WBG0" || record_id || subkey_u16_be || seq_u64_be || nonce_24 || ciphertext`.
#[must_use]
pub fn build_signing_transcript(
    record_id: OpaqueRecordId,
    subkey: u16,
    seq: u64,
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(70 + ciphertext.len());
    msg.extend_from_slice(&SUITE_TAG);
    msg.extend_from_slice(record_id.as_bytes());
    msg.extend_from_slice(&subkey.to_be_bytes());
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(ciphertext);
    msg
}

/// Verifies the `Ed25519` signature and ciphertext size bounds of a `SignedSubkey`
/// without requiring `RecordSecret`.
///
/// # Errors
///
/// Returns [`DhtError::PayloadTooShort`], [`DhtError::PayloadTooLarge`], or
/// [`DhtError::InvalidSignature`] if verification fails.
pub fn verify_subkey_signature(entry: &SignedSubkey) -> Result<()> {
    validate_ciphertext_bounds(&entry.ciphertext)?;

    let vk = VerifyingKey::from_bytes(&entry.writer_pk).map_err(|_| DhtError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(DhtError::InvalidSignature);
    }

    let sig = Signature::from_bytes(&entry.signature);
    let transcript = build_signing_transcript(
        entry.record_id,
        entry.subkey,
        entry.seq,
        &entry.nonce,
        &entry.ciphertext,
    );
    vk.verify_strict(&transcript, &sig)
        .map_err(|_| DhtError::InvalidSignature)
}

/// Encrypts `plaintext` for `(record_id, subkey, seq)` using `XChaCha20-Poly1305` and signs
/// the sealed envelope with `writer_sk` using a fresh 24-byte OS CSPRNG nonce.
///
/// # Errors
///
/// Returns [`DhtError::PayloadTooLarge`] if `plaintext` plus AEAD tag exceeds
/// [`MAX_SUBKEY_CIPHERTEXT_BYTES`], or [`DhtError::DecryptionFailed`] on AEAD error.
pub fn seal_subkey(
    record_id: OpaqueRecordId,
    secret: &RecordSecret,
    subkey: u16,
    seq: u64,
    writer_sk: &SigningKey,
    plaintext: &[u8],
) -> Result<SignedSubkey> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    seal_subkey_with_nonce(record_id, secret, subkey, seq, writer_sk, nonce, plaintext)
}

/// Deterministic-nonce variant of [`seal_subkey`].
///
/// # Errors
///
/// Returns [`DhtError::PayloadTooLarge`] if `plaintext` exceeds [`MAX_SUBKEY_PLAINTEXT_BYTES`].
pub fn seal_subkey_with_nonce(
    record_id: OpaqueRecordId,
    secret: &RecordSecret,
    subkey: u16,
    seq: u64,
    writer_sk: &SigningKey,
    nonce: [u8; 24],
    plaintext: &[u8],
) -> Result<SignedSubkey> {
    if plaintext.len() > MAX_SUBKEY_PLAINTEXT_BYTES {
        return Err(DhtError::PayloadTooLarge {
            size: plaintext.len().saturating_add(AEAD_TAG_BYTES),
            max_size: MAX_SUBKEY_CIPHERTEXT_BYTES,
        });
    }

    let subkey_key = derive_subkey_aead_key(secret, subkey);
    let cipher = XChaCha20Poly1305::new((&*subkey_key).into());
    let aad = build_subkey_aad(record_id, subkey, seq);

    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| DhtError::DecryptionFailed)?;

    let transcript = build_signing_transcript(record_id, subkey, seq, &nonce, &ciphertext);
    let signature = writer_sk.sign(&transcript).to_bytes();
    let writer_public = writer_sk.verifying_key().to_bytes();

    Ok(SignedSubkey {
        record_id,
        subkey,
        seq,
        writer_pk: writer_public,
        nonce,
        ciphertext,
        signature,
    })
}

/// Verifies descriptor binding, writer slot authorization, and `Ed25519` signature, then
/// decrypts `entry.ciphertext` using `secret`.
///
/// # Errors
///
/// Returns [`DhtError::DescriptorMismatch`], [`DhtError::SubkeyOutOfBounds`],
/// [`DhtError::UnauthorizedWriter`], [`DhtError::InvalidSignature`], or
/// [`DhtError::DecryptionFailed`] if any authenticity or confidentiality check fails.
pub fn open_subkey(
    entry: &SignedSubkey,
    secret: &RecordSecret,
    expected_owner_and_schema: (&[u8; 32], &DhtSchema),
) -> Result<Vec<u8>> {
    let (owner_pk, schema) = expected_owner_and_schema;
    let expected_record_id = OpaqueRecordId::derive(owner_pk, schema)?;
    if entry.record_id != expected_record_id {
        return Err(DhtError::DescriptorMismatch {
            record_id: entry.record_id,
        });
    }

    schema.verify_writer(owner_pk, entry.subkey, &entry.writer_pk)?;
    verify_subkey_signature(entry)?;

    let subkey_key = derive_subkey_aead_key(secret, entry.subkey);
    let cipher = XChaCha20Poly1305::new((&*subkey_key).into());
    let aad = build_subkey_aad(entry.record_id, entry.subkey, entry.seq);

    cipher
        .decrypt(
            XNonce::from_slice(&entry.nonce),
            Payload {
                msg: &entry.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| DhtError::DecryptionFailed)
}

impl RecordCapability {
    /// Seals `plaintext` for `subkey` at `seq` after checking that `writer_sk` is authorized
    /// by `self.schema`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::UnauthorizedWriter`], [`DhtError::SubkeyOutOfBounds`], or sealing errors.
    pub fn seal_subkey(
        &self,
        subkey: u16,
        seq: u64,
        writer_sk: &SigningKey,
        plaintext: &[u8],
    ) -> Result<SignedSubkey> {
        self.validate()?;
        let signer_pubkey = writer_sk.verifying_key().to_bytes();
        self.schema
            .verify_writer(&self.owner_pk, subkey, &signer_pubkey)?;
        seal_subkey(
            self.record_id,
            &self.secret,
            subkey,
            seq,
            writer_sk,
            plaintext,
        )
    }

    /// Seals `plaintext` for `subkey` at `seq` using the capability's embedded `writer_secret`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::MissingWriterSecret`] if `self.writer_secret` is `None`, or
    /// slot/sealing errors.
    pub fn seal_delegated_subkey(
        &self,
        subkey: u16,
        seq: u64,
        plaintext: &[u8],
    ) -> Result<SignedSubkey> {
        let writer_sk = self
            .writer_signing_key()
            .ok_or(DhtError::MissingWriterSecret)?;
        self.seal_subkey(subkey, seq, &writer_sk, plaintext)
    }

    /// Verifies and decrypts `entry` against this capability's `(owner_pk, schema)` and `secret`.
    ///
    /// # Errors
    ///
    /// Propagates errors from [`open_subkey`].
    pub fn open_subkey(&self, entry: &SignedSubkey) -> Result<Vec<u8>> {
        self.validate()?;
        open_subkey(entry, &self.secret, (&self.owner_pk, &self.schema))
    }
}
