//! Bucket-padded `WBG0` `SealedEnvelope` wire codec, hop keypairs, and sealed bootstrap frames.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{OverlayError, Result};

/// Four-byte suite magic prefix on every `SealedEnvelope` wire frame.
pub const SUITE_TAG: [u8; 4] = *b"WBG0";

/// Canonical fixed-size `SealedEnvelope` wire buckets in bytes.
///
/// The `131_072` (128 KiB) bucket accommodates a 64 KiB (`65_536` B) encrypted
/// media chunk plus AEAD tag, `BlockPutChunk`/`BlockGetChunk` CBOR RPC metadata,
/// and outer `SealedEnvelope` framing in a single unfragmented frame.
pub const ENVELOPE_BUCKETS: [usize; 5] = [1024, 4096, 16_384, 65_536, 131_072];

/// Fixed outer cleartext header width: `magic (4) + bucket_code (1) + eph_pk (32) + nonce (24)`.
pub const ENVELOPE_HEADER_LEN: usize = 4 + 1 + 32 + 24;

/// `XChaCha20-Poly1305` authentication tag width in bytes.
pub const ENVELOPE_AEAD_TAG_LEN: usize = 16;

/// Inner decrypted payload byte-length prefix (`u32` big-endian).
pub const ENVELOPE_LENGTH_PREFIX_LEN: usize = 4;

/// Total outer + inner framing overhead per `SealedEnvelope` layer (`81` bytes).
pub const ENVELOPE_OVERHEAD_BYTES: usize =
    ENVELOPE_HEADER_LEN + ENVELOPE_AEAD_TAG_LEN + ENVELOPE_LENGTH_PREFIX_LEN;

/// Maximum inner payload bytes that fit inside the largest `SealedEnvelope` bucket.
pub const MAX_ENVELOPE_PAYLOAD_LEN: usize =
    ENVELOPE_BUCKETS[ENVELOPE_BUCKETS.len() - 1] - ENVELOPE_OVERHEAD_BYTES;

/// Domain-separation context for `X25519` per-hop `SealedEnvelope` AEAD keys.
pub const HOP_SEAL_KDF_DOMAIN: &str = "wbg.v0.overlay-hop-seal";

/// Domain-separation context for sealed peer bootstrap key discovery envelopes.
pub const BOOTSTRAP_HELLO_DOMAIN: &str = "wbg.v0.bootstrap-hello";

/// Domain separation for the responder's bootstrap hop-key possession proof.
const BOOTSTRAP_HOP_PROOF_DOMAIN: &str = "wbg.v0.bootstrap-hop-proof";

/// Returns `true` if `len` is an exact member of [`ENVELOPE_BUCKETS`].
#[must_use]
pub fn is_valid_bucket_len(len: usize) -> bool {
    ENVELOPE_BUCKETS.contains(&len)
}

/// Returns `(bucket_code, bucket_byte_len)` for the smallest bucket fitting `payload_len`
/// with index at least `min_bucket_code`.
///
/// # Errors
///
/// Returns [`OverlayError::PayloadTooLarge`] if `payload_len` plus framing overhead
/// exceeds the largest bucket in [`ENVELOPE_BUCKETS`].
pub fn select_bucket(payload_len: usize, min_bucket_code: u8) -> Result<(u8, usize)> {
    let required = payload_len
        .checked_add(ENVELOPE_OVERHEAD_BYTES)
        .ok_or(OverlayError::PayloadTooLarge(payload_len))?;

    for (idx, &bucket_size) in ENVELOPE_BUCKETS.iter().enumerate() {
        let code = u8::try_from(idx).map_err(|_| OverlayError::PayloadTooLarge(payload_len))?;
        if code >= min_bucket_code && required <= bucket_size {
            return Ok((code, bucket_size));
        }
    }
    Err(OverlayError::PayloadTooLarge(payload_len))
}

pub(crate) fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::getrandom(dest).map_err(|_| OverlayError::Csprng)
}

pub(crate) fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out)
        .map_err(|_| OverlayError::Serialization("cbor encode"))?;
    Ok(out)
}

pub(crate) fn decode_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    ciborium::from_reader(bytes).map_err(|_| OverlayError::Serialization("cbor decode"))
}

/// Static or ephemeral `X25519` hop keypair for onion layer decryption and bootstrap replies.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HopKeyPair {
    secret: [u8; 32],
    public: [u8; 32],
}

impl HopKeyPair {
    /// Generates a fresh `X25519` hop keypair from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Csprng`] if OS randomness is unavailable.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_random(&mut *seed)?;
        Ok(Self::from_secret_bytes(*seed))
    }

    /// Reconstructs a `HopKeyPair` deterministically from 32 secret bytes.
    #[must_use]
    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        let sk = StaticSecret::from(secret);
        let pk = PublicKey::from(&sk);
        let public = pk.to_bytes();
        let mut sk_bytes = sk.to_bytes();
        let out = Self {
            secret: sk_bytes,
            public,
        };
        sk_bytes.zeroize();
        out
    }

    /// Returns the 32-byte `X25519` public key.
    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Returns a reference to the 32-byte `X25519` secret key.
    #[must_use]
    pub const fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }
}

impl fmt::Debug for HopKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HopKeyPair")
            .field("public", &"[REDACTED]")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Public transport descriptor exchanged inside sealed bootstrap envelopes.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct NodePublicDescriptor {
    /// Node `X25519` onion hop public key.
    pub hop_x25519_pk: [u8; 32],
    /// Whether this node accepts and forwards blind multi-hop onion layers.
    pub relay_capable: bool,
}

impl NodePublicDescriptor {
    /// Formats a `"host:port#<b64url_hop_pk>"` peer connection specifier.
    #[must_use]
    pub fn format_peer_spec(&self, host_port: &str) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(self.hop_x25519_pk);
        format!("{host_port}#{encoded}")
    }

    /// Serializes this descriptor to canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Serialization`] if CBOR encoding fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_cbor(self)
    }

    /// Deserializes a `NodePublicDescriptor` from CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::Serialization`] if CBOR decoding fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        decode_cbor(bytes)
    }
}

impl fmt::Debug for NodePublicDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodePublicDescriptor")
            .field("hop_x25519_pk", &"[REDACTED]")
            .field("relay_capable", &self.relay_capable)
            .finish()
    }
}

/// Sealed bootstrap request payload encrypted under `BLAKE3::derive_key("wbg.v0.bootstrap-hello", b"WBG0")`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct BootstrapHello {
    /// One-shot ephemeral `X25519` public key for sealing the reply envelope.
    pub reply_ephemeral_pk: [u8; 32],
    /// Random 16-byte challenge echoed in `BootstrapReply` to bind freshness.
    pub challenge: [u8; 16],
    /// The client requires managed router and device roles on this stream.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_mesh: bool,
}

impl fmt::Debug for BootstrapHello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapHello")
            .field("reply_ephemeral_pk", &"[REDACTED]")
            .field("challenge", &"[REDACTED]")
            .finish()
    }
}

/// Sealed bootstrap response payload encrypted to `BootstrapHello::reply_ephemeral_pk`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
pub struct BootstrapReply {
    /// Responder's public hop key and relay capability bit.
    pub descriptor: NodePublicDescriptor,
    /// Echoed 16-byte challenge from `BootstrapHello`.
    pub challenge: [u8; 16],
    /// Proof that the responder owns the hop key in `descriptor`.
    pub hop_proof: [u8; 32],
    /// One-use challenge for registering a tunnel on this connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_bind_challenge: Option<[u8; 16]>,
    /// Independent single-use challenge for a restricted submission stream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_challenge: Option<[u8; 16]>,
    /// Authenticated opt-in to managed router and device roles.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_mesh: bool,
    /// The relay supports receipts for queued frames after tunnel registration.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mailbox_receipts: bool,
    /// Up to 16 `relay_capable` peer specs (`"ip:port#<hop_pk_b64url>"`) gossiped by a relay.
    #[serde(default)]
    pub known_relays: Vec<String>,
}

impl fmt::Debug for BootstrapReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootstrapReply")
            .field("descriptor", &self.descriptor)
            .field("challenge", &"[REDACTED]")
            .field("hop_proof", &"[REDACTED]")
            .field("relay_bind_challenge", &"[REDACTED]")
            .field("known_relays_len", &self.known_relays.len())
            .finish()
    }
}

impl BootstrapReply {
    /// Binds this reply to the responder's hop secret and the initiator's ephemeral key.
    ///
    /// # Errors
    /// Refuses a descriptor for a different key or non-contributory key agreement.
    pub fn prove_hop_key(
        &mut self,
        responder: &HopKeyPair,
        reply_ephemeral_pk: &[u8; 32],
    ) -> Result<()> {
        if !bool::from(self.descriptor.hop_x25519_pk.ct_eq(&responder.public_key())) {
            return Err(OverlayError::BootstrapVerificationFailed);
        }
        let shared = derive_open_aead_key(responder.secret_bytes(), reply_ephemeral_pk)?;
        self.hop_proof = bootstrap_hop_proof(&shared, self)?;
        Ok(())
    }

    fn verify_hop_key(&self, reply_ephemeral_sk: &[u8; 32]) -> Result<()> {
        let secret = StaticSecret::from(*reply_ephemeral_sk);
        let ephemeral_pk = PublicKey::from(&secret).to_bytes();
        let shared = derive_seal_aead_key(
            reply_ephemeral_sk,
            &ephemeral_pk,
            &self.descriptor.hop_x25519_pk,
        )?;
        let expected = bootstrap_hop_proof(&shared, self)?;
        if !bool::from(self.hop_proof.ct_eq(&expected)) {
            return Err(OverlayError::BootstrapVerificationFailed);
        }
        Ok(())
    }
}

fn bootstrap_hop_proof(shared: &[u8; 32], reply: &BootstrapReply) -> Result<[u8; 32]> {
    let common = (
        &reply.descriptor,
        reply.challenge,
        reply.relay_bind_challenge,
        reply.mailbox_receipts,
        &reply.known_relays,
    );
    // Keep both earlier transcripts byte-for-byte on ordinary and v1 profiles.
    let fields = match (reply.managed_mesh, reply.submission_challenge) {
        (true, challenge) => encode_cbor(&(common, challenge, true))?,
        (false, Some(challenge)) => encode_cbor(&(common, challenge))?,
        (false, None) => encode_cbor(&common)?,
    };
    let key = Zeroizing::new(blake3::derive_key(BOOTSTRAP_HOP_PROOF_DOMAIN, shared));
    Ok(*blake3::keyed_hash(&key, &fields).as_bytes())
}

/// Fixed-bucket opaque `WBG0` wire envelope.
///
/// Wire layout (`ENVELOPE_BUCKETS[bucket_code]` bytes total):
/// `[magic: b"WBG0" (4B) | bucket_code: u8 (1B) | eph_x25519_pk: [u8; 32] | nonce: [u8; 24] | aead_ciphertext_and_tag]`
///
/// Inner decrypted plaintext (`bucket_size - 77` bytes):
/// `[payload_len: u32_be (4B) | inner_cbor (payload_len B) | zero_padding]`
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    #[serde(with = "crate::byte_serde")]
    wire_bytes: Vec<u8>,
}

impl SealedEnvelope {
    /// Validates and wraps raw wire bytes as a canonical `SealedEnvelope`.
    ///
    /// Checks exact bucket size membership in [`ENVELOPE_BUCKETS`], `"WBG0"` magic,
    /// and consistency between `bucket_code` and total byte length.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::InvalidBucketLength`], [`OverlayError::InvalidMagic`],
    /// or [`OverlayError::BucketCodeMismatch`] if any wire invariant fails.
    pub fn from_wire_bytes(wire_bytes: Vec<u8>) -> Result<Self> {
        let expected_idx = ENVELOPE_BUCKETS
            .iter()
            .position(|&size| size == wire_bytes.len())
            .ok_or(OverlayError::InvalidBucketLength(wire_bytes.len()))?;

        if wire_bytes[0..4] != SUITE_TAG {
            return Err(OverlayError::InvalidMagic);
        }

        if usize::from(wire_bytes[4]) != expected_idx {
            return Err(OverlayError::BucketCodeMismatch);
        }

        Ok(Self { wire_bytes })
    }

    /// Borrows the complete bucket-padded wire frame.
    #[must_use]
    pub fn as_wire_bytes(&self) -> &[u8] {
        &self.wire_bytes
    }

    /// Consumes the envelope and returns the underlying wire frame bytes.
    #[must_use]
    pub fn into_wire_bytes(self) -> Vec<u8> {
        self.wire_bytes
    }

    /// Returns the bucket code (`0..5`).
    #[must_use]
    pub fn bucket_code(&self) -> u8 {
        self.wire_bytes[4]
    }

    /// Returns the total wire frame size in bytes (always in [`ENVELOPE_BUCKETS`]).
    #[must_use]
    pub fn bucket_size(&self) -> usize {
        self.wire_bytes.len()
    }

    /// Returns the 32-byte header ephemeral `X25519` public key slot.
    #[must_use]
    pub fn ephemeral_pk(&self) -> [u8; 32] {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&self.wire_bytes[5..37]);
        pk
    }

    /// Returns the 24-byte `XChaCha20-Poly1305` nonce from the outer header.
    #[must_use]
    pub fn nonce(&self) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&self.wire_bytes[37..61]);
        nonce
    }

    /// Seals `inner_bytes` to `recipient_hop_pk` using a fresh ephemeral `X25519` keypair,
    /// `BLAKE3` hop KDF, and `XChaCha20-Poly1305` padded to the smallest fitting bucket.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::PayloadTooLarge`], [`OverlayError::NonContributoryKeyAgreement`],
    /// or [`OverlayError::Csprng`] on failure.
    pub fn seal_to_x25519(recipient_hop_pk: &[u8; 32], inner_bytes: &[u8]) -> Result<Self> {
        Self::seal_to_x25519_in_bucket(recipient_hop_pk, inner_bytes, 0)
    }

    /// Seals `inner_bytes` to `recipient_hop_pk` into a bucket with code `>= min_bucket_code`.
    ///
    /// # Errors
    ///
    /// Returns an error if `inner_bytes` exceeds bucket capacity or key agreement is non-contributory.
    pub fn seal_to_x25519_in_bucket(
        recipient_hop_pk: &[u8; 32],
        inner_bytes: &[u8],
        min_bucket_code: u8,
    ) -> Result<Self> {
        let eph = HopKeyPair::generate()?;
        let eph_pk = eph.public_key();
        let aead_key = derive_seal_aead_key(eph.secret_bytes(), &eph_pk, recipient_hop_pk)?;
        Self::seal_with_symmetric_key(&aead_key, &eph_pk, inner_bytes, min_bucket_code)
    }

    /// Decrypts and authenticates this `SealedEnvelope` using `recipient_hop_sk`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::AuthenticationFailed`], [`OverlayError::NonContributoryKeyAgreement`],
    /// or [`OverlayError::MalformedInnerFraming`] if verification fails.
    pub fn open_with_x25519(&self, recipient_hop_sk: &[u8; 32]) -> Result<Vec<u8>> {
        let eph_pk = self.ephemeral_pk();
        let aead_key = derive_open_aead_key(recipient_hop_sk, &eph_pk)?;
        self.open_with_symmetric_key(&aead_key)
    }

    /// Opens an endpoint-addressed envelope without exporting the identity
    /// secret. This authenticates the container only. The endpoint must
    /// separately verify its expected sender and the enclosed application data.
    ///
    /// # Errors
    ///
    /// Rejects invalid key agreement, authentication or framing.
    pub fn open_for_identity(&self, identity: &wbg_crypto::IdentityKeyPair) -> Result<Vec<u8>> {
        let ephemeral = self.ephemeral_pk();
        let shared = identity
            .diffie_hellman(&ephemeral)
            .map_err(|_| OverlayError::NonContributoryKeyAgreement)?;
        let key = derive_kdf_from_shared(&shared, &ephemeral, &identity.x25519_public_bytes())?;
        self.open_with_symmetric_key(&key)
    }

    /// Seals a `BootstrapHello` into a 1024-byte `WBG0` `SealedEnvelope` keyed by
    /// `BLAKE3::derive_key("wbg.v0.bootstrap-hello", b"WBG0")`.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization or CSPRNG fails.
    pub fn seal_bootstrap_hello(hello: &BootstrapHello) -> Result<Self> {
        let key = Zeroizing::new(blake3::derive_key(BOOTSTRAP_HELLO_DOMAIN, &SUITE_TAG));
        let inner_cbor = encode_cbor(hello)?;
        Self::seal_with_symmetric_key(&key, &hello.reply_ephemeral_pk, &inner_cbor, 0)
    }

    /// Opens and validates a `BootstrapHello` `SealedEnvelope`.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::AuthenticationFailed`] if the frame is not a valid
    /// `1024`-byte bootstrap-hello envelope.
    pub fn open_bootstrap_hello(&self) -> Result<BootstrapHello> {
        if self.bucket_code() != 0 {
            return Err(OverlayError::AuthenticationFailed);
        }
        let key = Zeroizing::new(blake3::derive_key(BOOTSTRAP_HELLO_DOMAIN, &SUITE_TAG));
        let inner_cbor = self.open_with_symmetric_key(&key)?;
        decode_cbor(&inner_cbor).map_err(|_| OverlayError::AuthenticationFailed)
    }

    /// Seals a `BootstrapReply` to the initiator's one-shot `reply_ephemeral_pk`.
    ///
    /// # Errors
    ///
    /// Returns an error if key agreement or serialization fails.
    pub fn seal_bootstrap_reply(
        reply_ephemeral_pk: &[u8; 32],
        reply: &BootstrapReply,
    ) -> Result<Self> {
        let inner_cbor = encode_cbor(reply)?;
        Self::seal_to_x25519(reply_ephemeral_pk, &inner_cbor)
    }

    /// Opens a `BootstrapReply` with the initiator's one-shot `reply_ephemeral_sk`
    /// and verifies the echoed 16-byte challenge in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::AuthenticationFailed`] or [`OverlayError::BootstrapVerificationFailed`]
    /// if AEAD decryption or challenge verification fails.
    pub fn open_bootstrap_reply(
        &self,
        reply_ephemeral_sk: &[u8; 32],
        expected_challenge: &[u8; 16],
    ) -> Result<NodePublicDescriptor> {
        Ok(self
            .open_bootstrap_reply_full(reply_ephemeral_sk, expected_challenge)?
            .descriptor)
    }

    /// Opens a full [`BootstrapReply`] (including any gossiped `known_relays` specs)
    /// with the initiator's one-shot `reply_ephemeral_sk` and verifies the echoed
    /// 16-byte challenge in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`OverlayError::AuthenticationFailed`] or [`OverlayError::BootstrapVerificationFailed`]
    /// if AEAD decryption or challenge verification fails.
    pub fn open_bootstrap_reply_full(
        &self,
        reply_ephemeral_sk: &[u8; 32],
        expected_challenge: &[u8; 16],
    ) -> Result<BootstrapReply> {
        let inner_cbor = self.open_with_x25519(reply_ephemeral_sk)?;
        let reply: BootstrapReply =
            decode_cbor(&inner_cbor).map_err(|_| OverlayError::BootstrapVerificationFailed)?;
        if !bool::from(reply.challenge.ct_eq(expected_challenge)) {
            return Err(OverlayError::BootstrapVerificationFailed);
        }
        reply.verify_hop_key(reply_ephemeral_sk)?;
        Ok(reply)
    }

    /// Low-level symmetric seal producing a canonical bucket-padded `WBG0` `SealedEnvelope`.
    pub(crate) fn seal_with_symmetric_key(
        aead_key: &[u8; 32],
        eph_pk_slot: &[u8; 32],
        inner_bytes: &[u8],
        min_bucket_code: u8,
    ) -> Result<Self> {
        let (bucket_code, bucket_size) = select_bucket(inner_bytes.len(), min_bucket_code)?;
        let payload_len_u32 = u32::try_from(inner_bytes.len())
            .map_err(|_| OverlayError::PayloadTooLarge(inner_bytes.len()))?;

        let mut nonce = [0u8; 24];
        fill_random(&mut nonce)?;

        let mut header = [0u8; ENVELOPE_HEADER_LEN];
        header[0..4].copy_from_slice(&SUITE_TAG);
        header[4] = bucket_code;
        header[5..37].copy_from_slice(eph_pk_slot);
        header[37..61].copy_from_slice(&nonce);

        let inner_plain_len = bucket_size - ENVELOPE_HEADER_LEN - ENVELOPE_AEAD_TAG_LEN;
        let mut plain = Zeroizing::new(vec![0u8; inner_plain_len]);
        plain[0..4].copy_from_slice(&payload_len_u32.to_be_bytes());
        plain[4..4 + inner_bytes.len()].copy_from_slice(inner_bytes);

        let cipher = XChaCha20Poly1305::new(Key::from_slice(aead_key));
        let ciphertext_and_tag = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &header,
                },
            )
            .map_err(|_| OverlayError::AuthenticationFailed)?;

        let mut wire_bytes = Vec::with_capacity(bucket_size);
        wire_bytes.extend_from_slice(&header);
        wire_bytes.extend_from_slice(&ciphertext_and_tag);
        debug_assert_eq!(wire_bytes.len(), bucket_size);

        Ok(Self { wire_bytes })
    }

    /// Low-level symmetric open verifying outer header AAD, `XChaCha20-Poly1305` tag,
    /// inner `u32_be` length bounds, and canonical zero padding.
    pub(crate) fn open_with_symmetric_key(&self, aead_key: &[u8; 32]) -> Result<Vec<u8>> {
        if self.wire_bytes.len() < ENVELOPE_OVERHEAD_BYTES {
            return Err(OverlayError::InvalidBucketLength(self.wire_bytes.len()));
        }
        let header = &self.wire_bytes[0..ENVELOPE_HEADER_LEN];
        let nonce = &self.wire_bytes[37..61];
        let body = &self.wire_bytes[ENVELOPE_HEADER_LEN..];

        let cipher = XChaCha20Poly1305::new(Key::from_slice(aead_key));
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: body,
                        aad: header,
                    },
                )
                .map_err(|_| OverlayError::AuthenticationFailed)?,
        );

        if plain.len() < ENVELOPE_LENGTH_PREFIX_LEN {
            return Err(OverlayError::MalformedInnerFraming);
        }

        let len_bytes: [u8; 4] = [plain[0], plain[1], plain[2], plain[3]];
        let payload_len = u32::from_be_bytes(len_bytes) as usize;
        let max_payload = plain.len() - ENVELOPE_LENGTH_PREFIX_LEN;
        if payload_len > max_payload {
            return Err(OverlayError::MalformedInnerFraming);
        }

        // Verify all trailing padding bytes are strictly zero.
        let mut non_zero_pad = 0u8;
        for &pad_byte in &plain[ENVELOPE_LENGTH_PREFIX_LEN + payload_len..] {
            non_zero_pad |= pad_byte;
        }
        if non_zero_pad != 0 {
            return Err(OverlayError::MalformedInnerFraming);
        }

        Ok(plain[ENVELOPE_LENGTH_PREFIX_LEN..ENVELOPE_LENGTH_PREFIX_LEN + payload_len].to_vec())
    }
}

impl fmt::Debug for SealedEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedEnvelope")
            .field("bucket_size", &self.wire_bytes.len())
            .field("payload", &"[REDACTED]")
            .finish()
    }
}

fn derive_seal_aead_key(
    ephemeral_secret: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let secret = StaticSecret::from(*ephemeral_secret);
    let peer = PublicKey::from(*recipient_public);
    let shared = secret.diffie_hellman(&peer);
    derive_kdf_from_shared(shared.as_bytes(), ephemeral_public, recipient_public)
}

fn derive_open_aead_key(
    recipient_secret: &[u8; 32],
    ephemeral_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let secret = StaticSecret::from(*recipient_secret);
    let recipient_public = PublicKey::from(&secret).to_bytes();
    let peer = PublicKey::from(*ephemeral_public);
    let shared = secret.diffie_hellman(&peer);
    derive_kdf_from_shared(shared.as_bytes(), ephemeral_public, &recipient_public)
}

fn derive_kdf_from_shared(
    shared_bytes: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    if bool::from(shared_bytes.ct_eq(&[0u8; 32])) {
        return Err(OverlayError::NonContributoryKeyAgreement);
    }

    let mut kdf_material = Zeroizing::new([0u8; 4 + 32 + 32 + 32]);
    kdf_material[0..4].copy_from_slice(&SUITE_TAG);
    kdf_material[4..36].copy_from_slice(shared_bytes);
    kdf_material[36..68].copy_from_slice(ephemeral_public);
    kdf_material[68..100].copy_from_slice(recipient_public);

    Ok(Zeroizing::new(blake3::derive_key(
        HOP_SEAL_KDF_DOMAIN,
        &*kdf_material,
    )))
}
