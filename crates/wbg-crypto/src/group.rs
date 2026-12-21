//! Spaces, Channels, Epoch KEM Revocation, and Encrypted Voice/Screen Call Frames.
//!
//! Provides:
//! - [`SpaceEpochKey`] & [`SpaceEpochBundle`]: per-member `X25519` + `XChaCha20-Poly1305` epoch
//!   key wrapping with cryptographic revocation on epoch rotation.
//! - [`SenderKeyState`], [`SenderKeyDistribution`], [`SenderKeyRecipientState`], [`ChannelCiphertext`]:
//!   `O(1)` channel encryption with `Ed25519` author signatures and bounded out-of-order windows.
//! - [`encrypt_call_frame`] & [`decrypt_call_frame`]: low-overhead `SFrame`-style packet AEAD
//!   keyed by [`SpaceEpochKey`] binding `(room_id || sender_id || seq_u64)`.

use std::collections::BTreeMap;
use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::framing::{SUITE_TAG, decode_wbg0_cbor, encode_wbg0_cbor, random_array, serde_sig64};
use crate::identity::{
    AccountId, IdentityDescriptor, IdentityKeyPair, parse_ed25519_pk, x25519_dh,
    x25519_public_from_secret,
};

/// Maximum number of skipped out-of-order channel messages per `(author, channel, epoch)`.
pub const MAX_SKIPPED_SENDER_KEYS: usize = 256;

const EPOCH_WRAP_DOMAIN: &str = "wbg.v0.space-epoch-wrap";
const EPOCH_BUNDLE_SIG_DOMAIN: &[u8] = b"wbg.v0.space-epoch-bundle";
const EPOCH_BUNDLE_HOUSE_RULES_V1_DOMAIN: &[u8] = b"wbg.v0.space-epoch-bundle.house-rules-v1";
const SK_CHAIN_STEP_INPUT: &[u8] = b"wbg.v0.sk-chain-step\x01";
const SK_MSG_KEY_INPUT: &[u8] = b"wbg.v0.sk-msg-key\x02";
const SK_NONCE_DOMAIN: &str = "wbg.v0.sk-hedged-nonce";
const SK_DIST_SEAL_DOMAIN: &str = "wbg.v0.sk-dist-seal";
const CHANNEL_AAD_PREFIX: &[u8] = b"wbg.v0.channel-aad";
const CALL_SUBKEY_PREFIX: &[u8] = b"wbg.v0.call-frame-key";
const CALL_NONCE_DOMAIN: &str = "wbg.v0.call-frame-nonce";
const CALL_AAD_PREFIX: &[u8] = b"wbg.v0.call-frame-aad";
const CALL_FRAME_HEADER_BYTES: usize = 4 + 8 + 24;
const AEAD_TAG_BYTES: usize = 16;

/// Symmetric 32-byte secret key for a specific Space `epoch`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SpaceEpochKey {
    #[zeroize(skip)]
    epoch: u64,
    key: [u8; 32],
}

impl SpaceEpochKey {
    /// Generate a fresh random `SpaceEpochKey` for `epoch` using OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EntropyUnavailable`] if OS CSPRNG fails.
    pub fn generate(epoch: u64) -> Result<Self> {
        let key = Zeroizing::new(random_array::<32>()?);
        Ok(Self { epoch, key: *key })
    }

    /// Construct a `SpaceEpochKey` from persisted `epoch` and 32-byte key material.
    #[must_use]
    pub const fn from_bytes(epoch: u64, key: [u8; 32]) -> Self {
        Self { epoch, key }
    }

    /// Active Space epoch number.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Borrow the 32-byte epoch secret key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

impl ConstantTimeEq for SpaceEpochKey {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.epoch.to_be_bytes().ct_eq(&other.epoch.to_be_bytes()) & self.key.ct_eq(&other.key)
    }
}

impl PartialEq for SpaceEpochKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SpaceEpochKey {}

impl fmt::Debug for SpaceEpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceEpochKey")
            .field("epoch", &self.epoch)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

/// Per-recipient `X25519` KEM + `XChaCha20-Poly1305` wrapped [`SpaceEpochKey`] entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedEpochKey {
    /// Authorized member's [`AccountId`].
    pub recipient_id: AccountId,
    /// Ephemeral `X25519` public key for this member's KEM wrap.
    pub ephemeral_x25519: [u8; 32],
    /// 24-byte `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; 24],
    /// Encrypted 32-byte epoch key + 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Signed Space epoch distribution bundle wrapping a [`SpaceEpochKey`] individually
/// for every currently authorized Space member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceEpochBundle {
    /// Suite tag (`*b"WBG0"`).
    pub suite: [u8; 4],
    /// Space identifier.
    pub space_id: String,
    /// Monotonic Space epoch number.
    pub epoch: u64,
    /// Space owner/admin identity descriptor that signed this bundle.
    pub issuer: IdentityDescriptor,
    /// Canonically sorted per-member KEM-wrapped epoch keys.
    pub entries: Vec<WrappedEpochKey>,
    /// `Ed25519` signature by `issuer` over the membership and any house rules digest.
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
    /// Public digest of the application's versioned house rules, when present.
    /// The application must match it to the terms shown before accepting them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub house_rules_v1_digest: Option<[u8; 32]>,
}

impl SpaceEpochBundle {
    fn entry_wrap_context(
        space_id: &str,
        epoch: u64,
        issuer_id: &AccountId,
        recipient_id: &AccountId,
        eph_pk: &[u8; 32],
    ) -> Vec<u8> {
        let space_bytes = space_id.as_bytes();
        let space_len = u32::try_from(space_bytes.len()).unwrap_or(u32::MAX);
        let mut ctx = Vec::with_capacity(4 + 4 + space_bytes.len() + 8 + 32 + 32 + 32);
        ctx.extend_from_slice(&SUITE_TAG);
        ctx.extend_from_slice(&space_len.to_be_bytes());
        ctx.extend_from_slice(space_bytes);
        ctx.extend_from_slice(&epoch.to_be_bytes());
        ctx.extend_from_slice(issuer_id.as_bytes());
        ctx.extend_from_slice(recipient_id.as_bytes());
        ctx.extend_from_slice(eph_pk);
        ctx
    }

    fn bundle_signing_transcript(
        space_id: &str,
        epoch: u64,
        issuer_id: &AccountId,
        entries: &[WrappedEpochKey],
        house_rules_v1_digest: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let space_bytes = space_id.as_bytes();
        let space_len = u32::try_from(space_bytes.len()).unwrap_or(u32::MAX);
        let count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let mut buf = Vec::with_capacity(128 + entries.len() * 112);
        // Keep the original transcript byte-for-byte when absent. A reader
        // that ignores the optional CBOR field must reject a rules bundle.
        if let Some(digest) = house_rules_v1_digest {
            buf.extend_from_slice(EPOCH_BUNDLE_HOUSE_RULES_V1_DOMAIN);
            buf.extend_from_slice(digest);
        } else {
            buf.extend_from_slice(EPOCH_BUNDLE_SIG_DOMAIN);
        }
        buf.extend_from_slice(&SUITE_TAG);
        buf.extend_from_slice(&space_len.to_be_bytes());
        buf.extend_from_slice(space_bytes);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(issuer_id.as_bytes());
        buf.extend_from_slice(&count.to_be_bytes());
        for entry in entries {
            let ct_len = u32::try_from(entry.ciphertext.len()).unwrap_or(u32::MAX);
            buf.extend_from_slice(entry.recipient_id.as_bytes());
            buf.extend_from_slice(&entry.ephemeral_x25519);
            buf.extend_from_slice(&entry.nonce);
            buf.extend_from_slice(&ct_len.to_be_bytes());
            buf.extend_from_slice(&entry.ciphertext);
        }
        buf
    }

    /// Seal `epoch_key` individually for each authorized member's [`IdentityDescriptor`].
    ///
    /// # Errors
    ///
    /// Returns an error if any member descriptor fails verification, OS CSPRNG fails,
    /// or a Diffie-Hellman agreement is non-contributory.
    pub fn seal(
        issuer: &IdentityKeyPair,
        space_id: &str,
        epoch_key: &SpaceEpochKey,
        authorized_members: &[IdentityDescriptor],
    ) -> Result<Self> {
        Self::seal_bundle(issuer, space_id, epoch_key, authorized_members, None)
    }

    /// Seal the epoch key and authenticate the supplied house rules digest.
    /// Retain the digest when reissuing membership or rotating the epoch.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::seal`].
    pub fn seal_with_house_rules(
        issuer: &IdentityKeyPair,
        space_id: &str,
        epoch_key: &SpaceEpochKey,
        authorized_members: &[IdentityDescriptor],
        digest: [u8; 32],
    ) -> Result<Self> {
        Self::seal_bundle(
            issuer,
            space_id,
            epoch_key,
            authorized_members,
            Some(digest),
        )
    }

    fn seal_bundle(
        issuer: &IdentityKeyPair,
        space_id: &str,
        epoch_key: &SpaceEpochKey,
        authorized_members: &[IdentityDescriptor],
        house_rules_v1_digest: Option<[u8; 32]>,
    ) -> Result<Self> {
        let mut deduped: BTreeMap<AccountId, &IdentityDescriptor> = BTreeMap::new();
        for member in authorized_members {
            member.verify()?;
            deduped.insert(member.account_id(), member);
        }

        let issuer_desc = issuer.descriptor();
        let issuer_id = issuer_desc.account_id();
        let mut entries = Vec::with_capacity(deduped.len());

        for (recipient_id, member_desc) in deduped {
            let eph_secret = Zeroizing::new(random_array::<32>()?);
            let eph_public = x25519_public_from_secret(&eph_secret);
            let dh = x25519_dh(&eph_secret, &member_desc.x25519_pk)?;

            let wrap_ctx = Self::entry_wrap_context(
                space_id,
                epoch_key.epoch(),
                &issuer_id,
                &recipient_id,
                &eph_public,
            );
            let mut kdf_in = Zeroizing::new(Vec::with_capacity(32 + wrap_ctx.len()));
            kdf_in.extend_from_slice(&*dh);
            kdf_in.extend_from_slice(&wrap_ctx);
            let wrap_key = Zeroizing::new(blake3::derive_key(EPOCH_WRAP_DOMAIN, &kdf_in));

            let nonce = random_array::<24>()?;
            let cipher = XChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
            let ciphertext = cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: epoch_key.as_bytes(),
                        aad: &wrap_ctx,
                    },
                )
                .map_err(|_| CryptoError::AeadFailed)?;

            entries.push(WrappedEpochKey {
                recipient_id,
                ephemeral_x25519: eph_public,
                nonce,
                ciphertext,
            });
        }

        let transcript = Self::bundle_signing_transcript(
            space_id,
            epoch_key.epoch(),
            &issuer_id,
            &entries,
            house_rules_v1_digest.as_ref(),
        );
        let signature = issuer.sign(&transcript);

        Ok(Self {
            suite: SUITE_TAG,
            space_id: space_id.to_owned(),
            epoch: epoch_key.epoch(),
            issuer: issuer_desc,
            entries,
            signature,
            house_rules_v1_digest,
        })
    }

    /// Generate a fresh `previous_epoch + 1` [`SpaceEpochKey`] and wrap it only for
    /// `remaining_members` (cryptographically excluding revoked members).
    /// For Spaces with house rules, generate the next key and call
    /// [`Self::seal_with_house_rules`] with the current digest instead.
    ///
    /// # Errors
    ///
    /// Returns an error if epoch overflows `u64`, any member descriptor is invalid, or CSPRNG fails.
    pub fn rotate_epoch(
        issuer: &IdentityKeyPair,
        space_id: &str,
        previous_epoch: u64,
        remaining_members: &[IdentityDescriptor],
    ) -> Result<(SpaceEpochKey, Self)> {
        let next_epoch = previous_epoch
            .checked_add(1)
            .ok_or(CryptoError::InvalidSessionState)?;
        let next_key = SpaceEpochKey::generate(next_epoch)?;
        let bundle = Self::seal(issuer, space_id, &next_key, remaining_members)?;
        Ok((next_key, bundle))
    }

    /// Verify the issuer identity and `Ed25519` bundle signature without decrypting.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::InvalidPublicKey`], or
    /// [`CryptoError::SignatureVerificationFailed`].
    pub fn verify(&self) -> Result<()> {
        if self.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        self.issuer.verify()?;
        let issuer_id = self.issuer.account_id();
        let transcript = Self::bundle_signing_transcript(
            &self.space_id,
            self.epoch,
            &issuer_id,
            &self.entries,
            self.house_rules_v1_digest.as_ref(),
        );
        self.issuer.verify_message(&transcript, &self.signature)
    }

    /// Unwrap this bundle's [`SpaceEpochKey`] using an authorized member's [`IdentityKeyPair`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::MemberNotAuthorized`] if `member_identity` is not in `entries`
    /// (e.g. after member revocation), or [`CryptoError::AeadFailed`] / [`CryptoError::SignatureVerificationFailed`]
    /// if the bundle was tampered with.
    pub fn open(&self, member_identity: &IdentityKeyPair) -> Result<SpaceEpochKey> {
        self.verify()?;
        let member_id = member_identity.account_id();
        let entry = self
            .entries
            .iter()
            .find(|item| item.recipient_id == member_id)
            .ok_or(CryptoError::MemberNotAuthorized)?;

        let dh = member_identity.diffie_hellman(&entry.ephemeral_x25519)?;
        let issuer_id = self.issuer.account_id();
        let wrap_ctx = Self::entry_wrap_context(
            &self.space_id,
            self.epoch,
            &issuer_id,
            &member_id,
            &entry.ephemeral_x25519,
        );
        let mut kdf_in = Zeroizing::new(Vec::with_capacity(32 + wrap_ctx.len()));
        kdf_in.extend_from_slice(&*dh);
        kdf_in.extend_from_slice(&wrap_ctx);
        let wrap_key = Zeroizing::new(blake3::derive_key(EPOCH_WRAP_DOMAIN, &kdf_in));

        let cipher = XChaCha20Poly1305::new(Key::from_slice(&*wrap_key));
        let raw_plain = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&entry.nonce),
                    Payload {
                        msg: &entry.ciphertext,
                        aad: &wrap_ctx,
                    },
                )
                .map_err(|_| CryptoError::AeadFailed)?,
        );
        let actual = raw_plain.len();
        let key_bytes: [u8; 32] =
            raw_plain
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidLength {
                    expected: 32,
                    actual,
                })?;
        Ok(SpaceEpochKey::from_bytes(self.epoch, key_bytes))
    }

    /// Encode this bundle as a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if verification or CBOR encoding fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.verify()?;
        encode_wbg0_cbor(self)
    }

    /// Decode and verify a `SpaceEpochBundle` from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns an error if framing, CBOR decoding, or signature verification fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bundle: Self = decode_wbg0_cbor(bytes)?;
        bundle.verify()?;
        Ok(bundle)
    }
}

fn step_sender_chain(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let next_ck = Zeroizing::new(*blake3::keyed_hash(chain_key, SK_CHAIN_STEP_INPUT).as_bytes());
    let msg_key = Zeroizing::new(*blake3::keyed_hash(chain_key, SK_MSG_KEY_INPUT).as_bytes());
    (next_ck, msg_key)
}

fn build_channel_aad(
    space_id: &str,
    channel_id: &str,
    epoch: u64,
    author_id: &AccountId,
    iteration: u64,
) -> Vec<u8> {
    let sp = space_id.as_bytes();
    let ch = channel_id.as_bytes();
    let sp_len = u32::try_from(sp.len()).unwrap_or(u32::MAX);
    let ch_len = u32::try_from(ch.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(32 + sp.len() + ch.len() + 56);
    aad.extend_from_slice(CHANNEL_AAD_PREFIX);
    aad.extend_from_slice(&sp_len.to_be_bytes());
    aad.extend_from_slice(sp);
    aad.extend_from_slice(&ch_len.to_be_bytes());
    aad.extend_from_slice(ch);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(author_id.as_bytes());
    aad.extend_from_slice(&iteration.to_be_bytes());
    aad
}

fn channel_signing_transcript(aad: &[u8], nonce: &[u8; 24], ciphertext: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + aad.len() + 24 + ciphertext.len());
    buf.extend_from_slice(&SUITE_TAG);
    buf.extend_from_slice(aad);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(ciphertext);
    buf
}

/// Encrypted + author-signed message produced by [`SenderKeyState::encrypt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelCiphertext {
    /// Suite tag (`*b"WBG0"`).
    pub suite: [u8; 4],
    /// Space identifier.
    pub space_id: String,
    /// Channel identifier.
    pub channel_id: String,
    /// Space epoch number.
    pub epoch: u64,
    /// Sender's [`AccountId`].
    pub author_id: AccountId,
    /// Sender-key chain iteration counter used for this message.
    pub iteration: u64,
    /// 24-byte `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; 24],
    /// `XChaCha20-Poly1305` ciphertext + 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
    /// `Ed25519` signature by the author's sender-key signing key.
    #[serde(with = "serde_sig64")]
    pub signature: [u8; 64],
}

impl ChannelCiphertext {
    /// Encode as a binary `WBG0` + CBOR frame.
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

    /// Decode from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborDecode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let ct: Self = decode_wbg0_cbor(bytes)?;
        if ct.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        Ok(ct)
    }
}

/// Secret sender-key distribution message shared with authorized Space/Channel members.
///
/// Zeroizes `chain_key` on drop and redacts it in `Debug`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SenderKeyDistribution {
    #[zeroize(skip)]
    suite: [u8; 4],
    #[zeroize(skip)]
    space_id: String,
    #[zeroize(skip)]
    channel_id: String,
    #[zeroize(skip)]
    epoch: u64,
    #[zeroize(skip)]
    author_id: AccountId,
    #[zeroize(skip)]
    iteration: u64,
    chain_key: [u8; 32],
    #[zeroize(skip)]
    verifying_key: [u8; 32],
}

impl SenderKeyDistribution {
    /// Target Space identifier.
    #[must_use]
    pub fn space_id(&self) -> &str {
        &self.space_id
    }

    /// Target Channel identifier.
    #[must_use]
    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    /// Active Space epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Author's [`AccountId`].
    #[must_use]
    pub const fn author_id(&self) -> AccountId {
        self.author_id
    }

    /// Starting chain iteration of this distribution.
    #[must_use]
    pub const fn iteration(&self) -> u64 {
        self.iteration
    }

    /// Author's `Ed25519` sender-key verifying public key.
    #[must_use]
    pub const fn verifying_key(&self) -> [u8; 32] {
        self.verifying_key
    }

    /// Serialize as a `WBG0` + CBOR payload (for transport inside an E2EE session).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::CborEncode`] on serialization failure.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_wbg0_cbor(self)
    }

    /// Deserialize a `SenderKeyDistribution` from `WBG0` + CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::CborDecode`], or
    /// [`CryptoError::InvalidPublicKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let dist: Self = decode_wbg0_cbor(bytes)?;
        if dist.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        let _ = parse_ed25519_pk(&dist.verifying_key)?;
        Ok(dist)
    }

    /// Seal this distribution under `epoch_key` so only members holding the active
    /// [`SpaceEpochKey`] can open it (for DHT channel slot publication).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EpochMismatch`] if `self.epoch != epoch_key.epoch()`,
    /// or [`CryptoError::AeadFailed`] on encryption failure.
    pub fn seal_with_epoch_key(&self, epoch_key: &SpaceEpochKey) -> Result<Vec<u8>> {
        if self.epoch != epoch_key.epoch() {
            return Err(CryptoError::EpochMismatch {
                expected: epoch_key.epoch(),
                actual: self.epoch,
            });
        }
        let plain = Zeroizing::new(self.to_bytes()?);
        let subkey = Zeroizing::new(blake3::derive_key(
            SK_DIST_SEAL_DOMAIN,
            epoch_key.as_bytes(),
        ));
        let nonce = random_array::<24>()?;
        let aad = self.epoch.to_be_bytes();
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&*subkey));
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;

        let mut out = Vec::with_capacity(4 + 8 + 24 + ct.len());
        out.extend_from_slice(&SUITE_TAG);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open and authenticate an epoch-sealed `SenderKeyDistribution`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EpochMismatch`] or [`CryptoError::AeadFailed`] if the caller
    /// lacks the matching [`SpaceEpochKey`] or the payload was tampered with.
    pub fn open_with_epoch_key(sealed: &[u8], epoch_key: &SpaceEpochKey) -> Result<Self> {
        if sealed.len() < 4 + 8 + 24 + AEAD_TAG_BYTES {
            return Err(CryptoError::InvalidLength {
                expected: 4 + 8 + 24 + AEAD_TAG_BYTES,
                actual: sealed.len(),
            });
        }
        if sealed[..4] != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        let mut ep_bytes = [0u8; 8];
        ep_bytes.copy_from_slice(&sealed[4..12]);
        let frame_epoch = u64::from_be_bytes(ep_bytes);
        if frame_epoch != epoch_key.epoch() {
            return Err(CryptoError::EpochMismatch {
                expected: epoch_key.epoch(),
                actual: frame_epoch,
            });
        }

        let subkey = Zeroizing::new(blake3::derive_key(
            SK_DIST_SEAL_DOMAIN,
            epoch_key.as_bytes(),
        ));
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&*subkey));
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&sealed[12..36]),
                    Payload {
                        msg: &sealed[36..],
                        aad: &ep_bytes,
                    },
                )
                .map_err(|_| CryptoError::AeadFailed)?,
        );
        let dist = Self::from_bytes(&plain)?;
        if dist.epoch != epoch_key.epoch() {
            return Err(CryptoError::EpochMismatch {
                expected: epoch_key.epoch(),
                actual: dist.epoch,
            });
        }
        Ok(dist)
    }
}

impl PartialEq for SenderKeyDistribution {
    fn eq(&self, other: &Self) -> bool {
        self.suite == other.suite
            && self.space_id == other.space_id
            && self.channel_id == other.channel_id
            && self.epoch == other.epoch
            && self.author_id == other.author_id
            && self.iteration == other.iteration
            && self.verifying_key == other.verifying_key
            && bool::from(self.chain_key.ct_eq(&other.chain_key))
    }
}

impl Eq for SenderKeyDistribution {}

impl fmt::Debug for SenderKeyDistribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyDistribution")
            .field("space_id", &self.space_id)
            .field("channel_id", &self.channel_id)
            .field("epoch", &self.epoch)
            .field("author_id", &self.author_id)
            .field("iteration", &self.iteration)
            .field("verifying_key", &hex::encode(self.verifying_key))
            .field("chain_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Per-author `O(1)` channel sender-key state (`XChaCha20-Poly1305` + `Ed25519` author signature).
///
/// Zeroizes `chain_key` and `signing_key` on drop and redacts them in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct SenderKeyState {
    suite: [u8; 4],
    space_id: String,
    channel_id: String,
    epoch: u64,
    author_id: AccountId,
    chain_key: [u8; 32],
    signing_key: [u8; 32],
    iteration: u64,
}

impl Zeroize for SenderKeyState {
    fn zeroize(&mut self) {
        self.chain_key.zeroize();
        self.signing_key.zeroize();
    }
}

impl Drop for SenderKeyState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SenderKeyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyState")
            .field("space_id", &self.space_id)
            .field("channel_id", &self.channel_id)
            .field("epoch", &self.epoch)
            .field("author_id", &self.author_id)
            .field("iteration", &self.iteration)
            .field("chain_key", &"[REDACTED]")
            .field("signing_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl SenderKeyState {
    /// Generate a fresh `SenderKeyState` for `(space_id, channel_id, epoch, author_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EntropyUnavailable`] if OS CSPRNG fails.
    pub fn generate(
        space_id: impl Into<String>,
        channel_id: impl Into<String>,
        epoch: u64,
        author_id: AccountId,
    ) -> Result<Self> {
        let chain_key = Zeroizing::new(random_array::<32>()?);
        let signing_key = Zeroizing::new(random_array::<32>()?);
        Ok(Self {
            suite: SUITE_TAG,
            space_id: space_id.into(),
            channel_id: channel_id.into(),
            epoch,
            author_id,
            chain_key: *chain_key,
            signing_key: *signing_key,
            iteration: 0,
        })
    }

    /// Space identifier.
    #[must_use]
    pub fn space_id(&self) -> &str {
        &self.space_id
    }

    /// Channel identifier.
    #[must_use]
    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    /// Active Space epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Author's [`AccountId`].
    #[must_use]
    pub const fn author_id(&self) -> AccountId {
        self.author_id
    }

    /// Next message chain iteration counter.
    #[must_use]
    pub const fn iteration(&self) -> u64 {
        self.iteration
    }

    /// Public `Ed25519` verifying key corresponding to `signing_key`.
    #[must_use]
    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.signing_key)
            .verifying_key()
            .to_bytes()
    }

    /// Export a [`SenderKeyDistribution`] snapshot at the current `iteration` for authorized members.
    #[must_use]
    pub fn export_distribution(&self) -> SenderKeyDistribution {
        SenderKeyDistribution {
            suite: SUITE_TAG,
            space_id: self.space_id.clone(),
            channel_id: self.channel_id.clone(),
            epoch: self.epoch,
            author_id: self.author_id,
            iteration: self.iteration,
            chain_key: self.chain_key,
            verifying_key: self.verifying_key_bytes(),
        }
    }

    /// Encrypt and sign a channel message, advancing the sender's chain key (forward secrecy).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AeadFailed`] or [`CryptoError::EntropyUnavailable`] on failure.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<ChannelCiphertext> {
        let iter = self.iteration;
        let next_iter = iter
            .checked_add(1)
            .ok_or(CryptoError::InvalidSessionState)?;
        let (next_ck, msg_key) = step_sender_chain(&self.chain_key);

        let os_rand = Zeroizing::new(random_array::<24>()?);
        let mut nonce_seed = Zeroizing::new([0u8; 56]);
        nonce_seed[..32].copy_from_slice(&*msg_key);
        nonce_seed[32..].copy_from_slice(&*os_rand);
        let nonce_full = Zeroizing::new(blake3::derive_key(SK_NONCE_DOMAIN, &*nonce_seed));
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&nonce_full[..24]);

        let aad = build_channel_aad(
            &self.space_id,
            &self.channel_id,
            self.epoch,
            &self.author_id,
            iter,
        );
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&*msg_key));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;

        let sig_transcript = channel_signing_transcript(&aad, &nonce, &ciphertext);
        let signer = SigningKey::from_bytes(&self.signing_key);
        let signature = signer.sign(&sig_transcript).to_bytes();

        self.chain_key.zeroize();
        self.chain_key = *next_ck;
        self.iteration = next_iter;

        Ok(ChannelCiphertext {
            suite: SUITE_TAG,
            space_id: self.space_id.clone(),
            channel_id: self.channel_id.clone(),
            epoch: self.epoch,
            author_id: self.author_id,
            iteration: iter,
            nonce,
            ciphertext,
            signature,
        })
    }

    /// Persist `SenderKeyState` as `WBG0` + CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::CborEncode`] on serialization failure.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_wbg0_cbor(self)
    }

    /// Restore `SenderKeyState` from `WBG0` + CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborDecode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let state: Self = decode_wbg0_cbor(bytes)?;
        if state.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        Ok(state)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SkippedSenderKey {
    #[zeroize(skip)]
    iteration: u64,
    message_key: [u8; 32],
}

/// Receiver state tracking one author's channel sender-key chain with out-of-order support.
///
/// Zeroizes `chain_key` and all cached skipped message keys on drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct SenderKeyRecipientState {
    suite: [u8; 4],
    space_id: String,
    channel_id: String,
    epoch: u64,
    author_id: AccountId,
    next_iteration: u64,
    chain_key: [u8; 32],
    verifying_key: [u8; 32],
    skipped_keys: Vec<SkippedSenderKey>,
}

impl Zeroize for SenderKeyRecipientState {
    fn zeroize(&mut self) {
        self.chain_key.zeroize();
        for item in &mut self.skipped_keys {
            item.zeroize();
        }
        self.skipped_keys.clear();
    }
}

impl Drop for SenderKeyRecipientState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for SenderKeyRecipientState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderKeyRecipientState")
            .field("space_id", &self.space_id)
            .field("channel_id", &self.channel_id)
            .field("epoch", &self.epoch)
            .field("author_id", &self.author_id)
            .field("next_iteration", &self.next_iteration)
            .field("skipped_keys_len", &self.skipped_keys.len())
            .field("chain_key", &"[REDACTED]")
            .field("skipped_keys", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl SenderKeyRecipientState {
    /// Initialize receiver state from a verified [`SenderKeyDistribution`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidPublicKey`] if the distribution's `Ed25519` key is weak or invalid.
    pub fn from_distribution(dist: &SenderKeyDistribution) -> Result<Self> {
        if dist.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        let _ = parse_ed25519_pk(&dist.verifying_key)?;
        Ok(Self {
            suite: SUITE_TAG,
            space_id: dist.space_id.clone(),
            channel_id: dist.channel_id.clone(),
            epoch: dist.epoch,
            author_id: dist.author_id,
            next_iteration: dist.iteration,
            chain_key: dist.chain_key,
            verifying_key: dist.verifying_key,
            skipped_keys: Vec::new(),
        })
    }

    /// Verify author signature and decrypt a [`ChannelCiphertext`], supporting out-of-order
    /// arrival up to [`MAX_SKIPPED_SENDER_KEYS`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EpochMismatch`], [`CryptoError::ContextMismatch`],
    /// [`CryptoError::SignatureVerificationFailed`], [`CryptoError::DuplicateOrReplayMessage`],
    /// [`CryptoError::TooManySkippedMessages`], or [`CryptoError::AeadFailed`].
    pub fn decrypt(&mut self, msg: &ChannelCiphertext) -> Result<Vec<u8>> {
        if msg.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        if msg.epoch != self.epoch {
            return Err(CryptoError::EpochMismatch {
                expected: self.epoch,
                actual: msg.epoch,
            });
        }
        if msg.space_id != self.space_id
            || msg.channel_id != self.channel_id
            || msg.author_id != self.author_id
        {
            return Err(CryptoError::ContextMismatch);
        }

        // Authenticate author Ed25519 signature BEFORE advancing any chain keys.
        let aad = build_channel_aad(
            &msg.space_id,
            &msg.channel_id,
            msg.epoch,
            &msg.author_id,
            msg.iteration,
        );
        let transcript = channel_signing_transcript(&aad, &msg.nonce, &msg.ciphertext);
        let vk = parse_ed25519_pk(&self.verifying_key)?;
        let sig = Signature::from_bytes(&msg.signature);
        vk.verify_strict(&transcript, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;

        if let Some(pos) = self
            .skipped_keys
            .iter()
            .position(|entry| entry.iteration == msg.iteration)
        {
            let cipher =
                XChaCha20Poly1305::new(Key::from_slice(&self.skipped_keys[pos].message_key));
            let plaintext = cipher
                .decrypt(
                    XNonce::from_slice(&msg.nonce),
                    Payload {
                        msg: &msg.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::AeadFailed)?;
            let mut consumed = self.skipped_keys.remove(pos);
            consumed.zeroize();
            return Ok(plaintext);
        }

        if msg.iteration < self.next_iteration {
            return Err(CryptoError::DuplicateOrReplayMessage);
        }

        let delta = usize::try_from(msg.iteration - self.next_iteration).unwrap_or(usize::MAX);
        if delta > MAX_SKIPPED_SENDER_KEYS {
            return Err(CryptoError::TooManySkippedMessages {
                requested: delta,
                max: MAX_SKIPPED_SENDER_KEYS,
            });
        }

        let mut staged = self.clone();
        let mut ck = Zeroizing::new(staged.chain_key);
        while staged.next_iteration < msg.iteration {
            let (next_ck, skipped_mk) = step_sender_chain(&ck);
            *ck = *next_ck;
            if staged.skipped_keys.len() >= MAX_SKIPPED_SENDER_KEYS {
                let mut evicted = staged.skipped_keys.remove(0);
                evicted.zeroize();
            }
            staged.skipped_keys.push(SkippedSenderKey {
                iteration: staged.next_iteration,
                message_key: *skipped_mk,
            });
            staged.next_iteration += 1;
        }

        let (final_ck, target_mk) = step_sender_chain(&ck);
        staged.chain_key = *final_ck;
        staged.next_iteration = msg
            .iteration
            .checked_add(1)
            .ok_or(CryptoError::InvalidSessionState)?;

        let cipher = XChaCha20Poly1305::new(Key::from_slice(&*target_mk));
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&msg.nonce),
                Payload {
                    msg: &msg.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AeadFailed)?;

        *self = staged;
        Ok(plaintext)
    }

    /// Persist `SenderKeyRecipientState` as `WBG0` + CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::CborEncode`] on serialization failure.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_wbg0_cbor(self)
    }

    /// Restore `SenderKeyRecipientState` from `WBG0` + CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::CborDecode`],
    /// [`CryptoError::InvalidPublicKey`], or [`CryptoError::InvalidSessionState`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let state: Self = decode_wbg0_cbor(bytes)?;
        if state.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        if state.skipped_keys.len() > MAX_SKIPPED_SENDER_KEYS {
            return Err(CryptoError::InvalidSessionState);
        }
        let _ = parse_ed25519_pk(&state.verifying_key)?;
        Ok(state)
    }
}

fn derive_call_subkey(
    epoch_key: &SpaceEpochKey,
    room_id: &str,
    sender_id: &AccountId,
) -> Zeroizing<[u8; 32]> {
    let room_bytes = room_id.as_bytes();
    let room_len = u32::try_from(room_bytes.len()).unwrap_or(u32::MAX);
    let mut info = Vec::with_capacity(32 + room_bytes.len() + 48);
    info.extend_from_slice(CALL_SUBKEY_PREFIX);
    info.extend_from_slice(&epoch_key.epoch().to_be_bytes());
    info.extend_from_slice(&room_len.to_be_bytes());
    info.extend_from_slice(room_bytes);
    info.extend_from_slice(sender_id.as_bytes());
    Zeroizing::new(*blake3::keyed_hash(epoch_key.as_bytes(), &info).as_bytes())
}

fn build_call_frame_aad(epoch: u64, room_id: &str, sender_id: &AccountId, seq: u64) -> Vec<u8> {
    let room_bytes = room_id.as_bytes();
    let room_len = u32::try_from(room_bytes.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(32 + room_bytes.len() + 56);
    aad.extend_from_slice(CALL_AAD_PREFIX);
    aad.extend_from_slice(&SUITE_TAG);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&room_len.to_be_bytes());
    aad.extend_from_slice(room_bytes);
    aad.extend_from_slice(sender_id.as_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

/// Encrypt a low-overhead real-time audio or screen-share packet (`SFrame`-style)
/// keyed by [`SpaceEpochKey`] and binding `(room_id || sender_id || seq)` as AAD.
///
/// Wire layout: `[b"WBG0" (4B) | epoch_u64_be (8B) | nonce (24B) | ciphertext_and_tag]`.
///
/// # Errors
///
/// Returns [`CryptoError::EntropyUnavailable`] or [`CryptoError::AeadFailed`].
pub fn encrypt_call_frame(
    epoch_key: &SpaceEpochKey,
    room_id: &str,
    sender_id: &AccountId,
    seq: u64,
    plaintext_frame: &[u8],
) -> Result<Vec<u8>> {
    let subkey = derive_call_subkey(epoch_key, room_id, sender_id);
    let os_rand = Zeroizing::new(random_array::<16>()?);
    let mut nonce_in = Zeroizing::new([0u8; 56]);
    nonce_in[..32].copy_from_slice(&*subkey);
    nonce_in[32..40].copy_from_slice(&seq.to_be_bytes());
    nonce_in[40..56].copy_from_slice(&*os_rand);
    let nonce_full = Zeroizing::new(blake3::derive_key(CALL_NONCE_DOMAIN, &*nonce_in));
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_full[..24]);

    let aad = build_call_frame_aad(epoch_key.epoch(), room_id, sender_id, seq);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*subkey));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext_frame,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;

    let mut frame = Vec::with_capacity(CALL_FRAME_HEADER_BYTES + ciphertext.len());
    frame.extend_from_slice(&SUITE_TAG);
    frame.extend_from_slice(&epoch_key.epoch().to_be_bytes());
    frame.extend_from_slice(&nonce);
    frame.extend_from_slice(&ciphertext);
    Ok(frame)
}

/// Authenticate and decrypt an `SFrame`-style voice or screen-share packet.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`], [`CryptoError::InvalidSuitePrefix`],
/// [`CryptoError::EpochMismatch`], or [`CryptoError::AeadFailed`] if `room_id`, `sender_id`,
/// `seq`, `epoch_key`, or ciphertext bytes do not match.
pub fn decrypt_call_frame(
    epoch_key: &SpaceEpochKey,
    room_id: &str,
    sender_id: &AccountId,
    seq: u64,
    encrypted_frame: &[u8],
) -> Result<Vec<u8>> {
    if encrypted_frame.len() < CALL_FRAME_HEADER_BYTES + AEAD_TAG_BYTES {
        return Err(CryptoError::InvalidLength {
            expected: CALL_FRAME_HEADER_BYTES + AEAD_TAG_BYTES,
            actual: encrypted_frame.len(),
        });
    }
    if encrypted_frame[..4] != SUITE_TAG {
        return Err(CryptoError::InvalidSuitePrefix);
    }
    let mut epoch_bytes = [0u8; 8];
    epoch_bytes.copy_from_slice(&encrypted_frame[4..12]);
    let frame_epoch = u64::from_be_bytes(epoch_bytes);
    if frame_epoch != epoch_key.epoch() {
        return Err(CryptoError::EpochMismatch {
            expected: epoch_key.epoch(),
            actual: frame_epoch,
        });
    }

    let nonce = &encrypted_frame[12..36];
    let ciphertext = &encrypted_frame[36..];
    let subkey = derive_call_subkey(epoch_key, room_id, sender_id);
    let aad = build_call_frame_aad(frame_epoch, room_id, sender_id, seq);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*subkey));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)
}
