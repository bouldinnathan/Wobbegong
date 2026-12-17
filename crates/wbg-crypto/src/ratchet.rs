//! Signal-style 1:1 Double Ratchet (`X25519` DH ratchet + `BLAKE3` symmetric chains + `XChaCha20-Poly1305`).

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CryptoError, Result};
use crate::framing::{SUITE_TAG, decode_wbg0_cbor, encode_wbg0_cbor, random_array};
use crate::identity::{AccountId, x25519_dh, x25519_public_from_secret};
use crate::x3dh::{SharedRootKey, SignedPreKeyPair};

/// Maximum number of skipped out-of-order message keys retained per session.
pub const MAX_SKIPPED_MESSAGE_KEYS: usize = 256;

const MAX_RETIRED_DH_KEYS: usize = 64;

const DR_ROOT_NEXT_DOMAIN: &str = "wbg.v0.dr-root-next";
const DR_CHAIN_INIT_DOMAIN: &str = "wbg.v0.dr-chain-init";
const DR_CHAIN_STEP_INPUT: &[u8] = b"wbg.v0.dr-chain-step\x01";
const DR_MSG_KEY_INPUT: &[u8] = b"wbg.v0.dr-msg-key\x02";
const DR_NONCE_DOMAIN: &str = "wbg.v0.dr-hedged-nonce";
const DR_PAIR_CONTEXT_DOMAIN: &str = "wbg.v0.dr-pair-context";

/// Canonical conversation context derived symmetrically from two [`AccountId`]s.
#[must_use]
pub fn canonical_dm_context(a: AccountId, b: AccountId) -> Vec<u8> {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(first.as_bytes());
    input[32..].copy_from_slice(second.as_bytes());
    blake3::derive_key(DR_PAIR_CONTEXT_DOMAIN, &input).to_vec()
}

fn kdf_rk(root_key: &[u8; 32], dh_out: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let prk = Zeroizing::new(*blake3::keyed_hash(root_key, dh_out).as_bytes());
    let next_root = Zeroizing::new(blake3::derive_key(DR_ROOT_NEXT_DOMAIN, &*prk));
    let chain_key = Zeroizing::new(blake3::derive_key(DR_CHAIN_INIT_DOMAIN, &*prk));
    (next_root, chain_key)
}

fn kdf_ck(chain_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let next_chain = Zeroizing::new(*blake3::keyed_hash(chain_key, DR_CHAIN_STEP_INPUT).as_bytes());
    let message_key = Zeroizing::new(*blake3::keyed_hash(chain_key, DR_MSG_KEY_INPUT).as_bytes());
    (next_chain, message_key)
}

fn hedged_nonce(message_key: &[u8; 32]) -> Result<[u8; 24]> {
    let os_rand = Zeroizing::new(random_array::<24>()?);
    let mut seed = Zeroizing::new([0u8; 56]);
    seed[..32].copy_from_slice(message_key);
    seed[32..].copy_from_slice(&*os_rand);
    let full = Zeroizing::new(blake3::derive_key(DR_NONCE_DOMAIN, &*seed));
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&full[..24]);
    Ok(nonce)
}

/// Public Double Ratchet header authenticated as AEAD associated data on every message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetHeader {
    /// Sender's current `X25519` ratchet public key.
    pub dh_public: [u8; 32],
    /// Number of messages sent in the sender's previous sending chain ($PN$).
    pub prev_chain_len: u32,
    /// Zero-based message index in the sender's current sending chain ($N$).
    pub msg_num: u32,
}

impl RatchetHeader {
    /// Deterministic 40-byte big-endian encoding bound into AEAD AAD.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[..32].copy_from_slice(&self.dh_public);
        out[32..36].copy_from_slice(&self.prev_chain_len.to_be_bytes());
        out[36..40].copy_from_slice(&self.msg_num.to_be_bytes());
        out
    }
}

/// Wire-ready `WBG0` Double Ratchet message (`RatchetHeader` + 24B nonce + AEAD ciphertext).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetMessage {
    /// Suite tag (`*b"WBG0"`).
    pub suite: [u8; 4],
    /// Authenticated ratchet header.
    pub header: RatchetHeader,
    /// 24-byte `XChaCha20-Poly1305` nonce.
    pub nonce: [u8; 24],
    /// `XChaCha20-Poly1305` ciphertext + 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl RatchetMessage {
    /// Serialize as a binary `WBG0` + CBOR frame.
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

    /// Deserialize from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborDecode`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let msg: Self = decode_wbg0_cbor(bytes)?;
        if msg.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        Ok(msg)
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SkippedMessageKey {
    #[zeroize(skip)]
    dh_public: [u8; 32],
    #[zeroize(skip)]
    msg_num: u32,
    message_key: [u8; 32],
}

fn build_ratchet_aad(header: &RatchetHeader, context: &[u8]) -> Vec<u8> {
    let hdr_bytes = header.to_canonical_bytes();
    let ctx_len = u32::try_from(context.len()).unwrap_or(u32::MAX);
    let mut aad = Vec::with_capacity(4 + 40 + 4 + context.len());
    aad.extend_from_slice(&SUITE_TAG);
    aad.extend_from_slice(&hdr_bytes);
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(context);
    aad
}

/// Stateful 1:1 Signal-style Double Ratchet session with bounded out-of-order recovery.
///
/// Zeroizes all root, chain, DH, and skipped message keys on drop and redacts
/// all key material in `Debug`.
#[derive(Clone, Serialize, Deserialize)]
pub struct DoubleRatchetSession {
    suite: [u8; 4],
    context: Vec<u8>,
    dh_self_secret: [u8; 32],
    dh_self_public: [u8; 32],
    dh_remote_public: Option<[u8; 32]>,
    root_key: [u8; 32],
    send_chain_key: Option<[u8; 32]>,
    recv_chain_key: Option<[u8; 32]>,
    send_count: u32,
    recv_count: u32,
    prev_send_count: u32,
    skipped_keys: Vec<SkippedMessageKey>,
    #[serde(default)]
    retired_dh_remotes: Vec<[u8; 32]>,
}

impl Zeroize for DoubleRatchetSession {
    fn zeroize(&mut self) {
        self.dh_self_secret.zeroize();
        self.root_key.zeroize();
        if let Some(ck) = &mut self.send_chain_key {
            ck.zeroize();
        }
        self.send_chain_key = None;
        if let Some(ck) = &mut self.recv_chain_key {
            ck.zeroize();
        }
        self.recv_chain_key = None;
        for entry in &mut self.skipped_keys {
            entry.zeroize();
        }
        self.skipped_keys.clear();
    }
}

impl Drop for DoubleRatchetSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for DoubleRatchetSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DoubleRatchetSession")
            .field("send_count", &self.send_count)
            .field("recv_count", &self.recv_count)
            .field("prev_send_count", &self.prev_send_count)
            .field("skipped_keys_len", &self.skipped_keys.len())
            .field("root_key", &"[REDACTED]")
            .field("dh_self_secret", &"[REDACTED]")
            .field("send_chain_key", &"[REDACTED]")
            .field("recv_chain_key", &"[REDACTED]")
            .field("skipped_keys", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl DoubleRatchetSession {
    /// Initialize an initiator (Alice) session after `x3dh_initiate`.
    ///
    /// `recipient_ratchet_pk` is the responder's signed prekey public key (`signed_prekey_x25519`).
    ///
    /// # Errors
    ///
    /// Returns an error if OS CSPRNG fails or `recipient_ratchet_pk` is invalid/non-contributory.
    pub fn new_initiator(
        shared_root: &SharedRootKey,
        recipient_ratchet_pk: [u8; 32],
        context: Vec<u8>,
    ) -> Result<Self> {
        let dh_self_secret = Zeroizing::new(random_array::<32>()?);
        let dh_self_public = x25519_public_from_secret(&dh_self_secret);
        let dh_out = x25519_dh(&dh_self_secret, &recipient_ratchet_pk)?;
        let (next_root, send_ck) = kdf_rk(shared_root.as_bytes(), &dh_out);

        Ok(Self {
            suite: SUITE_TAG,
            context,
            dh_self_secret: *dh_self_secret,
            dh_self_public,
            dh_remote_public: Some(recipient_ratchet_pk),
            root_key: *next_root,
            send_chain_key: Some(*send_ck),
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: Vec::new(),
            retired_dh_remotes: Vec::new(),
        })
    }

    /// Convenience constructor for initiator using canonical sorted `(local_id, remote_id)` context.
    ///
    /// # Errors
    ///
    /// Returns an error if OS CSPRNG fails or `recipient_ratchet_pk` is invalid.
    pub fn new_initiator_for_pair(
        shared_root: &SharedRootKey,
        recipient_ratchet_pk: [u8; 32],
        local_id: AccountId,
        remote_id: AccountId,
    ) -> Result<Self> {
        Self::new_initiator(
            shared_root,
            recipient_ratchet_pk,
            canonical_dm_context(local_id, remote_id),
        )
    }

    /// Initialize a responder (Bob) session after `x3dh_respond` using the responder's [`SignedPreKeyPair`].
    #[must_use]
    pub fn new_responder(
        shared_root: &SharedRootKey,
        responder_signed_prekey: &SignedPreKeyPair,
        context: Vec<u8>,
    ) -> Self {
        let secret = responder_signed_prekey.secret_bytes();
        Self::new_responder_from_secret(shared_root, *secret, context)
    }

    /// Convenience constructor for responder using canonical sorted `(local_id, remote_id)` context.
    #[must_use]
    pub fn new_responder_for_pair(
        shared_root: &SharedRootKey,
        responder_signed_prekey: &SignedPreKeyPair,
        local_id: AccountId,
        remote_id: AccountId,
    ) -> Self {
        Self::new_responder(
            shared_root,
            responder_signed_prekey,
            canonical_dm_context(local_id, remote_id),
        )
    }

    /// Initialize a responder session from raw 32-byte signed-prekey secret material.
    #[must_use]
    pub fn new_responder_from_secret(
        shared_root: &SharedRootKey,
        ratchet_secret: [u8; 32],
        context: Vec<u8>,
    ) -> Self {
        let dh_self_public = x25519_public_from_secret(&ratchet_secret);
        Self {
            suite: SUITE_TAG,
            context,
            dh_self_secret: ratchet_secret,
            dh_self_public,
            dh_remote_public: None,
            root_key: *shared_root.as_bytes(),
            send_chain_key: None,
            recv_chain_key: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: Vec::new(),
            retired_dh_remotes: Vec::new(),
        }
    }

    /// Number of skipped message keys currently cached for out-of-order messages.
    #[must_use]
    pub fn skipped_key_count(&self) -> usize {
        self.skipped_keys.len()
    }

    /// Current sending message counter (`Ns`).
    #[must_use]
    pub const fn send_count(&self) -> u32 {
        self.send_count
    }

    /// Current receiving message counter (`Nr`).
    #[must_use]
    pub const fn recv_count(&self) -> u32 {
        self.recv_count
    }

    /// Encrypt a plaintext payload and advance the symmetric sending chain.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::MissingSendingChain`] if called on an unprimed responder before
    /// receiving the initiator's first ratchet message, or [`CryptoError::AeadFailed`] on encryption failure.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage> {
        let current_ck = self
            .send_chain_key
            .ok_or(CryptoError::MissingSendingChain)?;
        let (next_ck, msg_key) = kdf_ck(&current_ck);

        let header = RatchetHeader {
            dh_public: self.dh_self_public,
            prev_chain_len: self.prev_send_count,
            msg_num: self.send_count,
        };
        let nonce = hedged_nonce(&msg_key)?;
        let aad = build_ratchet_aad(&header, &self.context);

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

        self.send_chain_key = Some(*next_ck);
        self.send_count = self
            .send_count
            .checked_add(1)
            .ok_or(CryptoError::InvalidSessionState)?;

        Ok(RatchetMessage {
            suite: SUITE_TAG,
            header,
            nonce,
            ciphertext,
        })
    }

    /// Authenticate and decrypt an incoming [`RatchetMessage`], handling DH ratchet steps
    /// and out-of-order delivery up to [`MAX_SKIPPED_MESSAGE_KEYS`].
    ///
    /// Atomic on error: if header bounds fail or AEAD tag verification fails, `self` is
    /// guaranteed to remain completely unmodified.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::DuplicateOrReplayMessage`] on replay,
    /// [`CryptoError::TooManySkippedMessages`] if the message jumps beyond 256 keys,
    /// or [`CryptoError::AeadFailed`] if ciphertext/header/context authentication fails.
    pub fn decrypt(&mut self, message: &RatchetMessage) -> Result<Vec<u8>> {
        if message.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        if bool::from(message.header.dh_public.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidPublicKey);
        }

        // Fast path: check if this message matches an already-cached skipped key.
        if let Some(pos) = self.skipped_keys.iter().position(|entry| {
            bool::from(entry.dh_public.ct_eq(&message.header.dh_public))
                && entry.msg_num == message.header.msg_num
        }) {
            let plaintext = Self::aead_open(
                &self.skipped_keys[pos].message_key,
                &message.nonce,
                &message.ciphertext,
                &message.header,
                &self.context,
            )?;
            let mut consumed = self.skipped_keys.remove(pos);
            consumed.zeroize();
            return Ok(plaintext);
        }

        // Any message referencing a retired remote DH ratchet key whose message key is not
        // in `skipped_keys` has already been decrypted (or evicted) and is a replay.
        if self
            .retired_dh_remotes
            .iter()
            .any(|old| bool::from(old.ct_eq(&message.header.dh_public)))
        {
            return Err(CryptoError::DuplicateOrReplayMessage);
        }

        // Stage ratchet transitions on a clone so failed authentication never mutates `self`.
        let mut staged = self.clone();
        let mut newly_skipped: usize = 0;

        let is_new_dh = match staged.dh_remote_public {
            Some(existing) => !bool::from(existing.ct_eq(&message.header.dh_public)),
            None => true,
        };

        if is_new_dh {
            if staged.recv_chain_key.is_some() {
                newly_skipped =
                    staged.skip_message_keys(message.header.prev_chain_len, newly_skipped)?;
            }
            staged.dh_ratchet_step(&message.header.dh_public)?;
        }

        if message.header.msg_num < staged.recv_count {
            return Err(CryptoError::DuplicateOrReplayMessage);
        }

        let _ = staged.skip_message_keys(message.header.msg_num, newly_skipped)?;

        let recv_ck = staged
            .recv_chain_key
            .ok_or(CryptoError::InvalidSessionState)?;
        let (next_ck, msg_key) = kdf_ck(&recv_ck);
        staged.recv_chain_key = Some(*next_ck);
        staged.recv_count = message
            .header
            .msg_num
            .checked_add(1)
            .ok_or(CryptoError::InvalidSessionState)?;

        let plaintext = Self::aead_open(
            &msg_key,
            &message.nonce,
            &message.ciphertext,
            &message.header,
            &staged.context,
        )?;

        *self = staged;
        Ok(plaintext)
    }

    fn skip_message_keys(&mut self, until: u32, already_skipped: usize) -> Result<usize> {
        if until < self.recv_count {
            return Ok(already_skipped);
        }
        let delta = usize::try_from(until - self.recv_count).unwrap_or(usize::MAX);
        let total_requested = already_skipped.saturating_add(delta);
        if total_requested > MAX_SKIPPED_MESSAGE_KEYS {
            return Err(CryptoError::TooManySkippedMessages {
                requested: total_requested,
                max: MAX_SKIPPED_MESSAGE_KEYS,
            });
        }
        if delta == 0 {
            return Ok(already_skipped);
        }

        let dh_remote = self
            .dh_remote_public
            .ok_or(CryptoError::InvalidSessionState)?;
        let mut ck = Zeroizing::new(
            self.recv_chain_key
                .ok_or(CryptoError::InvalidSessionState)?,
        );

        while self.recv_count < until {
            let (next_ck, mk) = kdf_ck(&ck);
            *ck = *next_ck;
            if self.skipped_keys.len() >= MAX_SKIPPED_MESSAGE_KEYS {
                let mut evicted = self.skipped_keys.remove(0);
                evicted.zeroize();
            }
            self.skipped_keys.push(SkippedMessageKey {
                dh_public: dh_remote,
                msg_num: self.recv_count,
                message_key: *mk,
            });
            self.recv_count += 1;
        }
        self.recv_chain_key = Some(*ck);
        Ok(total_requested)
    }

    fn dh_ratchet_step(&mut self, remote_dh_public: &[u8; 32]) -> Result<()> {
        if let Some(prev_remote) = self.dh_remote_public {
            if self.retired_dh_remotes.len() >= MAX_RETIRED_DH_KEYS {
                self.retired_dh_remotes.remove(0);
            }
            self.retired_dh_remotes.push(prev_remote);
        }
        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        self.dh_remote_public = Some(*remote_dh_public);

        let dh_recv = x25519_dh(&self.dh_self_secret, remote_dh_public)?;
        let (rk_after_recv, recv_ck) = kdf_rk(&self.root_key, &dh_recv);

        let new_self_secret = Zeroizing::new(random_array::<32>()?);
        let new_self_public = x25519_public_from_secret(&new_self_secret);
        let dh_send = x25519_dh(&new_self_secret, remote_dh_public)?;
        let (rk_after_send, send_ck) = kdf_rk(&rk_after_recv, &dh_send);

        self.dh_self_secret.zeroize();
        self.dh_self_secret = *new_self_secret;
        self.dh_self_public = new_self_public;
        self.root_key.zeroize();
        self.root_key = *rk_after_send;
        self.recv_chain_key = Some(*recv_ck);
        self.send_chain_key = Some(*send_ck);
        Ok(())
    }

    fn aead_open(
        msg_key: &[u8; 32],
        nonce: &[u8; 24],
        ciphertext: &[u8],
        header: &RatchetHeader,
        context: &[u8],
    ) -> Result<Vec<u8>> {
        let aad = build_ratchet_aad(header, context);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(msg_key));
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

    fn validate_invariants(&self) -> Result<()> {
        if self.suite != SUITE_TAG {
            return Err(CryptoError::InvalidSuitePrefix);
        }
        if self.skipped_keys.len() > MAX_SKIPPED_MESSAGE_KEYS
            || self.retired_dh_remotes.len() > MAX_RETIRED_DH_KEYS
        {
            return Err(CryptoError::InvalidSessionState);
        }
        let expected_pub = x25519_public_from_secret(&self.dh_self_secret);
        if !bool::from(expected_pub.ct_eq(&self.dh_self_public)) {
            return Err(CryptoError::InvalidSessionState);
        }
        for (idx, item) in self.skipped_keys.iter().enumerate() {
            let duplicate = self.skipped_keys[..idx].iter().any(|prev| {
                prev.msg_num == item.msg_num && bool::from(prev.dh_public.ct_eq(&item.dh_public))
            });
            if duplicate {
                return Err(CryptoError::InvalidSessionState);
            }
        }
        Ok(())
    }

    /// Deterministically serialize this session state as `WBG0` + CBOR bytes for `SQLCipher` persistence.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::CborEncode`] if serialization fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode_wbg0_cbor(self)
    }

    /// Restore a session state from `WBG0` + CBOR bytes and verify structural invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::CborDecode`], or
    /// [`CryptoError::InvalidSessionState`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let session: Self = decode_wbg0_cbor(bytes)?;
        session.validate_invariants()?;
        Ok(session)
    }

    /// Deterministically serialize this session state as JSON for `SQLCipher` persistence.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::JsonCodec`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|err| CryptoError::JsonCodec(err.to_string()))
    }

    /// Restore a session state from JSON and verify structural invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::JsonCodec`], [`CryptoError::InvalidSuitePrefix`], or
    /// [`CryptoError::InvalidSessionState`].
    pub fn from_json(json: &str) -> Result<Self> {
        let session: Self =
            serde_json::from_str(json).map_err(|err| CryptoError::JsonCodec(err.to_string()))?;
        session.validate_invariants()?;
        Ok(session)
    }
}
