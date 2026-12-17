//! `WBG0` cryptographic suite for Wobbegong E2EE endpoints.
//!
//! Implements Section 1 of `docs/WBG_E2E_SPEC.md`:
//! - **Suite Framing (`WBG0`):** [`SUITE_TAG`], [`CryptoTyped`], canonical `"WBG0:<base64url_no_pad>"`
//!   string codecs, and binary `WBG0` + CBOR framing helpers.
//! - **Self-Certifying Identity & Safety Codes:** [`IdentityKeyPair`], [`IdentityDescriptor`],
//!   [`AccountId`], [`safety_code`], and [`verify_safety_code`].
//! - **`X3DH` Prekey Handshake:** [`SignedPreKeyPair`], [`OneTimePreKeyPair`], [`PreKeyBundle`],
//!   [`X3dhHeader`], [`SharedRootKey`], [`x3dh_initiate`], and [`x3dh_respond`].
//! - **1:1 Double Ratchet:** [`DoubleRatchetSession`], [`RatchetHeader`], and [`RatchetMessage`]
//!   with a bounded 256-entry out-of-order skipped-key cache and `SQLCipher` persistence codecs.
//! - **Spaces, Channels & Encrypted Call Frames:** [`SpaceEpochKey`], [`SpaceEpochBundle`],
//!   [`SenderKeyState`], [`SenderKeyDistribution`], [`SenderKeyRecipientState`],
//!   [`ChannelCiphertext`], [`encrypt_call_frame`], and [`decrypt_call_frame`].
//! - **Vault KDF & 64 KiB Media AEAD:** [`derive_vault_key`], [`encrypt_media`], and [`decrypt_media`].
//!
//! Every secret key, shared secret, chain key, media key, capability, and vault key implements
//! `Zeroize` on drop and redacts secret bytes (`"[REDACTED]"`) in `fmt::Debug`.

#![forbid(unsafe_code)]

pub mod error;
pub mod framing;
pub mod group;
pub mod identity;
pub mod ratchet;
pub mod vault_media;
pub mod x3dh;

pub use error::{CryptoError, Result};
pub use framing::{
    CryptoTyped, SUITE_STR_PREFIX, SUITE_TAG, decode_wbg0_bytes, decode_wbg0_cbor,
    decode_wbg0_cbor_string, decode_wbg0_fixed, decode_wbg0_string, encode_wbg0_bytes,
    encode_wbg0_cbor, encode_wbg0_cbor_string, encode_wbg0_string,
};
pub use group::{
    ChannelCiphertext, MAX_SKIPPED_SENDER_KEYS, SenderKeyDistribution, SenderKeyRecipientState,
    SenderKeyState, SpaceEpochBundle, SpaceEpochKey, WrappedEpochKey, decrypt_call_frame,
    encrypt_call_frame,
};
pub use identity::{
    AccountId, IdentityDescriptor, IdentityKeyPair, safety_code, verify_safety_code,
};
pub use ratchet::{
    DoubleRatchetSession, MAX_SKIPPED_MESSAGE_KEYS, RatchetHeader, RatchetMessage,
    canonical_dm_context,
};
pub use vault_media::{
    AttachmentCapability, BlobCid, EncryptedChunk, MEDIA_CHUNK_BYTES, MediaKey,
    VAULT_ARGON2_M_COST_KIB, VAULT_ARGON2_P_COST, VAULT_ARGON2_T_COST, VaultKdfParams, VaultKey,
    decrypt_media, decrypt_media_chunk, derive_media_chunk_nonce, derive_vault_key,
    derive_vault_key_with_params, encrypt_media, encrypt_media_with_key,
    reconstruct_encrypted_chunks,
};
pub use x3dh::{
    OneTimePreKeyPair, PreKeyBundle, SharedRootKey, SignedPreKeyPair, X3dhHeader, X3dhInit,
    X3dhRecipientKeys, x3dh_initiate, x3dh_respond,
};

#[cfg(test)]
mod tests {
    use zeroize::Zeroize;

    use super::*;

    #[test]
    fn suite_tag_and_framing_roundtrip() {
        assert_eq!(&SUITE_TAG, b"WBG0");
        let payload = [0x12u8, 0x34, 0x56, 0x78, 0x9A];
        let s = encode_wbg0_string(&payload);
        assert!(s.starts_with("WBG0:"));
        assert!(!s.contains('='));
        assert_eq!(decode_wbg0_string(&s).unwrap(), payload);

        assert_eq!(
            decode_wbg0_string("WBG1:EjRWeJo"),
            Err(CryptoError::InvalidSuitePrefix)
        );
        assert_eq!(
            decode_wbg0_string("wbg0:EjRWeJo"),
            Err(CryptoError::InvalidSuitePrefix)
        );
        assert_eq!(
            decode_wbg0_string("WBG0:abcd="),
            Err(CryptoError::Base64Decode)
        );

        let typed = CryptoTyped::new([7u8; 32]);
        let fixed_str = typed.to_fixed_string().unwrap();
        let back = CryptoTyped::<[u8; 32]>::from_fixed_string(&fixed_str).unwrap();
        assert_eq!(typed, back);

        let mut cbor_frame = typed.to_wbg0_cbor().unwrap();
        assert_eq!(&cbor_frame[..4], b"WBG0");
        assert_eq!(CryptoTyped::from_wbg0_cbor(&cbor_frame).unwrap(), typed);

        // Trailing garbage bytes after valid CBOR must be rejected.
        cbor_frame.push(0x00);
        assert!(matches!(
            CryptoTyped::<[u8; 32]>::from_wbg0_cbor(&cbor_frame),
            Err(CryptoError::CborDecode(_))
        ));
    }

    #[test]
    fn explicit_zeroize_clears_secret_fields() {
        let mut id = IdentityKeyPair::from_seed(&[0x55; 32]);
        assert_ne!(&*id.to_secret_bytes(), &[0u8; 64]);
        id.zeroize();
        assert_eq!(&*id.to_secret_bytes(), &[0u8; 64]);

        let owner = IdentityKeyPair::from_seed(&[0x11; 32]);
        let mut spk = SignedPreKeyPair::from_secret_bytes(&owner, 1, [0x77; 32]);
        spk.zeroize();
        assert_eq!(&*spk.secret_bytes(), &[0u8; 32]);

        let mut opk = OneTimePreKeyPair::from_secret_bytes(9, [0x88; 32]);
        opk.zeroize();
        assert_eq!(&*opk.secret_bytes(), &[0u8; 32]);

        let mut root = SharedRootKey::from_bytes([0x99; 32]);
        root.zeroize();
        assert_eq!(root.as_bytes(), &[0u8; 32]);

        let mut epoch_key = SpaceEpochKey::from_bytes(3, [0xAB; 32]);
        epoch_key.zeroize();
        assert_eq!(epoch_key.as_bytes(), &[0u8; 32]);

        let mut media_key = MediaKey::from_bytes([0xCD; 32]);
        media_key.zeroize();
        assert_eq!(media_key.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn deterministic_x3dh_vector_consistency() {
        let alice = IdentityKeyPair::from_seed(&[0x01; 32]);
        let bob = IdentityKeyPair::from_seed(&[0x02; 32]);
        let signed_prekey = SignedPreKeyPair::from_secret_bytes(&bob, 7, [0x03; 32]);
        let onetime_prekey = OneTimePreKeyPair::from_secret_bytes(42, [0x04; 32]);
        let bundle = PreKeyBundle::new(bob.descriptor(), &signed_prekey, Some(&onetime_prekey));

        let (root_a1, hdr1) =
            x3dh::x3dh_initiate_deterministic(&alice, &bundle, &[0x05; 32]).unwrap();
        let (root_a2, hdr2) =
            x3dh::x3dh_initiate_deterministic(&alice, &bundle, &[0x05; 32]).unwrap();
        assert_eq!(root_a1, root_a2);
        assert_eq!(hdr1, hdr2);

        let root_b = x3dh_respond(
            &X3dhRecipientKeys {
                identity: &bob,
                signed_prekey: &signed_prekey,
                one_time_prekey: Some(&onetime_prekey),
            },
            &alice.descriptor(),
            &hdr1,
        )
        .unwrap();
        assert_eq!(root_a1, root_b);
    }
}
