# `wbg-crypto`

Veilid-inspired `WBG0` cryptographic suite for Wobbegong private-alpha E2EE endpoints (`#![forbid(unsafe_code)]`):

- **Suite Framing (`WBG0`)**: `SUITE_TAG = *b"WBG0"`, `CryptoTyped<T>`, canonical `"WBG0:<base64url_no_pad>"` string codecs, and binary `WBG0` + CBOR framing helpers.
- **Self-Certifying Identity & Safety Codes**: `IdentityKeyPair` (`Ed25519` + static `X25519`), `IdentityDescriptor`, `AccountId`, and order-independent 60-digit out-of-band `safety_code`.
- **`X3DH` Handshake**: `SignedPreKeyPair`, `OneTimePreKeyPair`, `PreKeyBundle`, `X3dhHeader`, `x3dh_initiate`, and `x3dh_respond` (`3-DH` and `4-DH`).
- **1:1 `DoubleRatchetSession`**: DH + symmetric ratchets (`X25519` + `BLAKE3` + `XChaCha20-Poly1305`), 256-entry bounded out-of-order skipped-key ring, replay rejection, atomic authentication, and deterministic CBOR/JSON persistence.
- **Spaces, Channels & Encrypted Call Frames**: `SenderKeyState` / `SenderKeyRecipientState` (`O(1)` channel AEAD + `Ed25519` signature), `SpaceEpochBundle` per-member KEM revocation, and `encrypt_call_frame` / `decrypt_call_frame`.
- **Vault KDF & Media AEAD**: `derive_vault_key` (`Argon2id`, `19456 KiB`, `t=2`, `p=1`) and 64 KiB encrypt-before-transfer media chunking (`encrypt_media` / `decrypt_media`, `BlobCid`).

All secret keys, shared secrets, ratchet chain keys, media keys, capabilities, and vault keys implement `Zeroize` on drop and redact secret material (`"[REDACTED]"`) in `Debug`.

See [`../../docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md).
