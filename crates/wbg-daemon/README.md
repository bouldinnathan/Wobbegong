# `wbg-daemon` (`wbgd` & `wbg`)

Headless end-to-end encrypted Wobbegong node daemon (`wbgd`), library handle (`DaemonHandle`), and local CLI driver (`wbg`).

## Architecture & Security Boundaries

- **Strict Numeric IPv4 Loopback IPC (`127.0.0.1` ONLY)**:
  - `DaemonHandle::spawn` and `wbgd --ipc-addr` strictly require `127.0.0.1:<port>` and reject `0.0.0.0`, LAN addresses, `127.0.0.2`, and IPv6 addresses.
  - Writes `<data-dir>/daemon-ipc.json` atomically with `0600` permissions on Unix (`{"api_url": "http://127.0.0.1:<port>", "capability": "<64-hex>"}`) and removes it on clean shutdown.
  - Every `/api/v1/*` request containing `?` (or `%3f`) or lacking a valid `X-Wbg-Capability` header (verified via `subtle::ConstantTimeEq`) immediately returns `401 Unauthorized`.
- **Headless-Safe Encrypted Storage (`SQLCipher` 4 + Isolated `BlockStore`)**:
  - Account keys, X3DH prekeys, Double Ratchet sessions, Space epoch keys, `SenderKey` states, messages, reactions, tombstones, and outbox journal entries live inside `VaultDb` (`Argon2id` + `SQLCipher` 4, zero desktop keyring dependency).
  - Media attachments are encrypted into `<= 64 KiB` chunks via `wbg_crypto::encrypt_media` before leaving the endpoint or entering the isolated `BlockStore`.
- **Zero-Knowledge DHT & Blind Onion Relay**:
  - `wbgd --relay` hosts opaque `SealedEnvelope` onion routes (`SafetyRoute` + `PrivateRoute`), zero-knowledge `DhtEngine` subkeys, and ciphertext-only `BlockStore` chunks without needing a `VaultDb` or possessing endpoint keys.
- **Consent-Gated Link Previews**:
  - `POST /api/v1/embeds/unfurl` requires `user_consented: true` and an unlocked vault before network work. It blocks loopback, private and link-local targets. Locking the vault ends pending link previews and YouTube eligibility checks.
