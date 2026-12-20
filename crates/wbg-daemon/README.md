# `wbg-daemon` (`wbgd` & `wbg`)

Headless end-to-end encrypted Wobbegong node daemon (`wbgd`), library handle (`DaemonHandle`), and local CLI driver (`wbg`).

## Measure a profile’s disk use

In a development build, open **Account and Vault → Check profile disk use**.
For the running client or router, use the matching profile with the CLI.

```sh
wbg storage usage
```

The command reports bytes in the current data directory. Media includes
the block database and its overhead. The vault includes message history
and SQLite sidecars. Mailboxes, router directory data and other files are
listed separately. Named profiles under `profiles/` are excluded. Select
one explicitly with `wbg --profile NAME storage usage`.

The desktop default of 256 MiB limits encrypted media blocks only.
Changing the media limit does not limit the whole profile. Use
`wbg status` to see the current media allowance and reservations.

On Linux, `allocated` is true. The report uses allocated disk blocks,
including folders, and counts hard links once. On platforms reporting
`allocated` as false, the numbers are file lengths. Files may change during
measurement. If `complete` is false, the result is partial. Unreadable items,
links, filesystem boundaries or the scan budget can cause this. The scanner
stops after 100,000 entries, 16 levels or two seconds between checks.
It never reads file contents. Only one scan runs at a time, on request.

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
