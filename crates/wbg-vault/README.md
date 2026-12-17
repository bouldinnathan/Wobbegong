# `wbg-vault`

Headless-safe `SQLCipher` 4 endpoint state vault and an isolated quota-bounded
ciphertext `BlockStore`.

## Capabilities

- **`VaultDb` (`vault.db` + `vault.salt`)**: Derives a 256-bit key via `Argon2id`
  (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`, `Zeroizing<[u8; 32]>`) and
  applies `PRAGMA key = "x'<64-hex>'"` before any schema check, with zero GNOME
  Keyring / desktop D-Bus dependency.
- **Typed E2EE Endpoint Persistence**: Covers `local_account` (with monotonic
  `local_seq_floor`), `prekeys` (with atomic `consume_one_time_prekey`), `contacts`
  (with constant-time `safety_code` verification), `dm_sessions`, `spaces`,
  `channels`, `sender_keys`, `messages` (honest 4-stage `ReceiptState`), `reactions`,
  anti-resurrection `tombstones`, retryable `outbox_journal`, and restart-persistent
  `dht_records` / `dht_subkeys`.
- **Isolated `BlockStore` (`blocks.db`)**: Stores only opaque encrypted chunks keyed
  by `(blob_cid: [u8; 32], chunk_index: u32)` under hard `max_total_bytes` and
  `max_chunk_bytes` (`66_000` default) ceilings, with zero access to `VaultDb` or
  `MediaKey`s.

Device recovery is tracked in the [Alpha plan](../../docs/PRIVATE_ALPHA_PLAN.md).

See [`../../docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md).
