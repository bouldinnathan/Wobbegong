# `wbg-dht`

Veilid-inspired zero-knowledge encrypted subkey DHT engine (`WBG0`) for serverless
contact invitations, prekey directories, and Space/Channel manifests:

- **Self-Certifying Addressing & Secret Split**: `OpaqueRecordId`
  (`BLAKE3::derive_key("wbg.v0.dht-id", owner_pk || canonical_schema_cbor)`) is
  safe for blind relays and untrusted storage nodes, while `RecordSecret` and
  `RecordCapability` remain strictly endpoint-local with `ZeroizeOnDrop` and
  redacted `Debug` formatting.
- **Zero-Knowledge Schema & Slot Enforcement**: `DhtSchema::SingleOwner` and
  `DhtSchema::SlotRoster` authorize per-subkey `Ed25519` writers (`verify_strict`
  over `WBG0 || record_id || subkey || seq || nonce || ciphertext`).
- **Endpoint Subkey AEAD**: `seal_subkey` and `open_subkey` derive per-subkey keys
  via `BLAKE3::derive_key("wbg.v0.dht-subkey", record_secret || subkey_be)` and
  seal payloads with `XChaCha20-Poly1305` (`AAD = record_id || subkey_be || seq_be`).
- **Strict Monotonic Rollback Rejection & Reactive Watches**: `DhtEngine` rejects
  any replay or rollback (`seq <= existing_seq` returns `DhtError::RollbackRejected`),
  exports/imports verified CBOR snapshots, and broadcasts `WatchEvent` updates via
  `tokio::sync::broadcast`.

See [`../../docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md).
