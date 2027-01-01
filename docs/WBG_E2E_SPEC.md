# Wobbegong Veilid-Inspired E2EE Stack Specification (`WBG0`)

This document defines the shared module, wire, persistence, and loopback IPC
contract across `wbg-crypto`, `wbg-dht`, `wbg-vault`, `wbg-overlay`,
`wbg-daemon`, `wbg-e2e-tests`, and `clients/wobbegong-secure`.

All crates enforce `#![forbid(unsafe_code)]`, Rust `1.91` (`edition = "2024"`),
and repository boundaries in [`../AGENTS.md`](../AGENTS.md):
`clients/wobbegong-local` stays untouched as a separate plaintext prototype,
workload-safety and crypto-economic moratoria remain active, carrier sockets
accept only opaque sealed envelopes, and capabilities/keys/messages never appear
in URLs, discovery records, or logs.

---

## 1. `crates/wbg-crypto` — `WBG0` Cryptographic Suite

- **Suite Framing (`CryptoTyped<T>`):** `SUITE_TAG = *b"WBG0"`. Canonical string
  encoding is `"WBG0:<base64url_no_pad>"`; binary framing prefixes `WBG0` +
  CBOR (`ciborium`) or fixed-width bytes. Every secret key, shared secret,
  ratchet chain key, and capability implements `Zeroize` / `ZeroizeOnDrop` and
  redacts secret bytes in `Debug`.
- **Self-Certifying Identity (`IdentityKeyPair`, `IdentityDescriptor`, `AccountId`):**
  - `Ed25519` signing keypair + paired static `X25519` DH keypair signed by the
    `Ed25519` identity key.
  - `AccountId` (`[u8; 32]`, formatted `"WBG0:<b64url>"`):
    `BLAKE3::derive_key("wbg.v0.account-id", &ed25519_pk_bytes || &x25519_pk_bytes)`.
  - `safety_code(a: &IdentityDescriptor, b: &IdentityDescriptor) -> String`:
    order-independent canonical sort of `(a, b)` public descriptors hashed with
    `BLAKE3::derive_key("wbg.v0.safety-code", ...)` into 12 groups of 5 digits
    (`"12345-67890-..."`, 60 digits total) for out-of-band contact verification.
- **Asynchronous Contact Bootstrap (`PreKeyBundle`, `X3dhInit`, `x3dh_initiate`, `x3dh_respond`):**
  - `PreKeyBundle` contains `IdentityDescriptor`, `signed_prekey_id: u32`,
    `signed_prekey_x25519: [u8; 32]`, `signed_prekey_sig: [u8; 64]`, and
    optional `one_time_prekey: Option<(u32, [u8; 32])>`.
  - `x3dh_initiate(sender_id, recipient_bundle)` -> `(SharedRootKey, X3dhHeader)`
    and `x3dh_respond(recipient_keys, sender_descriptor, header)` ->
    `SharedRootKey` combining 3 or 4 `X25519` DH outputs via `HKDF-SHA256` /
    `BLAKE3` domain `"wbg.v0.x3dh-root"`.
- **1:1 Double Ratchet (`DoubleRatchetSession`, `RatchetMessage`):**
  - Symmetric + DH ratchet (`X25519` + `BLAKE3` KDF + `XChaCha20-Poly1305` AEAD
    binding serialized `RatchetHeader` + conversation context as AAD).
  - Bounded skipped-message-key table (max 256 out-of-order messages) with
    deterministic CBOR/JSON state serialization for SQLCipher persistence.
- **Spaces & Channels (`SenderKeyState`, `ChannelCiphertext`, `SpaceEpochBundle`):**
  - Per-author `SenderKeyState { space_id, channel_id, epoch: u64, author_id, chain_key, signing_key, iteration: u64 }`:
    `O(1)` `XChaCha20-Poly1305` encryption + `Ed25519` author signature.
  - Member addition/revocation increments `epoch` and distributes fresh
    `SpaceEpochKey` / `SenderKeySeed` wrapped individually via `X25519` +
    `XChaCha20-Poly1305` to remaining authorized members only.
- **Vault KDF & 64 KiB Media Chunk AEAD:**
  - `derive_vault_key(passphrase: &[u8], salt: &[u8; 16]) -> Zeroizing<[u8; 32]>`
    using `Argon2id` (`m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`).
  - `encrypt_media(plaintext: &[u8], mime: &str)` splits into `<= 64 KiB`
    chunks, derives per-chunk 24-byte nonces from a random 32-byte `MediaKey` +
    `chunk_index: u32` + `is_final: u8`, encrypts with `XChaCha20-Poly1305`
    (AAD binds `chunk_index` + `total_chunks`), computes
    `BlobCid([u8; 32]) = BLAKE3(concat_encrypted_chunks)`, and returns
    `(Vec<EncryptedChunk>, AttachmentCapability { blob_cid, media_key, mime, total_bytes, chunk_count, sha256_or_b3 })`.

---

## 2. `crates/wbg-dht` — Zero-Knowledge Encrypted Subkey DHT

- **Addressing & Capability Split:**
  - `OpaqueRecordId([u8; 32])`: `BLAKE3::derive_key("wbg.v0.dht-id", owner_ed25519_pk || schema_cbor)`
    — safe for carriers and storage nodes; reveals no plaintext or `RecordSecret`.
  - `RecordSecret([u8; 32])`: endpoint-only secret used to encrypt/decrypt
    subkey values with `XChaCha20-Poly1305` (AAD = `record_id || subkey_u16_be || seq_u64_be`).
  - `RecordCapability`: endpoint-held `{ record_id, secret, owner_pk, schema, writer_sk: Option<Ed25519SigningKey> }`.
- **Schemas (`DhtSchema`):**
  - `SingleOwner { subkey_count: u16 }`: only `owner_pk` may sign writes to `0..subkey_count`.
  - `SlotRoster { owner_slots: u16, member_writers: Vec<[u8; 32]> }`: subkeys
    `0..owner_slots` require `owner_pk`; subkey `owner_slots + i` requires
    `member_writers[i]`.
    New Space manifests reserve eight owner slots and one unused slot
    with a fresh public key. Its signing key is discarded. The distinct
    roster gives each Space its own record ID even when the same account
    owns several Spaces. No Space endpoint uses the reserved slot.
    Older manifests retain their original record IDs.
  - `FirstClaimant { subkey_count: u16 }`: deterministic capability-derived
    namespace records (`derive_handle_lookup_capability("user@domain.tld")`,
    `HANDLE_DIRECTORY_SUBKEY = 0`) where the first verified `Ed25519` writer to
    publish a subkey permanently pins that slot against later hijack attempts,
    and endpoints additionally verify an inner `HandleDirectoryCard` signature
    under the claimant's real `IdentityDescriptor`.
- **Zero-Knowledge Write & Monotonic Rollback Rule (`DhtEngine`):**
  - `SignedSubkey { record_id, subkey: u16, seq: u64, writer_pk: [u8; 32], nonce: [u8; 24], ciphertext: Vec<u8>, signature: [u8; 64] }`.
  - Storage nodes verify schema registration, writer slot authorization,
    `Ed25519` signature over `(SUITE_TAG || record_id || subkey || seq || nonce || ciphertext)`,
    and **strictly require `seq > existing_seq`** (`seq <= existing_seq` returns
    `DhtError::RollbackRejected`), without ever possessing `RecordSecret`.
  - `watch_record(record_id)` returns a `tokio::sync::broadcast::Receiver<WatchEvent>`
    notifying subscribers on accepted subkey updates.

---

## 3. `crates/wbg-vault` — Headless SQLCipher Vault, Backup & BlockStore

- **`VaultDb` (SQLCipher 4 via `rusqlite`, zero GNOME Keyring dependency):**
  - Opened on disk (`vault.db` + `vault.salt`) or in-memory, unlocked via
    32-byte key derived by `wbg_crypto::derive_vault_key(passphrase, &salt)`.
  - Tables: `local_account`, `prekeys`, `contacts` (`account_id`, `alias`,
    `descriptor_cbor`, `safety_code`, `verified: bool`, `route_blob`),
    `dm_sessions` (`contact_id`, `ratchet_state_cbor`), `messages`
    (`message_id`, `scope_kind`, `scope_id`, `thread_root_id`, `reply_to_id`,
    `sender_id`, `body`, `attachments_json`, `embed_json`, `receipt_state`,
    `created_at_ms`, `edited_at_ms`), `outbox_journal` (`entry_id`, `target_id`,
    `envelope_cbor`, `attempts`, `next_retry_ms`), `spaces`, `channels`,
    `sender_keys`, `reactions`, and `tombstones`.
  - `RelayDhtStore` (`<data-dir>/relay-dht/dht.sqlite` when `relay_enabled == true`):
    vaultless persistent zero-knowledge DHT store holding only registered schema
    descriptors and `XChaCha20-Poly1305` `SignedSubkey` ciphertexts across relay
    restarts with zero `VaultDb` and zero plaintext on disk.
  - Honest receipt enum (`ReceiptState`): `QueuedLocal`, `AcceptedByCarrier`,
    `DeliveredToRecipient`, `ReadByRecipient` (never conflating relay queuing
    with recipient decryption).
- **Isolated Quota-Bounded `BlockStore`:**
  - Separate directory/SQLite index storing only opaque encrypted chunks keyed
    by `(BlobCid, chunk_index: u32)` with hard `max_total_bytes` and
    `max_chunk_bytes` ceilings and zero access to `VaultDb` or `MediaKey`s.

---

## 4. `crates/wbg-overlay` — Sealed Envelopes, Onion Routes & Live Transport

- **Wire Ingress Invariant (`SealedEnvelope`):**
  - Fixed size buckets `ENVELOPE_BUCKETS = [1024, 4096, 16384, 65536, 131072]` bytes
    (the 128 KiB bucket carries 64 KiB encrypted media chunks unfragmented on direct hops):
    `[magic: "WBG0" (4B) | bucket_code: u8 | eph_x25519_pk: 32B | nonce: 24B | aead_ciphertext_and_tag]`.
  - Inner plaintext encodes `[payload_len: u32 | inner_cbor | zero_padding]`.
  - Socket readers require an `ENVELOPE_BUCKETS` length and `"WBG0"` magic
    before outer hop AEAD authentication. Ordinary ingress closes on failed
    authentication. Within a negotiated mailbox window, the receiver discards
    an unusable framed entry and reads the remaining entries.
- **Safety & Private Multi-Hop Onion Routing (`RouteHop`, `OnionLayer`):**
  - `build_onion_envelope(hops: &[RouteHop], terminal_payload: &[u8]) -> SealedEnvelope`
    wraps concentric `X25519` + `XChaCha20-Poly1305` layers.
  - Relay nodes peel exactly one hop (`PeelOutcome::Forward { next_addr, envelope }`
    or `PeelOutcome::DeliverLocal { payload }`), learning only `(prev_socket, next_addr)`
    and zero sender/recipient identity or `AppMessage` content.
  - **NAT-Traversing Tunnels, Persistent Mailboxes & Split-Trust Mesh (`TunnelMailboxStore`):**
    - Clients bind persistent outbound TCP tunnels (`OnionLayer::TunnelBind` +
      `X25519` + `BLAKE3` ownership MAC) addressed as `"tunnel://<hop_pk_hex>"`.
      The MAC covers a one-use relay challenge scoped to the stream and a
      separate client nonce echoed by the relay. A relay issues a fresh
      challenge for every connection and accepts it for up to 30 seconds.
      Clients and relays both need the current registration protocol.
      The client records each acknowledged connection by
      incrementing `tunnel_bind_epoch()` (`subscribe_tunnel_binds()`) on every
      initial bind and post-restart reconnect so daemons automatically re-sync
      DHT claims and flush queued outboxes.
    - Blind relays with `OverlayConfig::mailbox_dir` (`<data-dir>/mailboxes/`,
      mode `0700` / `0600`) persist up to `512` `SealedEnvelope` wire frames per
      offline `hop_pk` (`64 MiB` total FIFO disk ceiling) and enforce ingress
      abuse limits (`max_conns_per_ip = 64`, `max_frames_per_sec_per_conn = 500`).
      An authenticated bind can negotiate mailbox receipts. In that mode the
      relay sends queued ciphertext in windows of up to eight frames and
      reclaims the sent prefix after the receiver echoes the batch's
      one-use nonce on that tunnel. An interrupted batch remains queued within
      the existing FIFO limits. A transport receipt confirms that the receiver
      read the frames. An authenticated DM receipt confirms message delivery.
    - Relays exchange authenticated self-announcements via `BootstrapReply::known_relays`
      and `RelayDirectoryQuery` / `RelayDirectoryReply` (`discover_mesh_relays()`).
      Senders use a two-relay path when a connected safety relay reports an
      authenticated outbound tunnel to the recipient's numeric entry relay.
      The safety relay verifies the next hop address and key at forwarding
      time and uses the live tunnel. A sender without an eligible safety link
      uses the recipient's entry route directly.
- **RPC & Push (`OverlayPacket`, `OverlayNode`):**
  - `AppMessage`: `InviteHandshake`, `DmRatchetFrame`, `DmReceiptAck { message_id, state }`,
    `SpaceInviteFrame`, `ChannelSenderKeyFrame`, `ReactionFrame`, `DeleteTombstoneFrame`,
    `PresenceTypingFrame`, `VoiceCallFrame`.
  - `AppCall` / `AppReply` (correlated by random `call_id: u64`):
    `DhtPut`, `DhtGet`, `DhtWatch`, `BlockPutChunk`, `BlockGetChunk`, `RouteDescriptorFetch`.

---

## 5. `crates/wbg-daemon` (`wbgd` / `wbg`) & `clients/wobbegong-secure` IPC

- **CLI Invocation, Binding & Capability Auth:**
  - `wbgd --data-dir <dir> --listen-addr <addr> [--ipc-addr 127.0.0.1:0] [--relay]`
    is the daemon CLI surface expected by `clients/wobbegong-secure/launch.py`.
  - `wbgd` binds client HTTP/1.1 IPC strictly to `127.0.0.1:<port>` (defaulting
    `--ipc-addr` to `127.0.0.1:0` and refusing non-loopback bind addresses) and
    writes `{ "api_url": "http://127.0.0.1:<port>", "capability": "<64-hex>" }`
    with mode `0600` inside `<data-dir>/daemon-ipc.json`.
  - Every `/api/v1/*` request MUST include header `X-Wbg-Capability: <64-hex>`
    verified in constant time (`subtle::ConstantTimeEq`). Any request containing
    a query string (`?`) or missing/mismatched `X-Wbg-Capability` is rejected
    with `401 Unauthorized` (`{"error":"unauthorized"}`).
- **REST JSON Endpoints (`Content-Type: application/json`):**
  - `GET  /api/v1/status` -> `{ unlocked: bool, vault_exists: bool, listen_addr: String, peer_count: usize, peers: Vec<String>, home_domain: Option<String>, relay_addr: Option<String>, account: Option<{ account_id, alias, identity_pk, address }> }`
  - `POST /api/v1/account/create` `{ alias, passphrase, home_domain: Option<String> }` -> `{ account_id, alias, identity_pk, address }`
  - `POST /api/v1/account/unlock` `{ passphrase }` -> `{ account_id, alias, identity_pk, address }`
  - `POST /api/v1/account/lock` `{}` -> `{ locked: true }`
  - `POST /api/v1/server/select` `{ domain }` -> `StatusResponse` (normalizes bare domains such as `"thedead.dog"` to `"thedead.dog:8080"` and persists `<data-dir>/server.json`)
  - `POST /api/v1/peers/connect` `{ addr, relay: Option<bool> }` -> `{ connected: true, peers: Vec<String> }`
  - `POST /api/v1/contacts/resolve` `{ address, alias: Option<String> }` -> `ContactView` (resolves `user@domain.tld` from `FirstClaimant` DHT + initiates 3-DH `DirectX3dhEnvelope` verified in memory before `VaultDb` commit)
  - `POST /api/v1/invites/create` `{}` -> `{ invite_code, safety_code }`
  - `POST /api/v1/invites/accept` `{ invite_code, alias: Option<String> }` -> `{ contact_id, alias, safety_code, verified: false }` (also accepts `user@domain.tld` handles)
  - `GET  /api/v1/contacts` -> `{ contacts: Vec<ContactView> }`
  - `POST /api/v1/contacts/display-name` `{ account_id, contact_id, expected, name, reset }` -> `ContactView`. Supply the current displayed name as `expected`. Use `reset: true` with an empty name to restore the original alias. The optional `display_name` is separate from the peer alias and can travel in authorized linked contact and history updates.
  - `POST /api/v1/contacts/verify` `{ contact_id, safety_code }` -> `{ contact_id, verified: true }`
  - `GET  /api/v1/dms/{contact_id}/messages` -> `{ messages: Vec<MessageView> }`
  - `POST /api/v1/dms/{contact_id}/send` `{ body, reply_to_id, attachments, embed }` -> `{ message: MessageView }`
  - `POST /api/v1/dms/{contact_id}/read` `{ message_id }` -> `{ updated: true }`
  - `POST /api/v1/messages/{message_id}/retry` `{}` -> `{ retry_scheduled: bool }`. Makes an existing encrypted packet for an outgoing, unconfirmed DM eligible for the delivery worker. The daemon accepts up to one manual scheduling request per second. A first send still in progress returns `409 dm_send_in_progress` without using that allowance.
  - `GET /api/v1/spaces` -> `{ spaces: Vec<SpaceView>, invitations: [{ space_id, space_name, owner_id }] }`. An invitation grants no local channel or history access.
  - `POST /api/v1/spaces` `{ name }` -> `{ space: SpaceView }` (replicates `SpaceEpochKey`-encrypted `SpaceHistorySnapshot` blobs via `SPACE_HISTORY_SUBKEY = 2` for late joiners)
  - `POST /api/v1/spaces/{space_id}/channels` `{ name }` -> `{ channel: ChannelView }`
  - `POST /api/v1/spaces/{space_id}/invite` `{ contact_id }` -> `{ space_invite_code, epoch: u64 }`
  - `POST /api/v1/spaces/join-review` with either `{ space_invite_code }` or `{ pending_space_id }` -> `{ space_name, member_count, rules, review }`. The review binds `account_id`, `owner_id`, `space_id`, `epoch`, `rules_version` and `package_id`. The package digest covers the display details, which are outside the signed roster.
  - `POST /api/v1/spaces/join` with the same input and `accept` containing the exact review after affirmative agreement -> `{ space: SpaceView }`. Older code-only requests fail. Activation and the local consent record share one vault transaction.
  - `POST /api/v1/spaces/dismiss` `{ pending_space_id, review }` -> `{ dismissed: true }`. Removes only the matching local offer.
  - `GET /api/v1/spaces/{space_id}/rules` -> `{ rules_version, rules, accepted_at_ms }` for an active member. A null timestamp means the vault has no recorded agreement for this version.
  - `POST /api/v1/spaces/{space_id}/revoke` `{ member_id }` -> `{ space_id, new_epoch: u64 }`
  - `GET  /api/v1/channels/{channel_id}/messages` -> `{ messages: Vec<MessageView> }`
  - `POST /api/v1/channels/{channel_id}/send` `{ body, thread_root_id, reply_to_id, attachments, embed }` -> `{ message: MessageView }`
  - `POST /api/v1/messages/{message_id}/edit` `{ body }` -> `{ message: MessageView }` (`Ed25519` author-verified over Double Ratchet / `SenderKey`; `403` non-author, `409` tombstoned)
  - `POST /api/v1/messages/{message_id}/react` `{ emoji, remove: bool }` -> `{ message_id, reactions }`
  - `POST /api/v1/messages/{message_id}/delete` `{}` -> `{ deleted: true, message_id }`
  - `POST /api/v1/typing` `{ scope_kind: "dm" | "channel", scope_id }` -> `{ sent: true }` (ephemeral encrypted push; zero rows in `messages` or `outbox_journal`)
  - `POST /api/v1/media/upload` `{ filename, mime, data_b64 }` -> `{ attachment: AttachmentRef }` (encrypts into 64 KiB chunks before storage/transfer)
  - `POST /api/v1/media/download` `{ attachment: AttachmentRef, cache_on_disk?: bool }` -> verified `{ filename, mime, data_b64, available_offline, cache_saved?, cache_failure? }`. Set `cache_on_disk: false` to avoid storing newly fetched ciphertext. Saving defaults to enabled when the field is omitted. If a requested offline write fails after the file opens, `cache_saved` is false and `cache_failure` reports `quota` or `storage`. The verified bytes still open for the session.
  - `POST /api/v1/embeds/unfurl` `{ url, user_consented: bool }` -> `{ embed: EmbedPreview }` (requires explicit consent and an unlocked vault, and cancels pending work on lock)
  - `GET  /api/v1/calls/active` -> `{ calls: Vec<{ room_id, participants: Vec<String> }> }`
  - `POST /api/v1/calls/join` `{ room_id }` -> `{ room_id, joined: true, participants: Vec<String> }`
  - `POST /api/v1/calls/leave` `{ room_id }` -> `{ room_id, left: true }`
  - `POST /api/v1/calls/frame` `{ room_id, kind: "audio" | "screen", data_b64 }` -> `{ accepted: true }`. An authenticated empty `screen` frame tells viewers to clear the share.
  - `POST /api/v1/events` `{}` -> streaming `200 OK` `Content-Type: application/x-ndjson` emitting `{ "event": "dm_message" | "dm_receipt" | "channel_message" | "message_edited" | "reaction_update" | "message_deleted" | "typing" | "contact_updated" | "space_updated" | "peer_status" | "call_state" | "call_frame", "data": { ... } }\n`.
