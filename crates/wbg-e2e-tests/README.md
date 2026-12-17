# `wbg-e2e-tests`

Full-stack multi-node end-to-end, canary leak-audit, and turnkey gateway integration suite
for the `wbg-*` E2EE communications stack (`wbg-crypto`, `wbg-dht`, `wbg-vault`,
`wbg-overlay`, `wbg-daemon`, and `clients/wobbegong-secure`):

- **Four-node loopback mesh (Alice, Bob, Eve, and a vaultless relay)**:
  - Zero direct `Alice <-> Bob <-> Eve` sockets; 100% of traffic transits an untrusted,
    vaultless `WBG0` blind onion relay.
  - One-shot cryptographic `SlotRoster` X3DH invites, `409 Conflict` replay rejection, and
    symmetric 60-digit `SafetyCode` verification.
  - 1:1 `DoubleRatchetSession` DMs, honest 4-stage `ReceiptState` transitions
    (`QueuedLocal` -> `AcceptedByCarrier` -> `DeliveredToRecipient` -> `ReadByRecipient`),
    and offline store-and-forward across both `account/lock` and full daemon restarts.
  - Multi-chunk (`> 150 KiB`, 3x `64 KiB` chunks) encrypt-before-transfer `PNG`, `GIF`, and
    `MP4` media uploaded via `BlockStore` on the blind relay and verified byte-for-byte.
  - Serverless Spaces (`#general`, `#media`, `voice`), threads, replies, `Ed25519` reactions,
    anti-resurrection delete tombstones, `SFrame`-style encrypted `VoiceCallFrame` audio &
    screen streams, and cryptographic member revocation (`Epoch 1 -> Epoch 2`) evicting `Eve`.
- **Full Canary Disk/Relay Leak Scan & Wire Ingress Rejection**:
  - Raw/UTF-8, UTF-16LE, and hex byte-scanning across all four node `data_dir`s
    confirming zero plaintext canary occurrences on disk or on the blind relay, plus raw TCP
    garbage injection confirming `dropped_invalid_frames > 0`.
- **Live Turnkey Client Gateway (`clients/wobbegong-secure/launch.py`) + Real `wbgd`/`wbg` Cluster**:
  - Drives `launch.py` (CSP, `HttpOnly` session cookie, `X-Wbg-Ui-Request` CSRF gate, query
    rejection, and chunked `/api/v1/events` NDJSON streaming) against real `wbgd` and `wbg`
    binaries across a blind relay.

See [`../../docs/WBG_E2E_SPEC.md`](../../docs/WBG_E2E_SPEC.md).
