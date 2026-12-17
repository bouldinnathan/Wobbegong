# Secure recovery wire

`wobbegong-secure-recovery-wire` implements the bounded deterministic-CBOR
objects and exact signing/HPKE context projections for Secure Text v1 selected-
history recovery. It authenticates pending-device offers and successor identity
histories through the secure identity crates. It does not hold private keys,
perform HPKE, persist state, display QR codes, or enable a recovery path.

The crate preserves schemas 19 through 22 and recovery HPKE profile 5. Recovery
payloads carry only user-selected live-event projections and durable tombstones;
they never contain Olm sessions, skipped keys, MLS epoch state, database writer
epochs, or nonce state. Transfer chunks are independently HPKE-sealed by their
consumer using the exact `recovery_hpke_info_v1` and `recovery_hpke_aad_v1`
outputs.

The separate `device_bound` module adds schema 27 `RecoveryPayloadV2`, schema
28 `RecoveryTransferChunkV2` and profile 7. Both successor and contact histories
must be exact schema-26/profile-6 `CanonicalIdentityHistoryV2` values. The new
payload signature and HPKE info/AAD have separate domains and explicitly bind
the nested history version. Offers 19, selections 20 and item shapes are reused;
they do not negotiate a profile or authorize fallback. No old history, payload
or chunk is converted to the new format.

New deterministic slices are at most 65,159 plaintext bytes, one byte smaller
than v1 to account for the wider schema ID. Complete chunks remain capped at
65,423 bytes, payloads at 1,000,000 bytes, contacts at 32 and items at 96.
The endpoint's nondefault evidence engine uses these objects for selected-
history export/import; actual HPKE and transaction checks belong there, not
in this codec. A verified account root is still required before target import.

Live projections contain strict canonical schema-10 DM maps. This crate checks
their fixed schema/profile, CBOR shape, field sizes, UTF-8 body bound, and exact
agreement with the outer event and conversation identifiers. It derives each
live author from that map, requires every live or tombstone author to be the
recovering identity or an included authenticated contact history, enforces the
owned-deletion capability direction, and rejects collisions across all live,
target, and delete event identifiers. The endpoint remains responsible for
verifying each nested DM signature against the retained author history.

Plaintext message bytes, optional deletion capabilities and canonical payload
buffers have zeroizing owners, including clones and fallible constructor paths.
Capability getters borrow instead of copying; canonical payload `into_bytes()`
returns `Zeroizing<Vec<u8>>`. Payload/signature-scratch encoding reserves the
complete size before copying sensitive bytes. Explicit caller copies and logging
remain the caller's responsibility; this does not prove physical erasure or
complete cleanup inside dependencies. See the [lifetime findings and limits](../../docs/security-review/PLAINTEXT_LIFETIMES.md).

Production recovery remains unavailable. Consumers must atomically register and
consume the offer's target-store commitment, enforce one-use claims, persist the
complete authenticated identity history, and pass the separate repository,
secure-storage, crash-recovery, interoperability, and independent-review gates
before any product path can use these objects.
