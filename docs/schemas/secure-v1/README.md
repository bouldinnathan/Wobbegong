# Linux Secure Text v1 schemas

This directory is the normative schema package selected by
[ADR 0016](../../adrs/0016-schema-language-and-canonical-encoding.md). It
freezes the foundation data model and canonical-CBOR rules; it does not open a
production encryption, send, update, or release gate.

## Authority and contents

- Schema package ID: `org.wobbegong.secure-text.schemas`
- Package version: `1.8.0-foundation`
- Wire major: `1`
- Owner: Wobbegong secure messaging maintainers
- Normative data model: [`secure-text-v1.cddl`](secure-text-v1.cddl)
- Normative encoding rules: [`canonical-cbor-profile.md`](canonical-cbor-profile.md)
- Allocated IDs and bounds: [`registry.v1.json`](registry.v1.json)
- Observer and plaintext classification: [`observers.md`](observers.md)
- Synthetic exact-byte vectors: [`vectors`](vectors/README.md)

All references resolve within this directory. Release validation must not fetch
remote schemas, registries, or CDDL imports.

## Compatibility

Package 1.8 adds signed route payload schema 32 and an evidence-only authenticated
composition inside unchanged schema 9. See the
[route binding](canonical-cbor-profile.md#signed-recipient-encrypted-routes-schemas-932)
and [route vectors](vectors/route-bundle-v1.json). It does not establish native
route persistence, current network membership, transport policy or production sending.
All earlier schema/profile meanings and historical vectors remain unchanged.

Package 1.7.0 implements the reserved schema-14 shape and introduces encrypted
file package30, payload31 and disjoint HPKE profile8. The payload carries exact
schema14 bytes plus ordered operation IDs; it does not change old field meanings.
The [file package rules](canonical-cbor-profile.md#encrypted-file-packages-schemas-143031)
define manifest projections and exporter-derived authentication for this new
composition. Only the encrypted schema30 is intended as its external file bytes.
Standalone schema14 and legacy WBGF are not silently promoted or accepted as a
plaintext fallback. These codecs do not implement physical-file I/O, native key
handoff, sender authentication or a production transport.

Package 1.6.0 implements the reserved schema-6 contact-invite shape with a
distinct expiring/direction-bound signature domain and adds schema 29
`olm-one-time-prekey-v1` for the endpoint's explicit public prekey fields.
Schema 7 retains opaque native bytes; legacy in-memory `ContactInvite` retains
its old signature statement and is never upgraded implicitly. See the
[bootstrap profile](canonical-cbor-profile.md#public-contact-bootstrap-schemas-6-and-29).
These are public verification/endpoint records, never cleartext carrier or
discovery inputs. Network encryption and production gates remain required.

Package 1.5.0 adds schema 27 `recovery-payload-v2`, schema 28
`recovery-transfer-chunk-v2` and recovery profile 7. These require exact
schema-26 histories and have distinct payload-signing and HPKE contexts.
Offers 19, selections 20 and item shapes are unchanged, not version negotiation.
The [new recovery rules](canonical-cbor-profile.md#device-bound-recovery-schemas-2728-and-profile-7)
do not promote legacy histories, migrate installed accounts, or open production.
See the [wire API](../../../crates/secure-recovery-wire/README.md).

Package 1.4.0 adds schema 25 `device-transition-v3`, schema 26
`identity-history-v2` and profile 6 `ed25519-device-and-recovery-v1` as a
separate device-bound identity foundation. See the exact
[signing/trust rules](canonical-cbor-profile.md#device-bound-history-schemas-2526-and-profile-6)
and [Rust API](../../../crates/secure-identity-wire/README.md).
Both the recovery authority and actual current author must prove each
transition. A typed predecessor can be derived only from exact genesis and
these transitions; bare state and legacy history cannot be promoted.
Genuine genesis does not authorize migration or resetting a pinned account.
Legacy migration, native recovery acceptance and independent review remain open;
the [legacy author-attribution finding](../../security-review/RECOVERY_AUTHOR_ATTRIBUTION.md)
is not closed by this addition. Earlier schema/profile meanings are unchanged.

The endpoint's nondefault integration-evidence feature now provides canonical
schema-11 ACK, schema-12 owned-delete, schema-23 path HPKE frame and schema-24
opaque Olm frame codecs.
Schemas 23/24 replace only unregistered evidence framing; their strict decoders
reject the old binary prefixes. ACK generation and fields match the existing
schema 11. The [canonical profile](canonical-cbor-profile.md) fixes exact ACK
signing, the preserved raw owned-delete signing projection, and path HPKE
contexts, and records remaining receive/migration gates. The deletion codec
preserves schema 12 and its constructor constraints; it does not authorize
erasure. Tests pass decoded events through the existing deletion authorization
and idempotency evidence and reject field substitutions without repository effects.
The independent Python endpoint oracle checks structure only, not cryptography.

Schema IDs and wire-profile IDs are unsigned integers and immutable. An
unknown schema, profile, map key, critical value, or major version fails closed.
V1 has no generic extension map. A field meaning, observer set, canonical rule,
or bound change receives a new ID and explicit migration.

Schema IDs 4 and 5 retain the exact published meanings of
`device-credential-v1` and `device-transition-v1`, respectively, but are
`withdrawn-preproduction`: they do not represent the current role-separated
credential and authenticated transition types, and a decoder must never map
them onto those types. The replacement foundation allocations are schema 15
`device-role-credential-v1`, schema 16 `identity-genesis-v1`, schema 17
`device-transition-v2`, and schema 18 `identity-history-v1`. The package
version changed without changing wire major 1 because existing IDs were not
redefined.

Schema 18 is the bounded portable public authentication chain a new device
must replay from the signed genesis through every ordered, predecessor-bound
transition. Replay must derive and match its declared current generation and
manifest hash. It is not the encrypted repository `WBGIMF01`/`WBGITR01` state,
a private-key backup, or a recovery transfer. Schemas 19–22 now allocate the
target-first signed offer, encrypted selection, bounded HPKE transfer chunk,
and encrypted recovery payload. Recovery HPKE profile 5 is domain-separated
from path profile 1 even though both select X25519/HKDF-SHA-256/AES-128-GCM.

The account-unbound offer lets a new target display its QR before it knows an
identity root. The sealed payload carries a complete successor schema-18
history, and the target authenticates the account by replaying the source
prefix plus the one final enrollment transition. Exact pinned contact
histories accompany remote-authored selected events. Deterministic chunks bind
the complete payload length/digest and are capped so each can fit one current
carrier envelope after path wrapping. This schema allocation does not itself
implement that path wrapper, carrier submission, pending-secret persistence,
source-store completeness, or product confirmation UI.

Olm and MLS native encodings are opaque byte strings. Their protocol libraries,
not a CBOR decoder, validate those bytes after the containing Wobbegong object
passes its hard bounds.

## Evidence status

The `carrier-envelope-v1` subset is implemented by
`wobbegong-secure-wire` with canonical, negative, bounds, and downgrade tests.
Schemas 15–18 are implemented by `wobbegong-secure-identity-wire` with strict
bounded canonical wrappers. Its Rust decoder authenticates deterministic
test-only Ed25519 vectors, recomputes the published manifest commitment through
the identity core, and replays enroll, recovery-capability, and revocation
transitions. The exact historical schema-4/5 bytes are retained only as
withdrawn rejection vectors. A dependency-free Python oracle independently
checks deterministic-CBOR structure, numeric action/generation/root shape,
bounds, registry lifecycle, and vector expansion. It deliberately does not
verify Ed25519, recompute SHA-256 commitments, or establish active-device and
recovery policy; those remain Rust-only evidence, not independent
cryptographic interoperability. The recovery-wire crate implements schemas
19–22 as a strict codec and transcript verifier. It checks the signed pending
offer, reproducible target-store commitment fixture, successor/source-prefix
histories, final enrollment, pinned contact histories, source signature,
selection/item bounds, exact chunk metadata, global event-ID uniqueness, author
history membership, and owned-capability direction. Every embedded live event
must be a canonical schema-10 DM whose outer identifiers match; device-signature
verification remains an endpoint responsibility. The independent recovery
Python oracle checks deterministic CBOR, registered relationships, bounds, and
the target-store SHA-256 fixture, but it does not verify Ed25519 or HPKE.

The nondefault endpoint evidence feature now exercises the registered recovery
profile end to end without enabling product recovery. A new target atomically
retains its one-use HPKE secret and offer before displaying bytes. A source
derives the selected set only from a complete authenticated repository catalog,
replays the full recovering and required contact histories, enrolls exactly one
new non-recovery-capable device, seals bounded schema-21 chunks, and atomically
retains the exact encrypted transfer with the successor history. Exact retry
runs before expiry, randomness, signing, or catalog reconstruction and remains
reconcilable after later identity transitions and source crypto-erasure. The
target requires explicit account confirmation on first import, authenticates the
complete transcript, freshly encrypts every imported object, installs all live
objects/tombstones/contact pins/history in one generation-CAS, consumes the
pending secret, and reconciles exact duplicates without reopening it.

Live recovery-catalog metadata contains only an opaque handle, a source-local
timestamp bucket, and SHA-256 of the canonical DM. It does not duplicate DM
plaintext under the catalog key. Both the per-object ciphertext and wrapped
content key bind the handle and digest; export recomputes the digest before DM
decode and authorization. Owned deletion atomically removes live content,
rotates the retained object nonce, replaces the catalog entry, and keeps the
authenticated tombstone. The repository transaction/snapshot codecs retain
identity history, contact pins, pending/retired claims, exact exports/imports,
catalog records, and object-nonce associations while preserving legacy snapshot
decoding. These are encrypted-store implementation formats, not additional wire
schemas.

Tests also carry a maximum 65,415-byte schema-21 object through the current
evidence-only path wrapper into one 65,536-byte carrier envelope and reject the
registered route-inner limit plus one byte. That proves the current arithmetic,
not path-wrapper or HPKE interoperability. The four-distribution workflow is
configured to execute the Rust 1.91 codec, endpoint/repository, SQLCipher 4,
Secret Service, registered recovery/delete, and restart evidence on Ubuntu
22.04, Ubuntu 24.04, Debian 12, and Fedora 44 container userlands. The exact
current commands passed locally in all four official userlands on one host
kernel, including schema-19 registration, schema-21 export/retry, schema-22
import, restart, and owned crypto-erasure. A hosted run for this revision is
still required; the attempted hosted jobs executed no steps because of an
external Actions account state.

The evidence still lacks a production identity/private-role unlock path, a full
kill-point and backup/restore campaign, trusted time, an independently
implemented cryptographic peer, physical-device and different-kernel evidence,
complete incoming route/context binding, product confirmation UI, and independent
security review. `LocalDurable`, recovery, deletion, receive/send, Olm/MLS
interoperability, and every production gate remain closed in ADRs 0011–0016.
