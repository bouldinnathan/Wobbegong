# ADR 0016: Linux Secure Text v1 canonical wire profile

- Status: accepted
- Date: 2026-08-28
- Decision authority: interim repository owner
- Profile: Linux Secure Text v1 foundation
- Normative schemas: [`docs/schemas/secure-v1`](../schemas/secure-v1/README.md)

## Context

Security-critical identity, event, route, and bundle objects require one
accepted byte representation. Ordinary serializer output, Rust structure
layout, Protobuf deterministic mode, and generic “deterministic CBOR” do not by
themselves define duplicate handling, integer form, map order, resource bounds,
or unknown fields.

The existing `OpaqueEnvelope`, `CURRENT_WIRE_VERSION`, and
`canonical_admission_bytes()` remain local model APIs and are not promoted by
this decision.

## Decision

Use CDDL plus the strict Wobbegong deterministic-CBOR profile defined here for
Wobbegong-owned Linux Secure Text v1 objects. CDDL defines the allowed data
model; this ADR defines the one accepted byte encoding.

### Canonical CBOR rules

Every v1 object:

- uses a definite-length top-level map;
- uses only unsigned-integer map keys allocated by its schema and orders them
  by their encoded integer value;
- encodes integers and lengths in the shortest form permitted by RFC 8949;
- uses definite-length byte strings for opaque bytes and UTF-8 text strings
  only where the schema explicitly permits text;
- uses definite-length arrays only where the schema explicitly permits them;
- forbids negative integers, floats, simple values, `null`, booleans, tags,
  indefinite lengths, duplicate keys, unknown keys, and trailing bytes unless
  a future major schema explicitly changes that rule;
- treats omitted optional values exactly as the schema states and never emits
  implicit/default-valued keys merely because a language binding does;
- validates canonical bytes before signature, hash, replay, decryption, or
  state mutation; and
- enforces caller limits and the lower compiled hard limits for bytes, nesting,
  item count, array/map entries, and opaque-field length before allocation or
  expensive work.

There is no decode-and-normalize acceptance path. A semantically equivalent
non-minimal integer, reordered map, alternate string form, or over-padded
envelope is rejected as noncanonical.

### Versioning and limits

Package1.7 adds schema30 `encrypted-file-package-v1`, schema31
`file-package-payload-v1` and disjoint file HPKE profile8, while implementing
schema14 without changing its shape or published limits. The
[file profile](../schemas/secure-v1/canonical-cbor-profile.md#encrypted-file-packages-schemas-143031)
fixes exact manifest projections, operation-ID binding, exporter context and
observer boundaries for this new composition. Standalone schema14/WBGF is not
an implicit encrypted transport or migration path. This foundation allocation
does not open native custody, filesystem, independent-review or product gates.

Schema and wire-profile IDs are unsigned numeric values and are authenticated
inside the relevant endpoint or HPKE context. IDs are immutable and never
redefined. An unknown schema, profile, key, critical field, or major version
fails closed; v1 has no extension map.

The preproduction schema-4 `device-credential-v1` and schema-5
`device-transition-v1` allocations do not represent the role-separated
credential and authenticated transition model implemented by the secure
identity foundation. Their original CDDL meanings remain immutable and their
lifecycle is `withdrawn-preproduction`; no decoder may reinterpret their bytes
as a current credential or transition. Schema 15
`device-role-credential-v1`, schema 16 `identity-genesis-v1`, schema 17
`device-transition-v2`, and schema 18 `identity-history-v1` are the replacement
foundation allocations. Schema 19 `recovery-offer-v1`, schema 20
`recovery-selection-v1`, schema 21 `recovery-transfer-chunk-v1`, schema 22
`recovery-payload-v1`, and recovery HPKE profile 5 allocate the reviewed
target-first recovery transcript without redefining an earlier ID. This adds
schemas and one domain-separated profile without changing wire major 1.

Package 1.3.0 adds schema 23 `path-hpke-frame-v1` and schema 24
`olm-message-frame-v1` without redefining schemas 1–22 or profiles 1–5.
Schema 23 has exactly two map entries: schema ID and one bounded byte string
containing a fixed 32-byte encapsulation followed by ciphertext/tag. It fixes
profile 1 implicitly; that profile and both frame/carrier schema IDs are
authenticated in the registered HPKE context. This compact shape preserves
schema 21's envelope budget. Schema 24 explicitly carries profile 2, native
message type 0/1, and bounded opaque Olm bytes. Exact shapes and context bytes
are specified in the canonical profile, including rejection of legacy binary
evidence framing. This is foundation registration, not production promotion.

Package 1.4.0 adds schema 25 `device-transition-v3`, schema 26
`identity-history-v2` and profile 6 `ed25519-device-and-recovery-v1`. These
require actual device-author proof alongside recovery authority and a separate
strong predecessor established by exact genesis and full device-bound replay.
The [canonical profile](../schemas/secure-v1/canonical-cbor-profile.md#device-bound-history-schemas-2526-and-profile-6)
fixes both disjoint signing statements, bounds and strict no-migration rules.
Legacy schema-17/18 callers retain their meanings and the
[open author-attribution limitation](../security-review/RECOVERY_AUTHOR_ATTRIBUTION.md).
No bare manifest, matching state hash or old genesis extracted from a pinned
account is an implicit trust upgrade or history-reset permit. Endpoint and
recovery payload/state integration required separate work; schema 22 continues
to require schema-18 bytes. This addition is not independent review or release
authority.

Package 1.5.0 adds schema 27 `recovery-payload-v2`, schema 28
`recovery-transfer-chunk-v2`, and HPKE profile 7. These require exact schema-26
histories and disjoint payload-signing, HPKE and local retained-transfer domains.
The [new canonical recovery profile](../schemas/secure-v1/canonical-cbor-profile.md#device-bound-recovery-schemas-2728-and-profile-7)
fixes all version bytes and lowers each chunk's plaintext ceiling to 65,159
bytes to preserve the existing complete inner-frame budget. Schemas 19/20 are
reused unchanged because they carry no account history; reuse does not authorize
fallback or negotiated reinterpretation of schemas 21/22 or profile 5.

The separate endpoint workflow uses a real unlocked source's private roles,
explicit selection, a verified recovering-account root at the target, and
atomic reference-model history/export/import transactions. Legacy helpers
remain unchanged and rejected by the new path. Native session integration,
recovered-target private-role unlock and qualified independent review remain
open; this registration is not production authority or a migration permit.

Package 1.6.0 implements reserved schema6 expiring contact invites and adds
schema29 `olm-one-time-prekey-v1` for explicit public prekey fields. Schema6
retains its seven-entry shape; its signed expiry/direction use a separate domain
from the legacy in-memory invite. Schema29 preserves the existing device-prekey
authorization statement; it is not a reinterpretation of schema7's opaque native
bytes. The [bootstrap profile](../schemas/secure-v1/canonical-cbor-profile.md#public-contact-bootstrap-schemas-6-and-29)
fixes signatures, bounds, explicit safety-code ceremony and observer limits.
These codecs and native-custodied issuance remain foundation evidence, not
public discovery, implicit trust, recovered root authority or production enablement.

The v1 logical DM text body is at most 8 KiB (8,192 UTF-8 bytes). A complete
carrier envelope is at most 64 KiB (65,536 bytes). Whole carrier envelopes are
deterministically padded to the smallest registered class that can represent
them: 1,024, 4,096, 16,384, or 65,536 bytes. A value that cannot fit a class is
rejected; padding is part of the canonical bytes.

Olm and MLS native encodings are opaque bounded byte strings. Wobbegong never
decodes them as CBOR fields, translates their structures to CBOR, or changes
their protocol-native canonicalization. The endpoint implementation validates
them through the selected protocol library after the Wobbegong container has
passed bounds and canonical checks.

### Published object families

The secure-v1 schema set allocates distinct domains for:

- identity roots and recovery authorities;
- role-separated device credentials, identity genesis, predecessor-bound
  device transitions, and bounded portable identity histories;
- contact invites;
- opaque Olm prekey bundles and MLS key-package bindings;
- encrypted route bundles;
- DM text, device acknowledgement, and owned-deletion events;
- path/carrier envelopes and fragments; and
- authenticated physical file bundles.

The CDDL, registry, field-observer table, and synthetic vectors under
`docs/schemas/secure-v1/` are normative foundation artifacts. A vector marked
negative is never a migration input. Publication here does not prove a second
codec, Olm/MLS interoperability, cryptographic correctness, or production
readiness.

### Rust seam

`crates/secure-wire` provides the versioned carrier-envelope subset through:

- `WireProfileId` and `DecodeLimits`;
- private-field `CarrierEnvelopeV1` and `CanonicalEnvelope`;
- `encode_v1`, `decode_canonical_v1`, and `encoded_len`; and
- bounded stable error codes without input, path, secret, or content detail.

The v1 carrier map contains only its schema/profile IDs, the single numeric
`Standard` lane 0, expiry bucket, 32-byte opaque random route handle, opaque
sealed ciphertext, and canonical zero padding. Named QoS or semantic lanes
require a new profile and metadata review. The crate does not perform HPKE,
inspect inner content, log values, or grant sending authority.

`crates/secure-identity-wire` provides the authenticated identity-history
subset through private-field canonical wrappers, `DecodeLimits`, bounded
`IdentityWireErrorCode` values, and paired encode/strict-decode functions for
schemas 15–18. It rejects the exact withdrawn schema-4/5 objects, verifies the
published identity signatures, and replays every transition through
`wobbegong-secure-identity` before returning current authority-bearing state.
It does not create or retain signing keys, initialize a product identity,
persist history, transfer recovery material, or open a messaging gate.

`crates/secure-recovery-wire` provides strict bounded wrappers for schemas
19–22, exact offer/payload signing projections, offer claims, deterministic
chunk ranges, and recovery HPKE `info`/AAD. It authenticates the pending-device
offer signature, replays the successor identity history, derives the exact
source prefix, verifies the final enrollment and source-device signature, and
validates any embedded pinned contact histories. It does not hold private
keys, perform HPKE, persist a pending offer, prove source-store completeness,
install an identity, or enable production recovery.

## Alternatives considered

- **Serde/Rust structs as the protocol: rejected.** They do not fix language-
  independent canonical bytes or unknown-field behavior.
- **JSON/JCS for all cryptographic objects: rejected.** It adds number, Unicode,
  and parser surface without a need for human-edited signed objects.
- **Protobuf deterministic serialization: rejected.** It is not a stable
  canonical encoding across implementations and time.
- **Unprofiled deterministic CBOR: rejected.** RFC 8949 leaves choices this
  application must close.
- **Translate MLS or Olm encodings: rejected.** It risks incompatibility with
  the reviewed native protocol implementations.

## Consequences and promotion gates

The CBOR rules, IDs, bounds, and Rust seam are accepted. Production use remains
closed until positive, negative, mutation, bounds, downgrade, cross-version,
and cross-domain vectors pass with two independent codecs, including one not
sharing the Rust serializer. Decoder fuzzing, allocation/CPU limits, retained-
old-byte migration, and parser review are also required.

An identity history is accepted only after replay from its authenticated
genesis through every exact-next transition produces the declared current
generation and manifest hash. It does not contain recovery secrets, clone
ratchets or MLS epoch state, or replace the encrypted repository snapshot.
Recovery schemas 19–22 embed exact canonical identity-history bytes, but they
do not weaken schema 18's independent bounds or replay checks. A target rejects
a payload whose final transition is not the single exact enrollment of its QR
credential, whose source prefix does not authenticate, or whose contact pins
cannot be decoded as complete histories.

Each schema-21 chunk is small enough to remain within one 64-KiB canonical
carrier envelope after the current fixed path wrapper at the worst supported
expiry encoding. That arithmetic is a hard bound, not evidence that the
path wrapper or any carrier send path is production ready. Package 1.3.0
registers that size-compatible path container; the native cryptographic,
delivery-binding, interoperability and lifecycle promotion gates remain open.

Any change to a field meaning, observer set, canonical rule, or limit uses a new
schema/profile ID and an explicit migration. Unknown future bytes never become
current authority through normalization.

## Platform order

Promotion follows Linux desktop, then GrapheneOS, then broader Android, then
Apple. Normal GrapheneOS identity creation, unlock, messaging, recovery,
deletion, and manual synchronization require no Google services. Later native
bindings and independent codec evidence are collected in that delivery order;
an early compile result does not promote a platform.

## Moratoria

The **crypto-economic moratorium** remains active. Canonical schemas and
vectors cannot activate a value-bearing token, wallet, reward, market,
validator, auction, bridge, slashing, or cash path.

The independent **workload-safety moratorium** remains active. Schemas cannot
authorize external anonymous jobs, requester-supplied or arbitrary code,
private AI work, training, or fine-tuning. Lifting either gate never lifts the
other.
