# Protocol

This document records both the protocol boundary that exists in code and the
native protocol work that remains. It is not a claim that Wobbegong currently
implements messaging, federation, endpoint encryption, or a stable public wire
format.

The candidate native event/federation direction and the evidence required to
choose it are recorded as proposed, not accepted, in
[`ADR 0011`](adrs/0011-native-protocol-event-and-federation-model.md).
The separate schema-language and canonical-byte evaluation is proposed in
[`ADR 0016`](adrs/0016-schema-language-and-canonical-encoding.md); it does not
promote the current Rust encoder or select a stable wire format.

## Status

Executable carrier-facing code is split between the ciphertext admission model
in `wobbegong-protocol` and the fail-closed delivery orchestrator in
`wobbegong-messaging-core`. The former provides bounded opaque frames,
canonical admission bytes, policy checks, and two-phase replay/capability
admission. The latter models capability-gated submission, carrier-local
receipts, delayed/physical delivery states, cancellation limits, ambiguity
fencing/reconciliation, and bounded retention/reclamation without exposing
semantic content or keys to a carrier. Its public
production path is disabled because no reviewed endpoint/path encryption
profile has been selected. Together they still do not provide:

- a socket transport or carrier adapter;
- an envelope wire codec, fragmentation, reassembly, or inbound adapter path;
- identity, device, room, membership, or event serialization;
- endpoint encryption, signatures, key agreement, or MLS;
- durable replay recovery;
- homeserver federation or room-state consensus;
- a media packet format; or
- a compatibility promise for external implementations.

Until those gaps close, `CURRENT_WIRE_VERSION = 1` identifies only the
development carrier-envelope structure. It is not Wobbegong protocol version
1 and must not be advertised as a stable interoperable release.

## Layering contract

The intended protocol is divided into boundaries with different authority:

```text
semantic event / media source
          |
          v
endpoint identity, authorization, and content protection
          |
          +---- persistent content ----> encrypted event/file frame
          |
          +---- real-time media --------> protected encoded media frame
                                          (future SFrame binding)
          |
          v
fresh path-scoped wrapper and replay/capability admission
          |
          v
sealed delivery orchestration and opaque route capability
          |
          v
carrier adapter: QUIC/WebRTC/Tor/I2P/MeshCore/Meshtastic/
                 manual physical handoff/etc.
```

The carrier boundary never accepts plaintext events, filenames, room IDs,
portable identities, content keys, recovery material, or an unrestricted
destination. Transport encryption is additional protection and never replaces
endpoint content protection.

Importers are outside this carrier boundary. An authorized importer may see
source plaintext locally, must label that trust transition, and must emit a new
encrypted native event before any carrier receives the result.

## Executable carrier envelope

`OpaqueEnvelope` currently contains:

| Field | Meaning | Security limitation |
| --- | --- | --- |
| `wire_version` | Development carrier-envelope version | No general version negotiation exists |
| `path_tag` | Random opaque identifier scoped to one route epoch | Randomness is supplied by the future reviewed crypto layer |
| `path_epoch` | Nonzero monotonic route-state generation | Durable allocation and fencing are integration responsibilities |
| `sequence` | Nonzero monotonic value within the path epoch | Must be allocated and recovered crash-safely outside this crate |
| `created_at_ms` / `expires_at_ms` | Sender-declared bounded lifetime | Receiver policy and authenticated time remain required |
| `lane` | Coarse scheduling class | It reveals traffic class and is not content authorization |
| `padding` | 1, 4, 16, or 64 KiB target class | Padding does not hide timing, endpoints, or all size correlation |
| `frames` | One or more opaque ciphertext frames | The crate does not create or validate cryptographic ciphertext |

The implemented lanes are `Control`, `Event`, `Bulk`, and `RealtimeSignal`.
Encoded audio/video needs a separate protected-media binding because a real-time
relay must retain a narrowly reviewed set of routing, deadline, congestion, and
simulcast/SVC metadata. Raw or unprotected media must never enter that binding.

Current hard ceilings include 64 KiB per ciphertext frame, 256 frames per
envelope, 64 KiB combined ciphertext per envelope, 64 KiB of admission proof,
one million retained replay entries globally, 65,536 retained entries per
authenticated effective scope, and five minutes of sender clock lead. Receiver
policies can be stricter but cannot exceed a hard ceiling.

### Canonical admission

Admission is deliberately two phase:

1. A mandatory verifier authenticates the complete domain-separated canonical
   envelope without consuming a capability or rate budget. It returns a fixed
   claim ID and authenticated effective peer/operator scope.
2. The receiver checks the global `(path_tag, path_epoch, sequence)` replay key
   and global/per-scope retained-state quotas.
3. The receiver stages a bounded pending record before asking the verifier to
   idempotently commit the exact claim.
4. A fresh or exact prepared/ambiguous commit is promoted to accepted state. A
   definite rejection releases the slot. An ambiguous result stays pending and
   fails closed.

Replay identity is global, not scoped to a caller-controlled alias. A changed
envelope, scope, or expiry cannot reuse a pending claim. An external
`AlreadyCommittedExact` result without the matching retained local phase record
is quarantined rather than delivered.

`ReplayWindow` is currently memory-only. A production receiver must journal the
pending phase before external consumption, journal accepted promotion before
delivery, rebuild every accepted/pending record and quota after restart, and
authenticate the latest state. Otherwise it must close admission until a new
authenticated path epoch fences every old envelope. Starting with an empty
window is not recovery.

## Planned identity and device protocol

The native protocol will separate a portable root identity from hosting and
daily device operation:

- each device generates a distinct revocable key and receives a root-authorized
  device credential;
- aliases and hosting locations are replaceable signed bindings, not the root
  identity;
- room/community pseudonyms limit unnecessary cross-context linkability;
- device-list changes, key rotation, recovery generation, and revocation are
  explicit authenticated state transitions;
- QR/safety-code verification and a reviewed consistency/transparency mechanism
  detect key substitution under their documented witness assumptions; and
- adding a device never silently grants old private history.

No identity or device wire schema has been selected. The design must choose
reviewed signature, key-agreement, credential, transparency, and recovery
libraries before assigning algorithm identifiers or stable encodings.

## Planned event and room protocol

The eventual event model must represent text, Markdown/code, reactions,
threads, edits, moderation actions, attachments, voice notes, video, images,
GIFs, memes, and call signaling without giving a carrier semantic fields.

Every logical event needs a canonical, versioned inner representation covering
at least:

- an event ID independent of carrier retries;
- author device and authorization context;
- room/community scope and membership epoch;
- causal parents and ordering/fork information;
- content type and encrypted semantic body;
- attachment/file-version commitments where applicable;
- expiry/retention and edit/tombstone relationships; and
- signatures or authenticated group-context binding.

The logical event ID is used for application-level idempotency after endpoint
decryption. It must not be reused as a stable carrier handle. Unknown critical
fields or unsupported required authorization semantics fail closed; ignorable
extensions must be explicitly marked as such.

Restricted groups are expected to use a reviewed MLS implementation, embedded
inside a separately specified history, federation, authorization, and device-
credential protocol. MLS alone does not define homeserver storage, global room
ordering, moderation, searchable history, recovery, or Wobbegong identity.

## Planned federation protocol

Federation is room/community scoped, not a global blockchain. A room must name
the authority that orders membership and key-state transitions, its quorum or
single-operator assumptions, partition behavior, and fork-resolution rules.
Homeservers exchange only authorized control state and endpoint-encrypted
content. They must not infer membership authority from possession of a carrier
address or cached ciphertext.

The optional capacity federation is a separate protocol plane. Its future
shielded token, bids, escrows, proofs, validators, and checkpoints cannot order
messages or membership. Conversely, a room role or message cannot mint or spend
capacity value. The active crypto-economic moratorium prohibits a live wallet,
validator network, token, reward, auction, bridge, or value-bearing market.

## Versioning and compatibility rules

Before an external compatibility claim, each protocol family must have its own
version namespace and canonical encoding:

- endpoint identity/device credentials;
- room events and membership state;
- carrier envelopes and protected-media frames;
- file manifests and chunks;
- federation messages and checkpoints;
- extension manifests/events; and
- optional capacity-market objects.

Version negotiation must happen inside an authenticated transcript. A peer must
not silently downgrade security mode, anonymity policy, room authorization,
padding, or content protection to regain connectivity. Unsupported critical
versions fail closed with a user-visible reason. Readers must reject duplicate
fields, non-canonical encodings, integer overflow, unknown critical flags,
oversized collections, and trailing data where the encoding forbids it.

A stable version requires:

1. a normative schema and byte-level canonicalization rules;
2. golden vectors from at least two independent implementations;
3. positive, negative, boundary, and malformed-input vectors;
4. upgrade and rollback behavior;
5. a compatibility window and deprecation policy; and
6. an explicit list of metadata revealed at every boundary.

No current type receives this stable-version badge merely because its Rust
encoding is deterministic in unit tests.

## Test-vector registry

Current executable evidence lives with the Rust crates and proves local
state-machine properties only. The carrier tests cover bounds, expiry, replay,
scope remapping, proof limits, pending/ambiguous claims, exact retries, and
quarantine after missing local phase state.

The repository now has a language-neutral
[`test-vectors/` registry](../test-vectors/registry.v1.json), but it contains
only one immutable synthetic, valueless, non-normative legacy-M0
`RecyclingCommand` codec set. It is not a target communications or shielded-
federation vector and changes no schema or protocol status. The registry still
needs target sets for:

- canonical valid and invalid carrier envelopes;
- identity/device and event vectors after those formats are selected;
- cross-version and downgrade transcripts;
- duplicate/reordered/missing event convergence cases;
- carrier fragmentation, retry, failover, and padding cases;
- file manifest and protected-media vectors; and
- federation partition/fork and optional capacity-clearing vectors.

Each vector must state the expected parse, authentication, authorization,
state-transition, and metadata result. Fuzz success or one implementation
round-tripping its own bytes is not interoperability evidence.

## Release gates

The protocol is not ready for third-party implementation until:

- reviewed endpoint cryptography and identity/device formats are selected;
- room membership/state authority and partition behavior are specified;
- event, file, media, and federation schemas have canonical encodings;
- durable carrier admission and path-epoch fencing are implemented;
- at least two implementations pass the same conformance vectors;
- malicious carrier, peer, homeserver, importer, and downgrade tests pass; and
- an independent protocol and security review has been completed.

See [the architecture](ARCHITECTURE.md),
[transport and import matrix](../TRANSPORT_AND_IMPORT_MATRIX.md), and
[roadmap](ROADMAP.md) for surrounding trust boundaries and implementation
status.
