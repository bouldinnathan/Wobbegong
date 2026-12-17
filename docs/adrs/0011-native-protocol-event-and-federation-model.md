# ADR 0011: Linux Secure Text v1 protocol model

- Status: accepted
- Date: 2026-08-28
- Decision authority: interim repository owner
- Profile: Linux Secure Text v1 foundation
- Related: [ADR 0012](0012-default-deny-authorization-and-recovery.md),
  [ADR 0014](0014-cryptographic-suite-and-key-lifecycle.md), and
  [ADR 0016](0016-schema-language-and-canonical-encoding.md)

## Context

Wobbegong needs a reviewable secure product path without promoting the existing
loopback client or its mutable carrier model. Identity, endpoint encryption,
logical events, storage, and carriers are different trust boundaries. Treating
a carrier account, route, or acceptance receipt as a user identity or message
acknowledgement would be unsafe.

This record accepts the architecture of the first secure text slice. It does
not assert that its cryptography, persistence, transports, client, packaging,
or independent review are complete.

## Decision

Build a separate Wobbegong-native secure stack with these versioned planes:

1. portable identity roots, recovery authority, device credentials, verified
   contact bindings, and predecessor-bound device transitions;
2. canonical logical direct-message, acknowledgement, and owned-deletion
   events protected independently for every authorized recipient device;
3. encrypted repository state that commits endpoint state and delivery intent
   atomically; and
4. transport-neutral carrier envelopes containing only bounded opaque sealed
   bytes and coarse delivery metadata.

`clients/wobbegong-local` remains an explicitly plaintext, numeric-IPv4-
loopback-only prototype. The secure crates do not depend on it, add secure-core
dependencies to it, advertise it on a LAN, or relabel it as encrypted.

### Direct messages and groups

Linux Secure Text v1 direct messages use Vodozemac Olm as selected by ADR 0014.
There is one ratchet session for each active sender-device/recipient-device
pair. An endpoint canonically encodes one logical DM and encrypts a distinct
copy for every currently authorized recipient device. A retry on the same route
reuses the exact durably stored inner ciphertext. Route failover creates a new
HPKE outer wrapper without regenerating that inner ciphertext.

OpenMLS groups are the next messaging milestone after the DM, recovery, and
deletion slice passes its acceptance suite. Each device is a separate MLS leaf.
MLS does not replace Wobbegong identity, authorization, recovery, event,
storage, or deletion rules. Megolm is not part of this profile.

### Events, delivery, and deletion

Logical identifiers, authors, rooms, acknowledgement targets, deletion
targets, and content are inside endpoint encryption. Carrier retries can
deliver zero or many copies; the endpoint repository applies one logical
effect idempotently.

Carrier acceptance is not recipient delivery. Only a verified E2EE device-ack
event can produce `RecipientDeviceAcknowledged`. Delivery state uses explicit
terms such as `LocalDurable`, `CarrierAccepted`, `CarrierStored`, acknowledged
`n/m`, expired, cancelled, cancellation-too-late, or failed-closed. There is no
ambiguous `sent` state.

An authorized account device may issue a cooperative owned-content deletion
event under ADR 0012. Recipients cryptographically erase retained keys and keep
anti-resurrection tombstones. The product never claims it can erase physical
bundles, screenshots, exports, malicious clients, or independent backups.

### Carrier boundary and metadata

The first carrier families are direct QUIC and sealed file bundles. Tor, I2P,
fragmented radio, MeshCore, and Meshtastic may later implement the same frozen
carrier contract only after its conformance suite passes. A carrier receives
only:

- a durable operation ID;
- an opaque random route handle;
- the single undifferentiated v1 `Standard` lane and a coarse expiry bucket;
  and
- exact canonical ciphertext bytes.

It receives no plaintext, key, contact or room identifier, logical message ID,
database path, authorization authority, or contributor/compute API.

V1 has no content-, acknowledgement-, deletion-, control-, or bulk-named lane.
Any future QoS lane requires a new registered profile and metadata review.

Endpoint encryption does not hide all metadata. A direct carrier can still
observe endpoint IP addresses, timing, a padded size class, expiry bucket, and
random route handle. Documentation and UI must disclose this without claiming
perfect anonymity or metadata resistance.

### Federation, publishing, and contribution

Private secure text does not require a Wobbegong homeserver, a global identity
directory, a transparency service, a public publishing network, or a capacity
ledger. Contacts pin identity roots pairwise and are shown the resulting
equivocation limitation.

Future homeserver federation, public publishing, Matrix or ActivityPub bridges,
and room-state federation require separate accepted profiles. A bridge may not
silently weaken a native room.

Contributor and shared-compute components are dependency-isolated, off by
default, and last in product order. Their daemon, ledger, availability, or
participation is never a Linux messaging prerequisite and cannot grant
identity, room, delivery, recovery, or deletion authority.

## Alternatives considered

- **Promote `OpaqueEnvelope` or `canonical_admission_bytes()`: rejected.** They
  are local model APIs, not stable encrypted wire contracts.
- **Use Matrix, MLS, or a carrier as the complete protocol: rejected.** None
  defines this complete identity, DM, recovery, storage, deletion, and delivery
  contract.
- **Make contribution or settlement order messages: rejected.** This would
  couple protected communication to an optional economic subsystem and leak
  social activity.
- **Call carrier acceptance delivery: rejected.** Infrastructure possession of
  ciphertext is not an authenticated endpoint effect.

## Consequences and promotion gates

The architectural decision is accepted; production promotion is not. All
remote production sending remains disabled until the vertical slice has:

1. canonical schemas, positive and adversarial vectors, bounds tests, fuzzing,
   and cross-version rejection evidence;
2. independent Olm and MLS interoperability evidence appropriate to the
   promoted feature;
3. crash, rollback, replay, route ambiguity, device revocation, recovery,
   deletion, and resurrection tests;
4. packet, bundle, IPC, log, crash-output, and diagnostic canary evidence that
   no prohibited plaintext, key, or stable semantic identifier crossed the
   carrier boundary; and
5. independent protocol, cryptographic, privacy, authorization, and transport
   review with findings remediated.

Public binaries and releases additionally remain blocked until the project
selects its license, security contact, vulnerability-reporting route, signing,
packaging, and update-activation policy. GitHub metadata, HTTPS, and a
same-service digest do not authorize execution.

## Moratoria

This decision lifts neither the crypto-economic moratorium nor the independent
workload-safety moratorium. Secure-messaging work cannot activate value-bearing
systems, external anonymous jobs, requester-supplied or arbitrary code, private
AI work, training, or fine-tuning.
