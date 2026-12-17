# ADR 0014: Linux Secure Text v1 cryptographic profile

- Status: accepted
- Date: 2026-08-28
- Decision authority: interim repository owner
- Profile: Linux Secure Text v1 foundation
- Minimum Rust version: 1.91
- Related: [ADR 0012](0012-default-deny-authorization-and-recovery.md),
  [ADR 0015](0015-storage-engine-blob-and-deployment-topology.md), and
  [ADR 0016](0016-schema-language-and-canonical-encoding.md)

## Context

Identity continuity, recovery authority, direct-message ratchets, MLS groups,
route wrapping, retained content, and local database custody have different
key roles and compromise consequences. Reusing a key or free-form suite label
across those roles would introduce downgrade and cross-protocol risks.

This ADR selects the algorithms and protocol libraries for the Linux Secure
Text v1 foundation. It does not approve the composition for production. Exact
release manifests, vectors, platform persistence, interoperability, and
independent review remain promotion gates.

## Decision

### Registered profiles

| Purpose | Linux Secure Text v1 selection |
| --- | --- |
| Identity continuity | Ed25519 identity-root signatures |
| Device transitions and recovery authority | A separate Ed25519 recovery-authority key and independent per-device Ed25519 authorization key |
| Pairwise direct messages | Olm Double Ratchet through exact `vodozemac` 0.10.0; one session per active sender-device/recipient-device pair; no Megolm |
| Restricted groups | OpenMLS exact 0.9.0 with `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`; one leaf per device |
| Route and mailbox wrapping | RFC 9180 HPKE Base mode with X25519, HKDF-SHA-256, and AES-128-GCM |
| Route prekeys | Independent per-device X25519 material |
| Retained message/attachment versions | Fresh random per-version content keys with AES-256-GCM-SIV |
| Local repository | SQLCipher 4 protects the database; high-entropy wrapping material and an authenticated store anchor are held through Linux Secret Service using `oo7` |

Portable Ed25519 and X25519 keys are the v1 interoperability choice. This is
not a claim of hardware custody, formal verification, FIPS validation, Secure
Enclave support, StrongBox support, or post-quantum security. Hardware and FIPS
profiles require new immutable IDs and separate evidence later.

`vodozemac` 0.10.0 and OpenMLS 0.9.0 are exact dependency lines, not floating
ranges. OpenMLS draft, post-quantum, and crypto-debug features are disabled.
Provider and dependency features are recorded in the release manifest. Test
RNGs and secret/ciphertext debug output are unavailable in release builds.

On 2026-10-16, the exact vodozemac 0.10.0 source is locally patched to retain
zeroization guards across pickle JSON and CBC padding errors. Algorithms,
formats, public APIs and production dependency features remain unchanged. The
[patch provenance and verification](../../third_party/VODOZEMAC_PATCH.md) specify
the two changed functions, original archive commitment and cleanup evidence.
This local patch requires review; upstream audits do not approve it or change
the production gates.

### Key separation and lifecycle

The identity root signs only identity-continuity statements. The recovery
authority signs only bounded enrollment, revocation, and recovery-capability
transitions. Each device independently generates authorization, Olm, MLS, and
route-prekey material. No raw secret is used in more than one role even when
two roles use the same primitive.

The first device holds the recovery authority. Transfer to another recovery-
capable device is a separate explicit ceremony under ADR 0012. Recovery
creates fresh device and session material; it never clones an Olm session,
skipped key, MLS epoch, nonce, replay state, or writer epoch. V1 has no
passphrase, guardian, server, or project escrow fallback.

One logical DM is canonically encoded once and ratchet-encrypted separately for
each authorized recipient device. An exact retry reuses its durably stored
inner ciphertext. Failover uses a freshly generated HPKE outer wrapper. A
randomness failure, uncertain nonce/counter state, restored clone, rollback,
or concurrent writer fails closed and rotates or fences the affected role
before any new ciphertext is created.

Each retained message and attachment version has a fresh random content key.
Deletion destroys that per-object key and derived plaintext/index material
while retaining the minimal authenticated tombstone. AES-GCM-SIV reduces the
damage of accidental nonce reuse but does not waive uniqueness, replay,
atomicity, usage-limit, or crash-consistency rules.

MLS state advances atomically with the repository generation. Forked,
restored, rolled-back, or concurrently written MLS state cannot send. OpenMLS
native TLS encoding is stored and transported as an opaque bounded byte string;
Wobbegong does not translate MLS structures into CBOR. Vodozemac Olm payloads
are likewise opaque bounded native bytes.

### HPKE context binding

The route/mailbox profile binds the Wobbegong wire profile, recipient prekey
identifier, route epoch, direction, expiry bucket, lane, random route handle,
and every visible envelope field into RFC 9180 `info` and/or per-message AAD as
appropriate. The exact split is fixed by the route-bundle schema and vectors.
An HPKE recipient key or successful decryption is not by itself an application
identity, current authorization decision, or recipient acknowledgement.

The only v1 lane is the undifferentiated numeric `Standard` value 0. Adding a
QoS or semantic lane requires a new profile, traffic-analysis review, and
downgrade vectors.

Profile IDs are immutable numeric values. Unknown or disabled profiles and
unsupported critical versions fail closed. There is no fallback to plaintext,
an older suite, a carrier-advertised suite, or a weaker profile after an
authentication failure. Negotiation offers and the selection are authenticated
inside the applicable endpoint transcript.

### Secure storage

Linux Secret Service stores only high-entropy wrapping material and the
authenticated store anchor, not the database, messages, ratchet state, or
contact metadata. Labels and lookup attributes contain only opaque
application/type/version values because a backend may expose them.

Locked, missing, unavailable, or policy-rejected Secret Service prevents
unlock. There is no plaintext fallback, local key file, machine-derived key,
or v1 passphrase vault. Secret Service is part of the same-user session trust
boundary; it is not advertised as hardware backing or protection from a
compromised unlocked process. The exact backend, D-Bus/session behavior,
collection policy, lock state, reinstall behavior, and `oo7` version must pass
native Linux tests before promotion.

## Alternatives considered

- **Use HPKE alone for DMs: rejected.** It does not supply a Double Ratchet,
  out-of-order state, or post-compromise recovery.
- **Use Megolm for groups or DMs: rejected.** The profile selects Olm for
  pairwise devices and MLS for groups.
- **Translate Olm or MLS messages into Wobbegong CBOR: rejected.** Native
  protocol encodings remain opaque to prevent semantic drift.
- **Reuse one Ed25519 key for identity, recovery, and devices: rejected.** Each
  role has distinct authorization and compromise behavior.
- **Use deterministic or convergent content encryption: rejected.** It leaks
  equality and obstructs per-object cryptographic erasure.
- **Claim hardware or FIPS properties from algorithm names: rejected.** Such
  claims attach only to exact validated implementations and boundaries.

## Consequences and promotion gates

The profile composition is accepted for implementation behind closed gates.
Production encryption and remote sending remain disabled until:

1. exact feature-locked dependency manifests, SBOMs, provenance, advisories,
   unsafe inventories, and release artifacts are reviewed;
2. official Vodozemac/Olm vectors and independent Olm interoperability pass;
3. OpenMLS passes RFC vectors and independent MLS interoperability for the
   group milestone;
4. identity, HPKE, device transition, downgrade, malformed-key, replay,
   recovery, deletion, crash, rollback, and atomic persistence vectors pass;
5. Linux Secret Service and SQLCipher run through locked, unavailable,
   restore, clone, corruption, deletion, and crash tests natively; and
6. independent cryptographic, protocol-composition, platform-storage,
   dependency, and privacy review findings are remediated.

OpenMLS groups, attachments, media profiles, hardware/FIPS profiles, and
post-quantum profiles cannot inherit approval from the DM foundation. Each
opens only after its own gates.

## Platform order

Promotion follows Linux desktop, then GrapheneOS, then broader Android, then
Apple. Normal GrapheneOS identity creation, unlock, messaging, recovery,
deletion, and manual synchronization require no Google services. Portable
core compilation elsewhere is engineering evidence only and does not reorder
or promote a product platform.

## Moratoria

The **crypto-economic moratorium** remains active. Cryptographic capability
does not authorize a value-bearing token, wallet, reward, market, validator,
auction, bridge, slashing, or cash path.

The independent **workload-safety moratorium** remains active. Cryptographic
capability cannot authorize external anonymous jobs, requester-supplied or
arbitrary code, private AI work, training, or fine-tuning. Lifting either gate
never lifts the other.
