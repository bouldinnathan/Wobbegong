# ADR 0012: Linux Secure Text v1 authorization and recovery

- Status: accepted
- Date: 2026-08-28
- Decision authority: interim repository owner
- Profile: Linux Secure Text v1 foundation
- Related: [ADR 0011](0011-native-protocol-event-and-federation-model.md) and
  [ADR 0014](0014-cryptographic-suite-and-key-lifecycle.md)

## Context

Authentication, successful decryption, carrier delivery, hosting, resource
contribution, and possession of encrypted state do not grant authority to add a
device, read history, acknowledge a message, or delete content. Recovery also
must not become a hidden content or governance backdoor.

The first secure profile needs concrete identity and recovery rules before
endpoint cryptography or repository state can be interpreted consistently.

## Decision

Linux Secure Text v1 uses default-deny, generation-bound authorization. Every
effect binds the authenticated identity root, device credential and current
device-manifest generation, typed operation, target scope, and applicable
capability. Unknown, stale, forked, rolled-back, unsupported, or revoked state
fails closed.

### Role-separated authority and device material

An account has two independent long-lived authorities:

- an Ed25519 **identity root** anchors contact verification and identity
  continuity; and
- a separate Ed25519 **recovery authority** signs bounded device enrollment,
  revocation, and recovery-capability transitions.

Each device has separate authorization-signing, Olm, MLS, and X25519 route-
prekey material. A key valid for one role cannot be interpreted as another
role. Carrier accounts, server credentials, aliases, usernames, wallet keys,
contribution state, and routes never establish identity or device authority.

Device manifests are monotonically generated and predecessor-bound. A valid
transition names its prior generation and digest, affected device and role,
new generation, and bounded transition kind. Replays, skipped or unknown
generations, conflicting successors, revoked signers, and rollbacks are
rejected. Version 1 does not require a global directory or transparency
service; contacts pin roots pairwise and the UI displays that limitation.

### Device-bound transition foundation (2026-09-08)

The [open author-attribution finding](../security-review/RECOVERY_AUTHOR_ATTRIBUTION.md)
qualifies the legacy transition claims above: schema 17 verifies shared
recovery authority, not possession of the claimed author's device key. A
former recovery-key holder can impersonate a surviving holder in that format.

New schema 25/profile 6 requires both the recovery signature and a signature
by the claimed currently recovery-capable device, selected from a verified
predecessor. The latter also binds the recovery proof. Schema 26 carries a
complete device-bound chain. The precise domains, fields and no-migration
rules are in the [canonical profile](../schemas/secure-v1/canonical-cbor-profile.md#device-bound-history-schemas-2526-and-profile-6).
This does not reinterpret older formats or enable product recovery. No bare
non-genesis manifest or legacy history can establish the new strong type.
An old genuine genesis is not permission to discard an existing pinned tip.
The [first custody join](../FIRST_DEVICE_LIFECYCLE_EVIDENCE.md#device-bound-history-custody-join--2026-09-08)
now uses the strong history for pristine first-device creation/unlock and
separate verified-root contact-pin APIs. Its new storage purposes bind schema,
profile and full-history digest; existing legacy state is preserved and refused,
never migrated or reset. A separate schema-27/28/profile-7 recovery engine now
uses these histories in the portable evidence repository. Its
[source-custodied workflow](../FIRST_DEVICE_LIFECYCLE_EVIDENCE.md#source-custodied-selected-history-recovery)
uses actual unlocked private roles and explicit history selection; import
requires a verified recovering-account root and treats transferred contact pins
as that account's signed historical trust, not independent ceremonies.
Exact retries reuse committed bytes without another signature or transaction.
Legacy history/HPKE formats are not upgraded or used as fallback. Native
custody integration, recovered-target private-role unlock and qualified review
remain required before treating the finding as repaired. No production
authorization is enabled.

### Contact verification

First contact requires a QR or safety-code comparison bound to the identity
root and at least 128 bits of fresh random invite material. A username, short
human-entered code, carrier route, IP address, or directory result is not a
trust ceremony. Invites are bounded, expire, are consumed once, and cannot be
replayed across profiles or directions.

### Device-to-device recovery

Recovery is optional and device-to-device only:

1. The first device is recovery-capable.
2. Another device becomes recovery-capable only after a separate explicit
   confirmation that transfers the recovery authority. Ordinary enrollment or
   history transfer does not grant that role.
3. A new device first atomically retains fresh role keys and a one-use HPKE
   recipient key/challenge in its empty encrypted store, then displays an
   account-unbound signed QR offer. An unlocked recovery-capable device scans
   and verifies that ceremony, selects the account, signs a fresh device
   credential, and transfers only the conversations and source-local retained-
   receipt time ranges the user selected. The target confirms the resulting
   account binding before installation; it is never expected to know an
   identity root before the source-to-target round trip.
4. History is decrypted at the source endpoint and re-encrypted to the new
   device. Olm sessions, skipped keys, MLS epoch state, nonces, counters,
   repository writer epochs, and replay windows are never cloned.
5. The new device establishes fresh Olm sessions and joins later MLS groups as
   a new leaf. Current tombstones and deletion capabilities for transferred
   owned objects accompany the selected history.

The transfer carries the complete authenticated successor identity history and
the source's exact pinned contact histories needed to reverify remote-authored
events. The target derives the source prefix by removing exactly the final
enrollment transition, replays it from genesis, and verifies both the recovery-
authority enrollment signature and the active recovery-capable source-device
signature. A current manifest without that chain is not recovery authority.

Payloads are split into deterministic bounded HPKE chunks that each fit the
64-KiB carrier envelope after path wrapping. The complete payload digest,
length, chunk index/count, offer claim, recipient key/challenge, target-store
commitment, expiry, schema, and profile are authenticated on every chunk.
Missing, duplicate, mixed, reordered, expired-first-use, or ambiguously
committed chunks fail closed. Exact post-commit reconciliation remains possible
after expiry from retained bytes without signing, entropy, or the erased HPKE
private key.

The source derives selection from one authenticated repository snapshot and
includes every current in-range tombstone. A caller-provided partial slice is
not completeness evidence. Receipt buckets are local retention metadata, not
sender-signed timestamps. A malicious or compromised source can still omit
history; recovery provides authenticated continuity and honest-client
completeness, not an external availability oracle.

Version 1 has no password/passphrase fallback, guardian or threshold service,
project escrow, cloud recovery, server lookup key, or social-recovery quorum.
If every recovery-capable device and any future separately reviewed explicit
recovery export is lost, recovery is unavailable. The UI states this before
enrollment and transfer.

### Owned-content deletion

Every account has a bounded `delete_owned_content` capability. Any currently
authorized device holding that capability may request deletion of an event
authored by that account without an arbitrary time limit. A recipient verifies
both authorship of the target and current authorization of the requesting
device.

A compliant endpoint erases plaintext, indexes, search terms, previews,
attachment material, cached content, and the target's per-object content key.
It then retains a minimal encrypted authenticated tombstone through every
supported backup, restore, recovery, and import horizon. Duplicate deletion is
idempotent; a stale backup or recovery transfer cannot resurrect the content.

Carrier/storage deletion uses a random per-object deletion capability, never a
logical identifier, and reports separate states: `local_erased`,
`remote_requested`, `backend_confirmed`, `expiry_pending`, or `irreversible`.
A moderator may hide or preserve content through a distinct policy event but
cannot impersonate the author's deletion authority.

Cooperative deletion cannot force erasure by malicious clients or from
screenshots, exports, physical bundles, independent backups, or recipients who
already copied plaintext. The UI must never label a request as guaranteed
global deletion.

### Contributor independence

Contributor, resource-provider, compute, validator, settlement, and future
wallet roles have no messaging authority. Their daemon is optional, disabled,
and absent from the identity, recovery, DM, deletion, and Linux client
readiness predicates. Neither an operator nor a feature flag can use those
roles to bypass this policy.

## Alternatives considered

- **One root key for identity, recovery, messaging, and routes: rejected.** It
  destroys role separation and magnifies compromise.
- **Enrollment automatically grants recovery: rejected.** Recovery authority
  requires a distinct visible ceremony.
- **Passphrase, guardians, or project escrow in v1: rejected.** These add
  offline-guessing, collusion, metadata, and service-backdoor risks before the
  device-to-device model is reviewed.
- **Recover by cloning ratchet or repository state: rejected.** This risks
  nonce reuse, replay ambiguity, forked writers, and resurrected deletions.
- **Moderator or server deletes as the author: rejected.** Moderation and
  authorship are separate authority domains.

## Consequences and promotion gates

These authorization semantics are accepted, but production credentials and
recovery are disabled until schema/vector, fork/rollback, device add/revoke,
one-use challenge, selected-history, no-ratchet-cloning, stale-backup,
duplicate-delete, and resurrection tests pass. An independent authorization,
cryptographic, privacy, usability, and recovery review must approve the final
implementation.

## Moratoria

The **crypto-economic moratorium** remains active. Authorization cannot enable
a value-bearing token, wallet, reward, market, validator, auction, bridge,
slashing, or cash path.

The independent **workload-safety moratorium** remains active. No device,
owner, operator, contributor, or recovery credential may authorize external
anonymous jobs, requester-supplied or arbitrary code, private AI work,
training, or fine-tuning. Lifting either gate never lifts the other.
