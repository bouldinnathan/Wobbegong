# Open finding: recovery-transition author attribution

Status: **unresolved**, source-inspected and reproduced locally on 2026-09-08.
This is a finding against the experimental protocol, not a security acceptance
result, external disclosure, or permission to enable production.

## Affected boundary

Schema 17 and `DeviceTransition` authenticate a transition with the account's
recovery-authority signature and a claimed `authorizing_device` identifier.
`apply_transition` requires that identifier to name a currently active recovery
holder, but does not require its device-authorization signature. Demotion and
revocation change device flags without rotating the shared recovery authority.
The implementation matches the [current encoding](../schemas/secure-v1/canonical-cbor-profile.md);
the defect is not a missing field relative to that encoding.

A former holder retaining the recovery private key can name a surviving holder
and sign a fresh predecessor-bound transition. The receiver cannot distinguish
that transition from one actually authorized by the named holder. This is
stronger than merely retrying under a revoked identifier, which is rejected.
The [authorization ADR](../adrs/0012-default-deny-authorization-and-recovery.md)
must not be read as proving cryptographic attribution of this transition author.
Broad compromised-endpoint/copied-key exclusions do not supply that proof.

## Executable evidence

Two deliberately named `known_limitation_*` unit tests in
[`secure-identity`](../../crates/secure-identity/src/lib.rs) reproduce:

1. A demoted holder claiming a surviving holder and regranting itself recovery
   capability.
2. A revoked holder claiming a surviving holder, enrolling a new self-signed
   device and granting that new device recovery capability. The old device
   remains revoked; the test does not bypass the permanent-revocation flag.

From the old account, the test attacker retains only the shared recovery key
and public manifest; it can generate its own new device credential. Its
account-root signing key is deliberately wrong, and no surviving holder's
device-authorization key signs either attack transition. Controls reject the
former holder's own identifier and a signature made with a wrong recovery key.
All keys are fixed disposable test fixtures, with no network or real account.

```sh
cargo test --locked --offline -p wobbegong-secure-identity known_limitation -- --nocapture
```

Both tests passed locally: **passing means the limitation was reproduced**,
not that revocation is secure. They must not satisfy a production/review gate.
This finding concerns authenticated manifest transitions. Recovery payloads
separately require source-device authorization; these tests do not demonstrate
bypass of every higher-level recovery, storage, or deletion control.

## Required next work

Define and implement a versioned repair that binds each transition to proof
from its actual currently authorized device, in addition to the applicable
account recovery authority. Recheck signing domains, predecessor binding,
enrollment/grant/revocation, canonical encodings, history replay and all callers.
Do not silently change schema 17 or treat an old single-signature history as
having stronger author attribution. Explicitly resolve historical trust and
migration before accepting such histories at a repaired boundary.

Require adversarial cases for retained former-holder keys, substituted claimed
authors, wrong/missing/reordered signatures, stale/forked histories and replay,
plus independently reviewed interoperable evidence. No format, runtime rule or
production gate was changed by the original finding-only batch. The existing Step
03/04/07 security and review gates remain open.

## Repair foundation: separate device-bound history

An additive implementation batch introduces schemas 25/26 and profile 6;
see the [normative statements and trust constraints](../schemas/secure-v1/canonical-cbor-profile.md#device-bound-history-schemas-2526-and-profile-6)
and [wire API](../../crates/secure-identity-wire/README.md). A transition requires
both account recovery authority and the actual currently recovery-capable
device's authorization key. The latter proof commits to the recovery signature.
Its strong predecessor can arise only from exact genesis and successful
device-bound replay. Arbitrary bare non-genesis state and legacy histories
cannot be promoted, even if state hashes match.

**The finding remains unresolved in legacy endpoint/recovery callers.**
Schema 17/18 and recovery schema 22 retain their legacy meanings. Genesis
verification alone does not authorize a cutover, account reset or discarding
a pinned legacy tip; explicit historical trust/versioning and anti-rollback
policy remain required. Local adversarial tests are not independent
cryptographic interoperability or qualified external review.

## First endpoint join: fresh creation, unlock and separate contact pins

The [2026-09-08 custody join](../FIRST_DEVICE_LIFECYCLE_EVIDENCE.md#device-bound-history-custody-join--2026-09-08)
connects schema 26 to actual pristine first-device creation and private-role
restoration, including native post-commit restoration. Complete strong history
is retained through encrypted snapshots and exposed only as checked public
data. New versioned contact-pin/read APIs require verified-root proof, exact
history CAS and complete-prefix preservation. New purpose-separated AAD binds
the schema/profile and exact full-history digest, not merely manifest hashes.

These paths reject and preserve existing legacy stores/pins, including an
authentic old genesis with an identical current manifest. They do not migrate
it, reset its tip or reinterpret older ciphertext. Legacy recovery payload,
chunk bindings, import/export/catalog and history helpers cannot silently open
the new domain.

## Separate selected-history recovery join

The subsequent additive recovery version assigns schemas 27/28/profile 7 and
requires exact schema-26 histories through payload and storage. Its source
workflow uses both real held authorization roles, and target import binds a
verified account root. The legacy 17/18/21/22 APIs remain separate and unchanged;
there is no fallback, tip reset or automatic migration. Transferred contact
pins inherit the verified recovering account's signed historical trust rather
than constituting independent contact-verification ceremonies.

Portable encrypted recovery execution is not native custody acceptance,
recovered-device unlock, independent interoperability or qualified review.
The native integration and reviewed historical-trust policy remain unfinished;
the finding and all production promotion gates therefore remain open.
