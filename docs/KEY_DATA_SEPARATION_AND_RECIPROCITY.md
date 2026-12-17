# Key/data separation and reciprocal capacity

This is the maintained custody and reciprocal-capacity specification
([`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md) companion).
It records the current normative custody/accounting model, the M0 Rust
coverage, and the unimplemented production boundaries.

ADR 0003 and the current federation-clearing specification supersede the older
typed/vintaged asset, partially blind mint, transparent pilot, expiry-backed,
per-class exchange, and burn/decay passages retained in the top-level document
as threat-model history. Strict personal storage match and the custody rules
remain normative.

The detailed storage, maturity, audit, compaction, installation-accounting, and
relay mechanisms in [ADRs 0005 through 0010](adrs/README.md) remain proposed.
This maintained document records master-level invariants and current evidence;
it does not accept those ADRs, choose their open numeric policy values, or
claim that their protocols are implemented.

## Truth boundary

The enforceable separation invariant is:

> No principal other than an authorized endpoint—or an explicitly authorized
> decrypting task recipient for one separately created job copy—receives both
> content-bearing payload material and usable content-key material for the same
> scope.

Keys and data necessarily coexist transiently at an authorized endpoint during
encryption or display. A task exception is limited to its manifest-bound job
generation and grants no source room/object key or unrelated authority. Service
TLS/signing/capability/audit keys are operational keys, not content keys.

A consented recording, transcription, decrypting-bot, or publishing endpoint is
a conspicuous endpoint participant only for its declared scope, key epoch,
purpose, recipient set, and retention. It is never reclassified as an ordinary
blind carrier or payload service, and receives no ambient or post-removal
plaintext.

Cryptography cannot prove that two public keys, accounts, IP addresses, VMs,
devices, providers, operators, buildings, clouds, or jurisdictions are
physically independent. IP and attestation signals are named evidence under an
external trust policy, not mathematical proof. A CGN address never authorizes
collective identity or punishment.

## Planes and role-local projections

| Plane | May hold | Must not hold |
| --- | --- | --- |
| Authorized endpoint | Content plaintext/keys required by the user, local identity/device state, endpoint-only separation map | Unbounded service authority or another user's secrets |
| Payload/storage/mailbox/cache/relay/media | Padded ciphertext/shards/protected frames, scoped capabilities, minimum routing/audit metadata | Usable content/recovery keys, semantic room/object names, portable identity private keys |
| Recovery/key | Threshold share or escrow capability, randomized generation binding, authorization policy, freshness checkpoint | Payload/shard coordinates, content ciphertext, room administration, active identity signing key |
| Proof/attestation | Bounded encrypted evidence and exact assignment/service commitments | General plaintext, content keys, broadly resolvable semantic coordinates |
| Compute | Only the job-local encrypted/plaintext copy and keys authorized by one manifest | Source room/object key, unrelated history, identity/recovery/clearing authority |
| Accounting/clearing | Resource class, units, one-use commitments/nullifiers, escrow/bond/settlement/checkpoint state | Messages, room graph, filenames, object/shard locations, prompts/datasets, content keys |
| Connector/importer | Exact third-party credential or locally staged source plaintext required by its authorized role | Native root/content/wallet keys or implicit carrier authority |

The endpoint-only encrypted `SeparationManifest` maps unrelated role-local
handles to a user's logical object or policy. No common public identifier should
join payload, guardian, proof, compute, and clearing records. Timing, volume,
cohort size, network paths, and collusion can still correlate them.

A single machine/operator offering conflicting roles counts as correlated even
when processes or keys are separate. Process isolation is valuable but does not
prove physical custody separation.

## Custody policy

Every protected object or history scope declares a versioned `CustodyPolicy`:

- authorized endpoint set and room/membership epoch;
- payload form, replication or `(k,n)` threshold, placement/failure-domain
  policy, retention, audit, repair, and expiry;
- key mode (`Local-first` or a specifically configured recovery profile);
- permitted payload, repair, guardian, proof, compute, and disclosure roles;
- role-correlation exclusions and evidence confidence;
- deletion/renewal behavior and degraded-state labels; and
- transition authority, version, and rollback/freshness evidence.

Policy changes create an authenticated descendant generation. They cannot
retroactively prove old copies disappeared or erase plaintext already received
by an authorized endpoint.

## Local-first and guarded recovery

`Local-first` stores encrypted history and an OS/hardware-protected unlock
capability on an endpoint. It supports offline use and inherits the endpoint's
compromise/backup boundary.

Optional `Remote-guarded` cold history separates ciphertext from threshold
shares and retains no persistent locally usable cold-history unlock key. It
therefore loses offline cold-history recovery and adds guardian, witness,
network-availability, and censorship dependencies; any separately cached live
material follows its own bounded local key lifetime and must be labeled. A
normal profile declares `(g,t,f_bg,f_ug)` and requires:

```text
2 <= t <= g
t > f_bg
t <= g - f_bg - f_ug
```

One operator/device/control bucket that cannot be distinguished from another
contributes at most one distinct usable share index. Same-index replicas improve
availability but add no threshold weight. `(g,t)=(1,1)` is explicitly
single-guardian escrow; every
other `t=1` profile is invalid and no `t=1` profile gets a threshold badge.

Share custody is not recovery admission. `RecoveryAuthorizationPolicy` names
the exact factor/approval paths and guardian scope. If one stolen factor is
accepted by `t` guardians, it is a single effective admission boundary.

Each offline factor retains or derives a minimal authenticated
`RecoveryBootstrapBundle` containing policy/generation commitment, recovery-
state witness routes/roots, pairwise guardian routes/handles, and an encrypted
catalog locator/checkpoint—never a content key, room semantic, or payload join
handle. Lost factor/bootstrap means recovery unavailable, not hidden project
lookup.

Guardians respond only after verifying current challenge-bound policy,
generation, revocations, admission, and witness quorum. Shares are sealed to a
fresh authenticated recovery-device key. Rotation creates a new wrapping key,
vault/catalog ciphertext, randomized key-plane binding, shares/commitments, and
updated bootstrap state; merely resharing the old key is not rotation. Every
still-enrolled factor is updated/verified or revoked before activation.

A production recovery-state witness policy separately declares
`(m_r,q_r,f_br,f_ur)` and requires:

```text
q_r > f_br
2 * q_r > m_r + f_br
q_r <= m_r - f_br - f_ur
```

One declared or observed operator/device/control bucket contributes at most one
strict-profile signature. Witness state is key-plane status only: it commits a
fresh randomized generation binding, share and admission policy, revocations,
predecessor/sequence, and expiry. It must not expose a vault hash or locator,
payload commitment, room semantic, or join value visible to a payload service.
Guardians and recovering clients use a fresh challenge and accept only the
latest quorum-authenticated descendant; outgoing quorums authorize and fence
witness-roster and generation transitions. Missing or isolated freshness fails
closed rather than accepting an old internally valid checkpoint.

Before activating a rotated guarded-recovery generation, obtain acknowledgments
from at least `t + f_bg + f_ug` distinct counted new-guardian buckets. If that
is impossible, shrink `g` to the acknowledged set and revalidate every guardian
inequality before activation. Every still-enrolled factor or bootstrap bundle
must receive and verify the new generation or a complete authenticated
transition path; otherwise revoke it and visibly invalidate the old path. The
guarded vault never contains the active portable-identity signing key, current
room/call protocol state, room-administration authority, or repair/accounting
authority.

No threshold scheme can undo exposure when an attacker already copied an old
vault and compromised its old threshold.

No recovery witness, guardian protocol, vault, rotation ceremony, or native
secret-store integration exists in the current repository.

## Evidence labels

User-visible and API evidence must use precise labels:

- `declared`: supplied by an operator/user, not independently measured;
- `observed`: measured by a named observer under a stated freshness window;
- `verified under policy`: a reviewed verifier accepted the complete canonical
  record under named trust/fault assumptions;
- `locally durable`: synced by one local owner, without independent rollback
  resistance;
- `quorum final`: ordered by the declared committee under its fault model;
- `externally anchored`: the complete state tip is retained through an
  independent authenticated path; and
- `unknown`, `degraded`, `at risk`, or `unavailable`: evidence is missing,
  stale, contradictory, or below the policy threshold.

Do not use `physically independent proven`, `unique human`, `trustless`, generic
`capacity backed`, or generic `proof of bandwidth/compute` where the evidence
does not establish it.

## Resource units

Unlike dimensions are never summed without an explicit priced market contract.

- `STORE` uses actual physical provider byte-time by exact storage quality/SLO
  class, including encoded/replicated bytes and audit/repair headroom once.
- `BW` uses authenticated delivered bytes/bitrate-duration by lane, reachability,
  direction, latency/loss, and amplification policy.
- `COMPUTE` uses calibrated CPU/GPU/runtime compatibility dimensions plus
  RAM/VRAM, disk/IOPS, network, power, deadline, checkpoint, and validation
  requirements. A single fictional compute unit cannot hide an unconverted
  bottleneck.

Resource terms bind federation/domain, class, unit definition/version,
compatibility, SLO, time horizon, funding, provider, and proof policy.

## Strict personal storage reciprocity

Personal native durable storage is same-credential and nontransferable. For
each quality class, completed consumption plus new/active third-party provider
allocation cannot exceed vested independently assigned, audited, retrievable
provider byte-time after discounts, holdback, final slashes, and debt. A
terminal cancellation/refund can only release the unused part of its own prior
lock or debit; it is not new contribution entitlement.

The current `StorageMatchAccount` models evidence, reservations, terminal
outcomes, holdback, slashes, appeals, deficits, one-use IDs, and authenticated
time/authority fences. Mandatory hooks receive the complete canonical record.

The following never increase the match balance:

- storing one's own content or reserving sparse/compressible files;
- advertised/free disk, an acknowledgement, future offer, or heartbeat;
- account, key, IP, device, or claimed operator count;
- transferred/bearer federation value, sponsor allowance, tax/reward, or
  another resource class; and
- weaker storage offered in place of the requested stronger class.

Consumer cost uses the sum of actual provider bytes and retention plus audit/
repair headroom. Replication/erasure expansion is not applied twice. Separate
object, lease, metadata, IOPS, operation, mutation, and retained-record quotas
close tiny-object and zero-byte abuse.

A timeout starts probation. A conclusive conflict-checked failure can apply one
predeclared bounded slash to the exact evidence generation and start repair.
Appeal is authenticated and deadline bound. Falling below active requirements
blocks new affected-class durable admission/renewal and shows debt/grace; it
does not delete identity, membership, local data, unrelated value, or funded
retrieval/export. Clean drain is not a slash.

The crate is in memory and per-account. Production needs a durable global
evidence-use registry, exact whole-account coordinator, authenticated host/
operator policy, real proof traffic, repair funding, and externally anchored
compaction.

## Installation and provider capacity

`InstallationResourceLedger` is the one local physical root for cooperating
roles. It prevents overlap through typed half-open reservations, protected
headroom, delegated projections, checked arithmetic, authoritative startup/
restart reconciliation, and one-use IDs. No specialized storage, relay, or
compute role may create a second capacity counter.

Provider-specific ledgers add class/layout, probation, holdback, lease,
proof/retrieval, scratch/repair, and terminal state without exceeding the root.
Honest local accounting still does not prove that a malicious host reported its
real disk or did not pledge it elsewhere; unpredictable simultaneous full
retrieval and declared trust assumptions remain required.

Local journal checksums and complete snapshots are not independent rollback
resistance. Production accepts value or hard obligations only after an exact
externally authenticated latest tip/complete-state anchor.

## Capacity budgets and allocations

Legacy/domain-local resource tickets and future shielded federation spends both
need one-use admission before service. An accepted canonical ticket/nullifier
set or sponsor/probe debit creates one monotonic `CapacityBudget` with total
units `T`. Each provider/hop/retry receives a bounded child allocation before
work.

Provider-facing allocation capabilities use independently randomized handles
and do not expose a common parent/source value to sibling providers. Internal
records retain the hidden lineage so aggregate child maxima cannot exceed the
parent and closure/refund cannot be reused by late evidence.

For the legacy private BW model with issuance factor `0 < alpha < 1`, retain
cumulative charged/burned units `C`, refunds `R`, and provider issuance `E`:

```text
R <= T - C
E <= floor(alpha * C)
E + R <= T - (1 - alpha) * C
```

This legacy formula is retained as circular-cycle threat-model input. ADR 0003
supersedes it as the production market: one common fixed supply, requester
escrow, useful-service settlement, and deterministic tax. Neither model can
fund strict personal storage match.

## Work evidence

A work assignment binds one immutable manifest, independently final funding,
installation reservation, approved fixed runner, provider, scheduler,
beneficiary, verifier policy, and authenticated time/authority epoch. Only an
identical conflict-filtered application-specific quorum can accept output, and
accepted units cannot exceed provider evidence or funding.

The current work coordinator journals canonical commands and a permanent
prepared assignment intent but supplies no sandbox or actual verifier. Its
receipt is provisional. See [`COMPUTE.md`](COMPUTE.md).

The workload-safety moratorium blocks external anonymous jobs, requester code,
private AI work, and training/fine-tuning. A fixed synthetic test does not lift
it.

## Protected reserve and accessibility

Users who cannot contribute—especially new, mobile, low-resource, or disabled
users—retain protected control, identity/recovery, safety, revocation, leave,
migration, export/deletion, basic text, and bounded temporary mailbox service.
Communities may fund these through a declared reserve or sponsorship policy.

Protected reserve is not personal storage match and cannot silently create
arbitrary durable entitlement. The UI distinguishes reserve-backed essential
service, bearer/community metering, strict personal reciprocity, and local/
self-hosted/external storage choices.

## Federation override

The future optional federation uses one immutable mandatory-shielded supply,
service escrows, one-use purpose-bound nullifiers/receipts, deterministic tax-
funded validator/verifier/insurance/recycling shares, token-independent
permissioned validation, private quotes/bids, bonds, complete-state finality,
external anchors, wallet backup, and scoped disclosure.

The first profile queues a verified public-service reward when its pool is
empty. Ordinary shielded notes/nullifiers do not implement private forced
uniform reclamation because they do not expose/prove the complete current live
set. There is no transparent fallback. See
[`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md).

The clearing plane never receives messages, identities, rooms, storage object
coordinates, task plaintext, or content keys. A common token remains only a
best-effort bid asset, not physical capacity or fixed purchasing power.

## Impossibility and trust boundaries

The system cannot prove or guarantee:

- that keys and plaintext never coexist at an authorized endpoint;
- unique humans, unique machines/disks, physical location, operator
  independence, non-outsourcing, or future availability from ordinary keys,
  IPs, attestations, or sampled proofs;
- global erasure from recipients, hostile providers, exports, backups, or
  legally preserved copies;
- liquidity or compatible future service from a banked token;
- anonymity against global traffic analysis, colluding role operators, rare
  tasks/classes, timing/volume correlation, or endpoint compromise;
- rollback resistance from one local journal/checksum; or
- scarcity or correctness after a trusted issuer/quorum/anchor failure outside
  the declared fault model.

These boundaries are labels and UX requirements, not reasons to omit controls.

## Current integration gaps

Before production, the project still needs:

1. machine-readable custody, separation, recovery, resource, evidence,
   reservation, budget/allocation, compute, and federation schemas;
2. endpoint crypto, role-local identifiers, native secret stores, guarded
   recovery, and freshness-witness implementations;
3. durable cross-account/global evidence and cross-subsystem coordinators;
4. real storage/relay/compute services and independent verification;
5. mature permissioned finality and external complete-state anchors;
6. bounded anchor-proven state compaction without reopening replay;
7. malicious-role, stale-restore, exhaustion, Sybil/correlation, privacy, and
   physical non-overbooking simulations; and
8. independent cryptographic, protocol, sandbox, privacy, and operations review.

Both moratoria remain active. No current M0 receipt, note, recycling unit,
permit, checkpoint, or verifier hook authorizes money, a public market, external
jobs, or private AI work.
