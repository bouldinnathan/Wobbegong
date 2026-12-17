# ADR 0008: Bounded control-plane state and safe compaction

- Status: proposed
- Date: 2026-08-02
- Scope: all protocol, capacity, evidence, recovery, and optional clearing state
- Related: [master plan](../../MASTER_BUILD_PROMPT.md),
  [maintained capacity boundary](../COOPERATIVE_CAPACITY.md),
  [maintained custody boundary](../KEY_DATA_SEPARATION_AND_RECIPROCITY.md),
  [architecture](../ARCHITECTURE.md), and [threat model](../THREAT_MODEL.md)

This proposal changes no current implementation or policy authority. Until it
is accepted, the existing master plan and maintained specifications remain
authoritative, and this file cannot be cited as release or activation evidence.

## Context and problem

Small valid records can exhaust a service as effectively as malformed input.
Tickets, capabilities, reservations, challenges, evidence, retries, appeals,
nullifiers, proof requests, pending intents, rejection records, and replay
tombstones each consume memory, disk, CPU, network, quorum work, and recovery
time. Per-byte storage accounting alone does not bound those fixed costs.

Replay and one-use identifiers cannot simply expire from a database when their
interactive TTL ends. Forgetting an accepted claim, funding source, nullifier,
assignment, settlement, slash, appeal, or rejected competing transition can
reopen replay, double allocation, double payment, rollback, or an already
resolved dispute. Conversely, retaining every full record forever makes a valid
tiny-request flood an unbounded-state attack.

The current Rust crates deliberately choose the safe short-term failure mode:
they pin hard record/byte/work ceilings, preflight fresh growth, retain
tombstones, and freeze rather than evict. That is useful M0 evidence but not a
long-lived deployment strategy. A production design needs hierarchical quotas,
cheap admission, visible backpressure, and an externally authenticated epoch
rollover that preserves all safety-relevant non-reuse and recovery facts.

## Proposed decision

Require a signed, versioned `ControlPlaneQuotaPolicy` for every externally
influenced state machine, and use a deterministic, checkpointed epoch rollover
as the first production compaction profile. `ControlPlaneQuotaPolicy` and the
compaction artifacts below are planned schemas; none is currently published or
implemented as a production protocol.

### Quota dimensions and ownership

Every control plane must declare both compiled hard ceilings and deployment
limits no greater than those ceilings. Limits must cover, where applicable:

- encoded and decoded bytes per record, field, proof, signature, envelope,
  batch, response, and canonical transcript;
- collection lengths, denominations/minimum billable work, identifiers, index
  entries, allocations made while parsing, and worst-case state delta;
- cryptographic verifications, hashes, canonicalizations, hook calls, database
  operations, quorum messages, and recovery/replay work per request and window;
- pending, active, terminal, disputed, and tombstone records by capability,
  credential, effective operator/failure-domain bucket, recipient, room,
  resource role/class, domain/federation, and installation;
- outstanding bytes/work and concurrent connections, reservations, uploads,
  challenges, retries, appeals, repairs, jobs, bids, and transitions;
- queue depth, fair-share weight, retry/appeal/fanout multiplication, TTL,
  grace, evidence, settlement, replay, backup, and migration horizons;
- append-only journal bytes, checkpoint/snapshot bytes, compaction scratch,
  backup copies, and maximum restore time/work; and
- protected floors and separate ceilings for identity/recovery, safety/control,
  basic text, audio, critical repair, and optional bulk/market/compute work.

Limits are owned by the authority for that protocol scope and pinned into its
genesis/policy checkpoint. A remote peer cannot raise them. An update, restart,
community join, balance, or paid request cannot silently broaden them. Policy
changes use a descendant generation and cannot retroactively make an oversized
retained state valid.

Hierarchical quotas prevent identity splitting from multiplying an installation
or domain budget. After authentication, an effective operator or failure-domain
bucket receives at most its configured share regardless of key count. Before
authentication, tiny stateless/global and destination-local budgets bound work.
IP addresses may inform rate defense but are not identities: one changing IP
does not earn many quotas and one shared/CGN IP does not authorize collective
punishment.

### Cheap-first admission and atomic preflight

An implementation must order work so an attacker cannot force expensive proof
or durable-state work merely by fitting a packet-size limit:

1. Enforce transport framing, version, absolute encoded length, field/count
   ceilings, expiry, and stateless return-routability/retry cookies where the
   protocol permits them.
2. Detect a retained exact retry, known conflict, revocation, or terminal result
   before treating the request as fresh. Exact retained retries remain
   available at a fresh-growth limit and do not rerun rotated proof hooks.
3. Apply coarse unauthenticated rate/concurrency/work budgets, then authenticate
   the narrow capability or principal needed to select its scoped quotas.
4. Canonicalize once under bounded allocation and compute the request's complete
   worst-case primary-index, secondary-index, tombstone, pending-intent,
   response, journal-marker, proof/hook, and recovery delta.
5. Preflight and, where concurrency requires it, reserve that entire delta
   before expensive cryptography, external source consumption, state cloning,
   or mutation. Advisory preflight must be rechecked atomically at commit.
6. Commit the complete transition or no transition. Ambiguous external effects
   retain a bounded pending intent and its quota; they do not release space and
   retry a competing action.

Fresh valid records are rate-limited and fairly queued, not just malformed or
duplicate records. Batching and minimum billable work may reduce fixed cost but
cannot hide actual resource use or become a pay-to-bypass safety mechanism.
Backpressure sheds optional bulk, cache, audit, repair, and compute work according
to the declared lane policy before protected control/safety traffic is starved.

### Exhaustion states

Each component exposes at least `normal`, `backpressure`, `fresh growth frozen`,
and `recovery required` states with the limiting dimension and safe actions.
Crossing a warning threshold stops or derates new low-priority work before the
hard ceiling. At the hard ceiling:

- fresh state growth fails closed before expensive hooks or mutation;
- exact retained retries and read-only inspection remain available when their
  response fits a separately reserved recovery budget;
- already funded retrieval/export, identity/recovery, safety operations,
  appeals, clean drain, and required terminalization use pre-reserved capacity;
- no tombstone, pending intent, debt, live reservation, or contested evidence is
  deleted to make room; and
- the component freezes further work if it cannot safely record the terminal or
  recovery action.

Operators must reserve journal/checkpoint headroom for session markers,
terminal outcomes, appeals, recovery, and a compaction attempt. Reaching the
absolute filesystem limit before that reserve exists is an operational failure,
not permission to truncate state.

### Compaction eligibility

A record may leave the full live state only when a deterministic policy proves
that every affected obligation is terminal and every applicable lifetime has
ended. The horizon is the maximum of all relevant lease, capability, evidence,
retry, holdback, slash, appeal, repair, refund, settlement, output-delivery,
clock-skew, authority/key-rotation, backup/restore, migration, legal-preservation,
and replay-retention horizons.

Compaction must not remove or merge away:

- pending, prepared, indeterminate, disputed, appealed, frozen, or partially
  applied transitions;
- active leases/reservations, debt, liability, escrow, bond, refund, repair,
  recovery, or preservation state;
- a one-use identifier whose late replay could still be accepted anywhere;
- authority/policy transitions needed to authenticate current descendants;
- evidence needed for a live appeal, audit, restore, or externally required
  record; or
- a result whose exact retry contract cannot be reproduced from retained or
  durably retrievable compacted data.

TTL expiry ends ordinary use; it is not by itself proof that safety state is
compactable.

### Compaction checkpoint and non-reuse invariant

The first production profile is a quiesced, offline, versioned epoch rollover.
Online concurrent compaction is deferred. A canonical compaction package must
bind at least:

- component/protocol/schema version, deployment and scope, source epoch and
  inclusive sequence/generation range, previous checkpoint, and destination
  epoch genesis;
- the exact source policy and quota configuration;
- the complete surviving live state and every primary/secondary index needed to
  validate it;
- terminal outcome/result commitments sufficient to honor declared exact
  retries, or an authenticated durable locator for the canonical result;
- non-reuse commitments for every compacted replay key, capability claim,
  assignment/evidence ID, source ID, nullifier, authorization, reservation,
  settlement, slash, appeal, rejection, and conflicting transition;
- authenticated time/authority watermarks, roster and policy transitions,
  outstanding horizons, liabilities, debt, and compaction eligibility proof;
- source and destination roots, counts and logical bytes by category, plus the
  deterministic compaction algorithm/version; and
- quorum certificate and the required independent durable full-checkpoint
  anchor receipts for that scope.

An anchored accumulator may summarize permanent non-reuse state only after its
membership/nonmembership semantics, update rules, privacy leakage, witness
availability, and restore behavior are independently reviewed. A Bloom filter
or other false-negative-capable structure is forbidden. False positives that
can strand legitimate work also require an explicit bounded policy and cannot
silently replace exact semantics.

The destination epoch is accepted only as the unique authenticated descendant
of the source checkpoint. It fences old writers, retains enough information to
reject every compacted replay, and preserves exact supply, resource, debt,
liability, and outcome invariants. A source ID used across components cannot be
compacted independently while another component can still accept it. Such a
rollover requires one coordinator or an anchor-final cross-component transition;
separate local checkpoints do not create atomic composition.

Before old state is removed, operators must:

1. close fresh admission and resolve or explicitly retain every pending intent;
2. validate the entire source state and reproduce the compacted successor;
3. durably write and sync the destination package without overwriting the source;
4. obtain the required current quorum and independent anchor receipts;
5. restore the destination into a separate process and replay adversarial old,
   current, and conflicting identifiers;
6. atomically activate/fence the new epoch; and
7. retain the old journal read-only through the signed rollback/appeal/backup
   horizon before policy-authorized deletion.

If the latest valid anchor-final source cannot be established, compaction and
fresh admission freeze. A locally checksummed file, atomic rename, snapshot
sequence, or database transaction is not independent rollback resistance.

### Recovery and exact retries

Recovery validates genesis, policy, limits, codec, every retained successor,
the compaction chain, authority epochs, external anchors, and all live indexes
before reopening admission. Unknown versions, missing source epochs, conflicting
highest checkpoints, invalid accumulator witnesses, quota drift, or a state
that exceeds its pinned limits fail closed.

Compaction cannot weaken API idempotency. For every compacted operation, the
protocol must specify whether an exact retry returns the original canonical
result, a cryptographically bound terminal receipt, or a stable terminal status.
If clients require the original result, it remains in the compact package or an
authenticated availability-equivalent archive. A generic `not found` response
is not safe evidence that an operation never occurred.

## Privacy, abuse, and operational consequences

Quota scope itself can become a tracking identifier. Public and provider-facing
records therefore use narrow role-local handles and coarse policy buckets;
cross-role mappings remain in the minimum authorized encrypted coordinator
state. Metrics expose counts, utilization, rejection reason classes, queue age,
and compaction health without exporting content, wallet secrets, room/contact
graphs, exact private balances, object locators, or raw stable network identity.

Journals contain only canonical public transition material or opaque
commitments. Content keys, task plaintext, mint shares, wallet spend secrets,
and detailed endpoint-only manifests do not enter a general control journal.
Encrypted storage does not remove size, timing, volume, relationship, and
retention leakage; compaction reports must include that residual risk.

Operators need per-dimension headroom, growth rate, projected freeze time,
oldest unresolved horizon, pending/appeal backlog, checkpoint/anchor freshness,
restore duration, and last tested compaction displayed before limits become
critical. Limit changes and compaction are audited administrative actions with
dry-run output, explicit authority, rollback boundary, cancellation only before
activation, and an incident path. Automatic database deletion, silent quota
growth, or a hidden fresh genesis is prohibited.

## Current M0 evidence and missing production evidence

The current crates demonstrate pieces of the proposed discipline:

| Component | Current bounded-state evidence | Missing production boundary |
| --- | --- | --- |
| [`protocol`](../../crates/protocol/README.md) | Hard envelope/proof limits and global/effective-scope accepted/pending replay quotas; exact pending semantics | Replay state is in memory; durable reconstruction, connection/CPU/queue limits, and epoch rollover are external |
| [`resource-ledger`](../../crates/resource-ledger/README.md) | Hard label, record, reconciliation, and journal-byte limits; complete synced snapshots; exact retries survive the fresh-growth ceiling | The append-only store freezes at quota; its offline externally authenticated compactor is absent |
| [`storage-match`](../../crates/storage-match/README.md) | Per-account evidence/reservation/slash record limits plus proof, byte, interval, holdback, appeal, and time-jump bounds | It is in memory; global evidence-use/operator quotas, durable recovery, and anchored compaction are absent |
| [`relay-pool`](../../crates/relay-pool/README.md) | Bounded offers, measurements, reservations, proofs, replay state, time fences, and complete snapshot journal | Tombstones never evict and the hard-byte-quota rollover is not implemented |
| [`work-verification`](../../crates/work-verification/README.md) | Hard runner, assignment, tombstone, logical-byte and append-only journal limits; preflight before source consumption; retained exact retries | No externally authenticated compact checkpoint or rollover exists |
| [`federation-recycling`](../../crates/federation-recycling/README.md) | Retained record/byte/epoch caps and a bounded canonical local journal | No online compaction, consensus, private ownership, or external finality exists; it remains valueless M0 |
| [`federation-state-store`](../../crates/federation-state-store/README.md) | Bounded append-only intents, applied/rejected markers, classified ambiguity, and cheap command preflight | It does not authenticate state, provide rollback resistance, or coordinate compaction/finality |
| [`federation-economics`](../../crates/federation-economics/README.md) and [`federation-mint`](../../crates/federation-mint/README.md) | Aggregate retained record/byte/work limits and fail-closed exhaustion for legacy valueless fixtures | Safe permanent-non-reuse compaction, shielded target state, and anchor-final integration are absent |
| [`federation-clearing`](../../crates/federation-clearing/README.md) | Legacy fixture bounds checkpoint/envelope bytes and cryptographic work and models full-state checkpoint recovery | It is not the target shielded ledger or a deployed quorum/anchor service |
| [`capacity-bank`](../../crates/capacity-bank/README.md) | Bounded producer-source claim journal, outer intent ordering, and complete receipt revalidation | No general multi-subsystem decoder/coordinator or anchor-final compaction exists |

These components intentionally use different local state shapes. Their tests do
not establish one cross-component quota authority, global fair admission,
production process isolation, an anchor-final compactor, or bounded recovery at
deployment scale. The M0 hard ceilings are safety caps, not recommended product
defaults or scalability results.

Production still needs stable machine-readable quota/checkpoint/rollover schemas,
canonical vectors, a complete horizon registry, durable global replay and
evidence-use coordination, cross-component transaction/finality rules, reviewed
accumulator choices where used, independent anchor services, operational
backup/restore tooling, and measured flood, recovery, compaction, and privacy
evidence.

## Migration and compatibility

Current journal formats are development artifacts and do not receive an implied
stable production migration promise. A supported migration must identify its
source version, validate every source record under the old rules, derive one
canonical destination package, retain non-reuse and exact-retry semantics, and
pass the activation procedure above. Unknown or semantically incomplete legacy
formats remain read-only or fail closed; they are never reinterpreted as an
empty database.

The existing `WOBRES01` resource-ledger format, old work-intent marker variants,
and any future superseded format require explicit reviewed offline migration.
A migration does not make local receipts economically final, convert valueless
M0 balances into the target token, or authorize a production client/service.

## Rejected or deferred alternatives

- **Unbounded retention:** converts valid traffic into eventual disk and restore
  exhaustion; rejected.
- **TTL/LRU deletion or tombstone eviction:** reopens replay and one-use IDs;
  rejected.
- **Manual row deletion, journal truncation, or “start empty if missing”:** can
  erase obligations and manufacture a new history; rejected.
- **Local checksums, atomic rename, or a database transaction as finality:**
  useful for crash safety but unable to detect valid-prefix rollback; rejected
  as the compaction authority.
- **Rate limits only for invalid/replayed input:** millions of distinct valid
  tiny records still exhaust work/state; rejected.
- **Raw-IP quotas as identity or punishment:** Sybil-weak and unsafe for shared
  networks; rejected.
- **Balances or payment buying unlimited control-plane work:** enables wealthy
  denial of service and couples protected communication to the market; rejected.
- **Compacting pending, disputed, indebted, or partially terminal state:** cannot
  preserve safety; rejected.
- **Bloom-filter-only permanent replay state:** false negatives are unsafe and
  false positives can strand legitimate operations; rejected.
- **Concurrent online compaction in the first production profile:** deferred
  until the offline rollover, crash, restore, and anchor model is independently
  validated.

## Acceptance gates

This proposal may become accepted only after:

1. a stable `ControlPlaneQuotaPolicy` and versioned compaction/checkpoint/epoch
   schema define every count, byte, work, queue, horizon, authority, and
   compatibility field with canonical encodings and negative vectors;
2. each current state machine can calculate its complete worst-case state/work
   delta before expensive hooks or mutation, preserves exact retries at limits,
   and reserves terminal/recovery headroom;
3. deterministic flood tests exercise maximum-size and just-under-limit valid
   records, Sybil scopes, retries, appeals, proof work, queue fairness,
   amplification, and protected-lane isolation;
4. compaction property tests prove that no live obligation disappears and every
   compacted identifier remains rejected across replay, crash, stale restore,
   key/policy rotation, backup restoration, and competing epoch activation;
5. crash tests at every write, sync, anchor, restore, and activation boundary
   yield either the old epoch or its unique authenticated descendant, never an
   empty, mixed, or doubly live state;
6. cross-component tests preserve one-use evidence, resource reservations,
   receipt projections, liabilities, nullifiers, settlements, refunds, slashes,
   and exact retries through one coordinated rollover;
7. quorum/anchor tests cover Byzantine withholding/equivocation, unavailable
   members, direct-parent recovery, latest-state uncertainty, and total
   continuity loss with fail-closed behavior;
8. 1k/10k/100k-node workload measurements publish control-state growth,
   admission/fairness, checkpoint size, compaction time/scratch, restore time,
   steady-state disk, and protected-lane performance under declared hardware;
9. privacy review covers quota linkability, accumulator/checkpoint leakage,
   logs/metrics, operator access, retention, and deletion/preservation duties;
   and
10. independent protocol, storage, database, cryptographic, abuse, and operations
    review is complete with remediation and a tested disaster-recovery runbook.

Passing one crate's limit tests or producing a local compact file is not
acceptance evidence for cross-component or production finality.

## Moratoria

Both independent moratoria remain active.

- The **crypto-economic moratorium** prohibits using compacted M0 state as a
  live token, wallet, validator network, reward, auction, slashing contract,
  bridge, cash path, or valuable/public market. No local rollover may import M0
  balances into the future shielded supply or bypass its finality gates.
- The **workload-safety moratorium** prohibits external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning. Additional quota or journal capacity does not authorize a broader
  workload runner.

Accepting or implementing this ADR would lift neither gate. Lifting one gate
would not lift the other, and protected communication must remain independent
of every optional capacity/economic control plane.

## Open questions

- Which scopes need one coordinated epoch and which can compact independently
  without leaving a cross-component replay path?
- Which authority and external anchor profile is sufficient for personal local
  matching, a community service, and the optional capacity federation?
- Which exact-retry results must remain fully retrievable, and which APIs may
  return a compact terminal receipt without breaking compatibility?
- Which exact accumulator or authenticated set can preserve permanent non-reuse
  with acceptable privacy, proof size, update cost, wallet/client state, and
  recovery availability?
- How are maximum horizons calculated when legal preservation, offline clients,
  backups, appeals, and key rotation overlap?
- What recovery/terminal headroom is sufficient to avoid a hard-cap deadlock,
  and how is it protected from ordinary callers?
- Can an online compactor later preserve the same crash and finality invariants
  without a global stop-the-world window?
- Which metrics and rejection reasons are useful operationally without exposing
  stable principals, private activity, or market positions?
