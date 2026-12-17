# ADR 0005: Storage reciprocity and slash state machine

- Status: proposed
- Date: 2026-08-02
- Decision authority: repository owner under the interim
  [`GOVERNANCE.md`](../../GOVERNANCE.md); acceptance is pending the evidence
  below
- Scope: nontransferable personal native durable-storage entitlement, not the
  optional capacity-federation token

## Context

Personal cooperative storage needs a rule a user can understand and providers
cannot cheaply inflate: receiving one unit of third-party durable provider
storage first requires supplying one compatible unit of independently verified
provider storage. Logical file size, an offer, an acknowledgement, a new
identity, or a transferable balance does not demonstrate that useful storage
was delivered.

The complete target is specified in the
[`MASTER_BUILD_PROMPT.md`](../../MASTER_BUILD_PROMPT.md), the maintained
[`COOPERATIVE_CAPACITY.md`](../COOPERATIVE_CAPACITY.md), and
[`KEY_DATA_SEPARATION_AND_RECIPROCITY.md`](../KEY_DATA_SEPARATION_AND_RECIPROCITY.md).
The [`THREAT_MODEL.md`](../THREAT_MODEL.md) identifies self-credit, replay,
weak-class substitution, punitive slashing, Sybil aliases, overbooking, false
durability, and rollback as distinct threats.

The current `wobbegong-storage-match` crate is narrower M0 evidence. Its
in-memory `StorageMatchAccount`:

- starts at zero and accounts in checked provider byte-milliseconds;
- requires an independently assigned, passed-audit evidence record through a
  mandatory injected verifier;
- rejects self-owned work and re-use of an assignment, object/lease, evidence,
  reservation, or slash identifier within one account;
- applies quality discounts and a time/authority-epoch-bound holdback;
- atomically locks, settles, or cancels an exact third-party reservation;
- tracks vested, locked, consumed, and slashed units by class;
- permits one evidence-bound bounded slash and one terminal appeal outcome;
- exposes a deficit when obligations exceed remaining entitlement; and
- enforces proof, record-count, byte, duration, time-step, holdback, and appeal
  limits before committing a transition.

Those tests do not perform storage, authenticate a real authority, persist an
account, coordinate evidence across accounts, prove a unique disk/operator, or
repair an object. The crate currently also lets a stronger enum class fund a
weaker request. That is experimental M0 behavior and conflicts with the target
initial exact-class profile; it is not accepted here as production policy.

## Proposed decision

### Account and unit

Use one resource-domain-scoped `StorageMatchAccount` for the user's authorized
paired devices and delegated hosts. Every earn, reserve, settle, slash, appeal,
and recovery transition proves possession of that scoped credential. This
deliberately links those transitions within the resource domain. It proves
credential control, not unique humanity, a unique device, physical disk
ownership, or operator independence.

For every storage service class `c`, use the same versioned `STORE_unit` on
both sides: actual encoded provider bytes multiplied by an authenticated
completed interval. Consumer cost is the sum of provider allocations after
padding, packing, replication or erasure expansion. Audit and repair headroom
is shown and reserved separately and charged exactly once. Logical bytes never
substitute for the provider footprint.

The accounting invariant is:

```text
effective_entitlement[c]
  = vested_verified_contribution[c]
  - finalized_slashes[c]
  - slash_debt[c]

obligations[c]
  = consumed_provider_byte_time[c]
  + active_reserved_provider_byte_time[c]

obligations[c] <= max(0, effective_entitlement[c])
```

All arithmetic is checked, reservations are atomic, and an exact retry returns
the retained result. A changed reuse conflicts. A cancellation/refund only
releases a previously locked reservation; it never adds to lifetime verified
contribution. An implementation that journals debits and terminal refunds must
prove the same conservation equation and bind each refund to one prior debit.
Production state must retain the one-use evidence and transition lineage
through a reviewed externally anchored compaction mechanism; deleting
tombstones is not a refund.

### Earning and class compatibility

Only provider byte-time that meets all of these conditions vests:

1. another authorized consumer/controller independently assigned opaque bytes;
2. the provider made a durable physical reservation before acknowledging work;
3. the complete interval elapsed under authenticated monotonic policy time;
4. the declared possession, timed-retrieval, correctness, availability, and
   reconstruction checks passed under fresh evidence;
5. the quality discount and provider holdback matured; and
6. one global evidence-use lineage records the interval exactly once.

Advertisements, free/empty/sparse space, self-storage, the contributor's own
post, excess duplicates, acknowledgements, caches, repair, bandwidth, compute,
future promises, account count, sponsor grants, bearer tickets, and federation
tokens vest zero personal match. Capped validation slabs may be considered only
under a separately funded, independently assigned, identically audited
bootstrap policy and never from self-created demand.

The initial production profile is exact-class: cold, standard durable, and
always-on mailbox balances conserve independently. Cold cannot fund durable or
mailbox storage, and no aggregate display may hide a class deficit. A future
ADR may define a signed conservative partial order allowing stronger service to
fund an explicitly weaker class. Until that ADR, production rejects every
cross-class reservation, including the stronger-to-weaker path modeled today.

Byte-time does not buy unbounded fixed work. Each class also declares minimum
billable allocation, maximum object/lease/metadata counts, IOPS and mutation
limits, audit frequency, ingress/egress/CPU budgets, retained-state limits, and
cancellation/expiry work. Small objects may be packed only when the privacy and
deletion policy permits it.

### Reservation, failure, and slash transitions

Before upload, extension, repair expansion, or renewal, atomically reserve the
complete bounded provider footprint from already vested exact-class
entitlement. Admission also requires physical provider reservations, placement
diversity, fresh durability evidence, repair reserve, and fixed-operation
quota. A match balance alone never proves that capacity is presently
available.

Every lease precommits its evidence intervals, primary deadline, independently
routed retry and grace rules, repair trigger, appeal window, maximum
attributable repair charge, per-lease and aggregate slash caps, and clean-drain
conditions.

The failure sequence is:

1. A missed or ambiguous primary observation freezes only the disputed
   provisional interval and places the provider/evidence in probation.
2. Independently routed retries follow one canonical transcript. Safety repair
   may start immediately if durability health requires it, without treating
   ambiguity as guilt.
3. A valid in-grace proof restores the disputed interval according to policy.
4. Only conclusive, conflict-filtered evidence of missed retrieval,
   corruption, invalid/replayed evidence, equivocation, or premature deletion
   authorizes one idempotent slash lineage for that exact evidence generation.
5. The failed interval earns zero; one bounded holdback/available reduction or
   capped same-class debt is applied; the provider is quarantined; and repair
   starts or continues.
6. A timely authenticated appeal produces exactly one terminal outcome. A
   reversal restores only the units removed by that exact slash.

A clean completed drain is not failure. Honest verified earlier intervals are
not retroactively relabeled absent evidence of fraud in those exact intervals.
Any separately defined performance deduction is precommitted, attributable,
and capped; it cannot become a second slash for the same event.

Slashing is accounting-only. It grants no content deletion, identity,
membership, moderation, key, governance, cross-resource, or accuser-payment
authority. An auditor or accuser receives no direct slash bounty.

### Deficit and recovery

A slash may make affected-class obligations exceed entitlement. The resulting
`reciprocity deficit`:

- blocks new native durable creates, expansions, and renewals in that class;
- does not invalidate already funded leases or delete remote or local data;
- preserves protected identity, recovery, safety, basic communication,
  retrieval, export, and unrelated resource accounts;
- displays the exact evidence, class, match, locked units, slash/debt, grace,
  repair state, and available choices; and
- is cured by new valid same-credential contribution, user-selected
  nonrenewal/deletion, or migration to self-funded/external storage.

After the disclosed grace, ordinary authorized lease nonrenewal and expiry may
return the account to 1:1. A slash does not issue a punitive tombstone or make
an unverifiable physical-erasure promise.

## Invariants

An accepted implementation must preserve all of the following:

- personal match is same-credential, class-specific, nontransferable, and
  absent from the federation ledger;
- one physical assignment/interval can vest at most once across every account,
  device, domain path, and earning namespace in scope;
- one provider allocation is funded once and replication/erasure plus
  audit/repair overhead is neither hidden nor charged twice;
- no obligation is acknowledged before reciprocal and physical reservations
  are durable;
- a terminal reservation, slash, or appeal has exactly one descendant outcome;
- ambiguity freezes value but cannot alone produce punitive finality;
- a slash never exceeds the exact failed evidence, precommitted caps, or
  remaining attributable exposure;
- clean drain is penalty-free, while incomplete accepted obligations follow
  only their disclosed lease policy; and
- a deficit affects new storage admission, not identity, messaging, export,
  unrelated balances, or already funded retrieval.

## Rejected or deferred alternatives

- **Logical-byte matching:** rejected because encoding, replication, headroom,
  and fixed work would be hidden.
- **Offers, self-storage, acknowledgements, or identity count as earnings:**
  rejected because they are cheap to fabricate and do not deliver useful
  third-party service.
- **Transferable tokens or sponsor grants fund personal match:** rejected;
  they do not prove same-credential contribution and belong to separate
  best-effort or protected-reserve policies.
- **Aggregate or multiplier-based class conversion:** rejected for the initial
  profile. Stronger-to-weaker conversion is deferred to a separately reviewed
  compatibility ADR; upward and incomparable conversion remain prohibited.
- **Immediate slash on timeout or one accuser's claim:** rejected because path,
  auditor, and correlated outages are ambiguous.
- **Unlimited fines, deletion, identity punishment, or accuser bounties:**
  rejected as disproportionate, abuse-prone, and outside storage accounting.
- **Forgetting old identifiers to stay small:** rejected until a reviewed
  checkpoint/accumulator preserves replay, debt, reservation, and appeal
  safety.

## Abuse, privacy, and operational consequences

The scoped credential and exact evidence lineage reduce replay but create
intentional within-domain linkability. Accounting records and service-facing
projections must use opaque role-local handles and must not contain room names,
contacts, filenames, plaintext hashes, portable identity identifiers, or a
wire-visible value shared with recovery guardians. Dashboards remain local or
explicitly scoped.

Sybil identities, rented prefixes, outsourcing, and dishonest operator claims
remain possible. Global evidence-use coordination and conservative observed
operator/failure-domain buckets limit exposure; they do not prove a unique
person, disk, machine, operator, or building. Privacy modes may reduce the
available diversity evidence and must display that limitation rather than
silently weakening the rule.

Operators must publish class terms, quotas, verifier/authority assumptions,
appeal contacts, repair funding, grace behavior, data retention, and exact
degraded states. The UI shows logical and provider costs before upload and
keeps `local`, `replicating`, `durability not established`, `durable under
profile`, `repairing`, `at risk`, and `expired` distinct from match balance and
message delivery.

## Migration and compatibility

Current Rust structs, enum ordering, and canonical helper bytes are unstable
M0 interfaces, not a published wire or durable-storage schema. Synthetic test
records never migrate into real entitlement. A future production migration
must publish versioned `StorageServiceClass`, evidence, account, reservation,
slash, appeal, deficit, and checkpoint schemas with canonical vectors and
rollback behavior.

Before this proposal can be accepted for implementation, the current
stronger-to-weaker `StorageClass` funding path must either be changed to exact
class for the initial profile or fenced behind a later accepted compatibility
profile. Existing local development state may be reset; any claimed real
contribution must be reverified under the accepted global evidence and storage
profile rather than inferred from M0 counters.

Policy changes cannot reinterpret an already accepted lease, evidence
generation, slash cap, or appeal window. Breaking unit, class, or authority
semantics require a new version and explicit migration; unsupported versions
fail closed without deleting user data.

## Evidence required before acceptance and implementation

Acceptance requires, at minimum:

1. versioned schemas and positive, negative, boundary, replay, canonical-byte,
   and cross-version vectors for every transition and retained state;
2. a durable whole-account coordinator, global evidence-use journal,
   authenticated time/authority policy, exact-tip recovery, and crash tests at
   every reserve/settle/slash/appeal boundary;
3. real encrypted packing, erasure/replication, provider reservation, placement,
   unpredictable audit, timed retrieval, reconstruction, repair, and expiry
   evidence under named `(k,n)` and failure assumptions;
4. a 1 GiB-day fixture proving that eligible contribution admits at most 1
   GiB-day of actual exact-class provider allocation, with overhead displayed
   and charged exactly once;
5. rejection fixtures for offers, empty/sparse/compressible allocation,
   self-storage, duplicates, acknowledgements, bearer value, sponsorship,
   bandwidth, repair, compute, replay, and 100,000 credential/device aliases;
6. races across create, renew, reserve, settle, cancel, retry, timeout, repair,
   slash, appeal, deficit, migration, drain, crash, restore, and compaction,
   demonstrating one canonical descendant and no punitive deletion;
7. tiny-object, upload/delete churn, proof-size, distinct-valid-record, and
   retained-state exhaustion tests that preserve protected control/safety work;
8. conflict, collusion, outsourcing, false-audit, correlated-outage, Sybil, and
   operator-bucket tests with measured false-accept and false-punishment bounds;
9. moderated accessible UX tests for cost, shortfall, probation, evidence,
   appeal, grace, retrieval/export, migration, and destructive choices; and
10. independent protocol, storage-security, privacy, and implementation review
    with remediation.

Passing the current M0 unit tests is supporting state-machine evidence only; it
does not satisfy these gates.

## Moratoria

This proposal does not lift either active moratorium. Under the
crypto-economic moratorium, personal match remains nontransferable and no live
token, reward, market, validator payment, economic slashing contract, bridge,
or cash path may be activated. Valueless local accounting and deterministic
fixtures are allowed; any externally valuable punishment or settlement needs
its own later gate-lifting ADR and independent review.

The workload-safety moratorium independently forbids external anonymous jobs,
requester-supplied or arbitrary code, private AI work, and training or
fine-tuning. Storage audit and repair implementations must be fixed,
resource-bounded service operations and cannot become a route around that
restriction.

## Unresolved questions

- What exact class definitions, minimum allocation, headroom, lease duration,
  and fixed-operation quotas pass measured workloads?
- Which authority/quorum and durable global evidence-use construction supplies
  acceptable safety, liveness, privacy, and recovery?
- Which challenge randomness, monotonic epoch, retry, and auditor-conflict
  design passes independent review?
- How are provider-byte repair headroom and terminal refunds charged once
  across packing and multiple placement generations?
- Should any stronger-to-weaker compatibility profile ever be enabled, and how
  would destination reserve and one-use conversion be proven?
- What externally anchored compaction preserves replay rejection, live debt,
  reservations, disputes, and offline-device recovery?
- Which protected reserve may assist users who cannot contribute without being
  mislabeled as personal durable match?
