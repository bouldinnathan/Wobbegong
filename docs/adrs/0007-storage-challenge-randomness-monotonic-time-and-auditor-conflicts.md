# ADR 0007: Storage-challenge randomness, monotonic time, and auditor conflicts

- Status: proposed
- Date: 2026-08-02
- Scope: future cooperative-storage evidence, vesting, slashing, and repair
- Related: [master plan](../../MASTER_BUILD_PROMPT.md),
  [maintained capacity boundary](../COOPERATIVE_CAPACITY.md),
  [maintained custody boundary](../KEY_DATA_SEPARATION_AND_RECIPROCITY.md), and
  [threat model](../THREAT_MODEL.md)

This proposal changes no current implementation or policy authority. Until it
is accepted, the existing master plan and maintained specifications remain
authoritative, and this file cannot be cited as release or activation evidence.

## Context and problem

Personal durable-storage match is intended to vest only after a provider stores
controller-assigned opaque bytes for another placement context and passes the
declared evidence policy. An acknowledgement, advertised space, a provider
timestamp, or one favorable sample cannot establish elapsed service,
retrievability, independent operation, or future availability.

The evidence path is adversarial on both sides. A provider may precompute easy
answers, grind commitments, replay an old round, selectively answer favorable
routes, fetch oversold data just in time, withhold a final randomness share, or
roll its clock or restored state backward. A controller, auditor, reporter, or
repair selector may choose easy or impossible challenges, suppress a favorable
response, collude with the provider, manufacture a timeout, or profit by
steering a slash or replacement assignment. A broad partition, clock dispute,
or correlated route outage may look like provider failure without proving it.

The design therefore needs one canonical, non-rerollable evidence lineage that
binds commitment-before-randomness, conservative elapsed time, every retry and
abort, conflict-filtered independent review, and one appealable terminal
decision. This ADR concerns storage-service challenge randomness. It is not the
uniform credit-reclamation lottery retained as an M0 oracle by
[ADR 0002](0002-uniform-random-credit-recycling.md).

## Proposed decision

Adopt the rules below for any future production storage evidence profile.
Names such as `ChallengeEpoch`, `AuditChallengeTranscript`, `StorageEvidence`,
and `StorageSlashRecord` identify planned protocol artifacts; no corresponding
stable machine-readable schema or production service exists today.

### Policy and authority

A signed, versioned resource policy must pin at least:

- resource domain, storage class, unit definition, lease and assignment scope;
- provider-capacity reservation and ciphertext commitment requirements;
- challenge-construction suite and domain separator;
- randomness-contributor selection, commitment and reveal deadlines, threshold,
  withholding rule, and one deterministic abort/fallback rule;
- challenge count, sampled ranges, retrieval size, route classes, primary and
  retry deadlines, maximum skew, and the published false-pass model;
- time-authority roster and epoch-transition rules;
- auditor and accounting rosters, effective operator/failure-domain buckets,
  quorum/fault assumptions, and role-conflict exclusions;
- inconclusive/failure classification, probation, holdback, repair, slash cap,
  appeal deadline, and transcript-retention horizon; and
- per-round record, proof, cryptographic-work, retry, route, and queue limits.

Randomness contributors, auditors, and accounting authorities are separate
roles even if one deployment deliberately assigns several roles to an operator.
Such overlap is counted as correlated, not as additional independent weight.
An auditor can report evidence, but only the current conflict-filtered
accounting authority may finalize vesting, a slash, or an appeal under the
signed policy. One host, controller, auditor, or operator cannot do so alone in
a profile that claims independent verification.

Every authority epoch descends from a finalized outgoing-epoch checkpoint and
fences the old roster. Mixed-epoch signatures, skipped epochs, stale policy,
and a challenge or decision whose full lifetime exceeds its authority horizon
fail closed. A single-operator development profile must be labeled as such and
must not receive the normal independent-audit assurance label.

### Commitment before randomness

Before an unpredictable seed exists, the provider and controller must finalize
one canonical assignment commitment covering:

- policy, authority, lease, assignment, provider, shard and object-version
  generations through role-local identifiers;
- exact assigned physical provider bytes, ciphertext/range commitment, storage
  class, interval, retrieval SLO, and provider-ledger reservation generation;
- evidence sequence, challenge epoch and maximum attempts;
- funding or personal-match namespace and its one-use allocation commitment;
  and
- transcript, proof, response, and terminal-decision size/work ceilings.

The commitment must be durably ordered before seed generation. Changing any
bound field creates a different assignment or fails as a conflicting retry; it
cannot obtain another draw for the same promised service interval.

### Challenge randomness

The challenge seed must come from a reviewed, domain-separated construction
with at least one unpredictable source outside provider control. Eligible
constructions include a reviewed threshold beacon/VRF protocol or a reviewed
multi-party construction combining independently selected auditor contributions.
A naive provider nonce, requester-selected seed, block hash, single-auditor
nonce, or XOR commit/reveal protocol without a proved withholding rule is not
sufficient.

The transcript must bind the protocol version, policy hash, domain and storage
class, lease/assignment/provider commitments, authority and challenge epochs,
round and attempt numbers, finalized contributor set and commitments, seed
provenance, candidate range, sampling algorithm, deadlines, routes, beneficiary
namespace, and previous transcript/checkpoint. The policy must define exactly
one response to missing or malformed contributions. Its reviewed fallback must
commit every accepted contribution and must not let a participant choose among
reveal, abort, retry, or competing transcripts after learning which result is
easier.

Seed-to-range mapping must be canonical and free of avoidable modulo bias, for
example through rejection sampling. Challenges are sampled without an
operator-selected substitution. Every primary attempt, independently routed
retry, response, timeout, abort, and late result is appended to the same
transcript. An exact retry returns or continues the retained lineage; it never
requests fresh randomness. If the system cannot establish one unbiased lineage,
the affected interval earns nothing and remains inconclusive rather than being
redrawn or treated as conclusive provider fault.

Sampled possession remains probabilistic. The policy must publish the assumed
missing fraction, sample count, randomness assumptions, and false-pass bound.
It must also schedule bounded full timed retrieval and threshold-reconstruction
tests; a Merkle sample never substitutes for current end-to-end retrievability
or proves unique physical storage, non-outsourcing, deletion, or future uptime.

### Conservative elapsed time

Credited provider byte-time must be derived from completed, nonoverlapping,
end-exclusive intervals supported by authenticated observations. A provider's
wall clock is never an authority. A production calculation must conservatively
intersect:

- the finalized lease and evidence interval;
- checkpointed accounting/time-authority epoch boundaries;
- independently authenticated start and end observations; and
- locally monotonic elapsed measurements whose boot/session identity and
  persistence boundary are explicit.

Raw monotonic counters from different machines or boot sessions are not
directly comparable. A reboot, suspend, authority rotation, or restore must
resume through a signed checkpoint that binds the prior watermark and the new
observation domain. The state transition retains a component-wise
nondecreasing authority epoch and checkpoint sequence, plus the policy-bounded
time evidence used for the interval. Rollback, a skipped authority epoch,
excessive forward movement, contradictory observers, or unresolved skew freezes
fresh vesting for the interval. It cannot increase credited duration and is not,
by itself, slash evidence.

No interval may be counted twice across retries, policy rotation, account
restore, holdback, or evidence namespaces. The accounting authority must accept
at most one canonical successor for each assignment/evidence generation and
one-use evidence commitment.

### Auditor and beneficiary conflict filtering

The policy must derive an effective conflict set before counting an audit,
failure decision, appeal, or repair assignment. At minimum it includes the
provider, consumer/requester, assignment and placement controller, reporter or
accuser, decisive auditor, accounting signer, repair selector, candidate
replacement provider, and any party sharing an observed operator,
administrative/control, device-root, or declared failure-domain bucket with one
of those roles.

Conflicted signatures may be retained as evidence but contribute no independent
quorum weight. After filtering, a normal quorum profile must still satisfy its
declared safety and liveness inequalities, including `q > f_b`,
`2q > m + f_b`, and `q <= m - f_b - f_u` for the effective roster. If it does
not, the outcome is inconclusive and enters bounded probation/escalation; the
software may not silently lower the threshold or count additional keys from the
same operator.

No accuser, reporter, decisive auditor, controller, or repair selector receives
a direct slash bounty or personal storage match derived from the target's
loss. Slashed match is an accounting reduction and may fund only a neutral,
policy-capped repair reserve whose allocation excludes those conflicted parties.
Ordinary independently priced audit or repair work may be paid from its
pre-authorized budget, never as a percentage of the punishment it recommends.

Auditor and reporter identity should be hidden from the provider where feasible,
but the accounting authority must receive authenticated conflict-bucket evidence.
An IP address alone neither establishes independence nor authorizes collective
punishment.

### Outcomes, repair, and appeal

Evidence resolves to one of three classes:

- `accepted`: the complete transcript and retrieval policy pass, so only the
  completed interval may mature through its holdback;
- `conclusive failure`: authenticated corruption, invalid/replayed evidence,
  equivocation, or a failure established by the complete conflict-filtered
  policy may authorize one bounded idempotent slash generation; or
- `inconclusive`: timeout, correlated network failure, randomness/time failure,
  or an insufficient effective quorum freezes vesting and may trigger
  precautionary repair without punitive fault attribution.

One timeout is never a slash. Clean drain is not a slash. A conclusive decision
must bind the exact failed interval, evidence generation, maximum deduction,
repair charge, policy and authority epoch. Duplicate reports, retries, crashes,
and restores produce the same result rather than another deduction. An appeal
keeps contested value unavailable, follows a bounded current-policy deadline,
and cannot make the same units simultaneously spendable. Repair may begin from
safety headroom before adjudication, but it grants no content key, deletion,
identity, room, or cross-resource authority.

## Privacy, abuse, and operational consequences

Challenge and audit records use assignment-local random handles and the minimum
range, timing, route, class, and proof fields needed for verification. They must
not contain room names, filenames, contacts, portable identity keys, plaintext
hashes, content keys, or public cross-room object identifiers. Detailed
transcripts remain linkable within their accounting scope and expose service
timing, size, route, provider/auditor relationships, and failures; documentation
and UI must say so.

The system must bound valid as well as invalid challenges. Per-provider,
per-auditor, per-domain, per-lease, and installation-wide counts, bytes,
cryptographic work, concurrent retrieval, retries, and retained transcripts are
charged before expensive work. Audit traffic consumes the same installation
disk, IOPS, ingress, egress, CPU, and protected repair/communication budgets as
other roles. A challenge flood cannot starve control, basic text, audio,
retrieval/export, or critical repair.

Operators need visible challenge-epoch health, randomness contribution and
withholding status, clock/skew alarms, effective auditor diversity, transcript
and appeal backlog, false-pass parameters, retrieval latency, repair triggers,
and nearing-limit warnings. Pause and drain preserve already accepted evidence
and appeal obligations; they do not fabricate success or erase a one-use ID.

## Current M0 evidence and missing production evidence

The current repository supplies useful patterns, not this protocol:

- [`wobbegong-storage-match`](../../crates/storage-match/README.md) has mandatory
  canonical evidence/time hooks, a nondecreasing Unix-time/authority-epoch
  watermark, checked byte-time, holdback, bounded slash/appeal transitions,
  one-use records, and hard evidence/time/record limits. It is in-memory,
  accepts a caller-supplied audit result after hook verification, and has no
  challenge scheduler, beacon, auditor network, retrieval implementation,
  global evidence-use registry, or durable whole-account coordinator.
- [`wobbegong-resource-ledger`](../../crates/resource-ledger/README.md) provides
  a crash-safe local reservation root and authenticated-tip recovery hook. It
  does not prove storage honesty, unique hardware, or external challenge
  authority.
- [`wobbegong-relay-pool`](../../crates/relay-pool/README.md) and
  [`wobbegong-work-verification`](../../crates/work-verification/README.md)
  exercise bounded authenticated time/authority epochs and conflict-filtered
  state transitions. They do not authenticate storage time or storage audits.
- [`wobbegong-federation-recycling`](../../crates/federation-recycling/README.md)
  requires a hook to authenticate caller-supplied beacon words for a different,
  valueless M0 selection oracle. It neither operates an unbiased beacon nor
  supplies storage-challenge randomness.

Production still lacks stable schemas and canonical vectors for the planned
policy, assignment, challenge epoch, transcript, evidence, slash, appeal, and
time-checkpoint artifacts; reviewed randomness and signature suites; a durable
global assignment/evidence journal; independent auditor selection and conflict
credentials; real network retrieval/reconstruction; quorum/finality and
rollback-resistant checkpoints; and measured false-pass, latency, availability,
privacy, and correlated-failure results.

## Migration and compatibility

There is no production challenge history to migrate. Existing M0 evidence and
time records remain synthetic/local fixtures and must not be imported as
production vested service or conclusive fault.

A future implementation must version the complete challenge construction and
canonical transcript. Policy or suite changes apply only through an authorized
new epoch. Active assignments either finish under their original bounded policy
and horizon or move through an explicit migration that preserves the original
commitment, attempts, holdback, appeal, and one-use lineage. Unknown versions,
missing prior checkpoints, mixed authority epochs, or an unprovable migration
freeze earning rather than falling back to a weaker challenge.

## Rejected or deferred alternatives

- **Provider or controller wall time:** manipulable and insufficient for elapsed
  service; rejected.
- **Provider-selected, requester-selected, block-hash, or single-auditor seeds:**
  grindable, predictable, or censorable; rejected for normal assurance.
- **Naive commit/reveal with optional reveals:** the last revealer can choose
  among outcomes; rejected unless a reviewed construction proves its fallback
  and bias bound.
- **Fresh randomness on retry:** enables selective rerolls; rejected.
- **One timeout or one auditor as conclusive failure:** confuses outage with
  fault; rejected.
- **Slash bounties or replacement work steered by the accuser:** creates a
  profitable false-accusation incentive; rejected.
- **Keys, accounts, or IP prefixes as proof of independent auditors:** Sybil- and
  CGN-unsafe; rejected.
- **A sampled Merkle proof as proof of durable, unique, or exclusive storage:**
  materially overclaims its evidence; rejected.
- **A new home-grown beacon or proof-of-retrievability construction:** deferred
  pending selection of reviewed primitives and independent review.

## Acceptance gates

This proposal may become accepted only after all of the following exist:

1. stable bounded schemas, canonical encodings, positive/negative/cross-version
   vectors, and an authority/migration specification for every artifact above;
2. a reviewed randomness construction with quantified unpredictability, bias,
   withholding, abort, contributor-capture, and availability assumptions;
3. a conservative authenticated elapsed-time design tested across clock jumps,
   suspend, reboot, restore, authority rotation, skew, and partitions;
4. property and crash tests proving one assignment/evidence generation produces
   one challenge lineage, one credited interval, and at most one slash/appeal
   outcome across retries, races, and restoration;
5. adversarial tests for commitment grinding, selective reveal/withholding,
   seed/range bias, old-epoch replay, route selection, outsourced/oversold data,
   overlapping retrieval, corrupt evidence, and transcript truncation;
6. auditor-conflict and Sybil simulations showing effective-roster quorum
   safety/liveness, no slash-derived beneficiary, neutral repair selection, and
   inconclusive handling under correlated outages;
7. measured sampled-proof false-pass bounds plus timed full retrieval and
   threshold-reconstruction performance for every claimed storage class;
8. durable global evidence-use, checkpoint, compaction, and restore behavior
   passing the separately proposed bounded-control-plane ADR; and
9. independent cryptographic, protocol, privacy, abuse, storage-provider, and
   operations review with remediation complete.

Passing an M0 test or publishing a schema is evidence for that narrow result,
not acceptance of this ADR or authorization to expose service.

## Moratoria

Both repository-wide moratoria remain active and independent.

- The **crypto-economic moratorium** prohibits using challenge outcomes for a
  live/value-bearing token, reward, validator payment, slashing contract,
  auction, or economically valuable external service. Research, specifications,
  valueless fixtures, and bounded simulations remain permitted.
- The **workload-safety moratorium** prohibits external anonymous jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning. A storage-audit implementation does not authorize a compute
  runner or broaden permitted workloads.

Accepting this ADR would lift neither gate. Lifting either gate would not lift
the other; a later ADR must name the exact activated capability and completed
review evidence.

## Open questions

- Which reviewed threshold beacon, VRF, or commit/recover construction meets the
  bias and availability requirements at small community scale?
- How are randomness contributors and auditors selected without making one
  controller a censor or publishing a stable provider social graph?
- What conservative time evidence works across suspend, reboot, mobile sleep,
  offline intervals, and heterogeneous monotonic clocks?
- What sample counts, full-retrieval cadence, and false-pass targets apply to
  mailbox-hot, durable-standard, and archive-cold storage?
- What conflict credential reveals enough for quorum filtering without exposing
  auditor identity or creating a federation-wide tracking identifier?
- Which evidence makes a missed deadline conclusive rather than a correlated
  route or authority failure?
- Who governs the neutral repair reserve and proves that replacement selection
  excluded the accuser and its correlated operators?
