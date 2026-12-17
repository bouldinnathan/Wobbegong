# ADR 0006: Provider maturity, holdback, and repair flapping

- Status: proposed
- Date: 2026-08-02
- Decision authority: repository owner under the interim
  [`GOVERNANCE.md`](../../GOVERNANCE.md); acceptance is pending the evidence
  below
- Depends on: proposed
  [ADR 0005](0005-storage-reciprocity-and-slash-state-machine.md)

## Context

A new storage provider has little service history but can immediately create a
large correlated repair liability if it receives full-size, long-lived
assignments. A failing provider can also alternate primary-deadline misses with
late successful proofs. If each late proof erases the operational incident, it
can repeatedly force repair traffic while retaining full eligibility. If every
timeout is punished, ordinary network or auditor outages can falsely slash an
honest provider.

Credential replacement makes both problems harder. A malicious operator may
abandon a poorly performing pseudonym and rejoin. Conversely, IP addresses,
CGNAT cohorts, cloud regions, devices, and network fingerprints do not identify
a unique person or operator and must not become collective punishment tools.

The target requirements appear in
[`MASTER_BUILD_PROMPT.md`](../../MASTER_BUILD_PROMPT.md),
[`COOPERATIVE_CAPACITY.md`](../COOPERATIVE_CAPACITY.md),
[`KEY_DATA_SEPARATION_AND_RECIPROCITY.md`](../KEY_DATA_SEPARATION_AND_RECIPROCITY.md),
and the [`THREAT_MODEL.md`](../THREAT_MODEL.md). They distinguish correctness,
possession, retrieval latency, uptime, independence, durability, and repair
cost rather than collapsing them into one reputation score.

### Current M0 evidence

`wobbegong-storage-match` currently accepts a signed quality discount and
`holdback_until_ms` on each evidence record. It keeps the record pending until
credential-bound authenticated time reaches that point. Tests cover bounded
holdback duration, nondecreasing time/authority epochs, atomic failure, and the
fact that pending evidence cannot fund a reservation.

That mechanism is not a provider-maturity implementation. The crate has no
`ProviderProbationRecord`, provider-capacity ledger, assignment scheduler,
frequency/recency history, cooldown, repair-cost record, physical host
observation, durable account store, operator bucket, or real audit/retrieval
traffic. Its verifier is injected test policy. No current test demonstrates
that holdback duration or size is adequate for real failure exposure.

## Proposed decision

### Versioned provider lifecycle

Every storage service class defines a signed versioned provider-admission and
maturity policy. A provider credential is in exactly one lifecycle state:

| State | Meaning | Admission effect |
| --- | --- | --- |
| `probation` | New, reset, or insufficient independently observed history | Strict concurrent-byte, lease-duration, class, concentration, and repair-exposure caps; rolling holdback applies |
| `maturing` | Minimum evidence exists but the complete exposure window has not elapsed | Caps may increase only according to the signed schedule; held units remain unavailable |
| `mature` | Required independent elapsed service and retrieval history passed | Normal profile caps, still bounded by physical and diversity ledgers |
| `cooldown` | Recent/frequent primary-SLO misses crossed a lower hysteresis threshold | No cap increase; new work is reduced or stopped for a sticky period |
| `quarantined` | Conclusive failure, equivocation, or the upper flapping threshold was crossed | No new work; retrieval, evidence, appeal, repair, and clean exit remain available |
| `draining` | Provider requested a clean exit and accepts no new leases | Complete or policy-authorized-migrate obligations by their disclosed deadlines |
| `retired` | No live obligation remains | No new work without entering the current new/reset policy |

All transitions bind the provider, service class, policy version, current
state generation, evidence lineage, authenticated monotonic time/authority
epoch, reason, cap changes, holdback exposure, and appeal state. Exact retries
are idempotent; competing transitions from one generation cannot both commit.
The lifecycle record is accounting/admission state, not identity, moderation,
or global reputation.

### Probation and maturity

A new or reset provider starts at zero personal match and in `probation`. It
cannot inherit earned credit, maturity, availability history, or a stronger
class merely by presenting a new credential. An explicitly authenticated
operator continuity or key-rotation transition may preserve conservative
failure history under a signed policy, but it does not move earned personal
match between storage credentials.

Probation caps, independently per class:

- aggregate active and pending physical provider bytes;
- concurrent assignments, objects, leases, and evidence records;
- maximum lease duration and expiry concentration;
- maximum share of one object/stripe and one observed failure-domain bucket;
- ingress/egress, retrieval, audit IOPS, CPU, scratch, and repair exposure; and
- maximum downstream consumer liability before earlier evidence matures.

Admission remains subordinate to the installation-wide physical resource
ledger, placement diversity, correlated-exit reserve, and class repair
headroom. Maturity never turns a capacity claim into evidence or lets a
specialized provider ledger exceed the installation root.

Promotion depends on independently assigned useful service across the signed
elapsed window: fresh unpredictable audits, primary and timed retrievals,
reconstruction samples where applicable, availability and latency results,
clean evidence submission, and no unresolved exposure. Identity age, uptime
self-reports, heartbeats, benchmark scores, offers, token stake, payment, or
account count provide no maturity.

No numeric window or cap is selected by this ADR. Each value must be derived
from a named durability profile, repair SLO, workload, failure model, and
measurement report, then versioned in policy.

### Rolling performance holdback

For each eligible contribution interval, keep a disclosed lease-local portion
of otherwise verified earnings unavailable until the dependent failure and
repair exposure has elapsed. The policy maintains:

```text
0 <= performance_holdback[evidence]
performance_holdback[evidence]
  <= min(precommitted_holdback_cap,
         maximum_attributable_once_funded_repair_exposure)

spendable_match[class]
  <= verified_completed[class]
   - pending_maturity_holdback[class]
   - finalized_slashes[class]
   - slash_debt[class]
   - existing_consumed_and_reserved_obligations[class]
```

Holdback is neither a provider bond nor project income. It remains tied to one
credential, service class, evidence generation, lease exposure, release
condition, and terminal horizon. It cannot be renewed indefinitely, moved to a
federation wallet, paid to an accuser, or increased after accepting the lease.
One repair expense may consume at most its once-funded attributable amount; it
cannot be charged again as a performance deduction and a second slash.

Mature providers may have a lower rolling holdback than probationary providers
only when measurements show that the remaining cap covers the declared
exposure. No profile may reduce it merely because a provider created more
identities or offered more space.

### Primary misses, retries, and flapping

A primary deadline miss is an availability/performance incident, not by itself
proof of corruption or fraud. It follows this sequence:

1. Freeze the disputed interval and mark the evidence/provider probationary.
2. Record the primary attempt, route, deadline, result, and every independent
   retry in one canonical challenge transcript.
3. Start safety repair immediately when durability health requires it, within
   the pre-reserved repair budget; adjudication does not delay protection.
4. A valid in-grace retrieval may establish possession/correctness and avoid a
   false corruption slash, but it does not erase the primary-SLO incident or
   repair work already caused.
5. Update a class-specific frequency/recency score with bounded hysteresis.
   Crossing a lower threshold enters sticky `cooldown`; crossing the upper
   threshold or producing conclusive failure/equivocation enters
   `quarantined`.
6. Recover only after the signed quiet window and fresh independent evidence
   cross a lower recovery threshold. Restart, key rotation, or one successful
   late response cannot bypass the cooldown.

The scoring input and thresholds are signed, finite, inspectable, and based on
service outcomes rather than content, social identity, or portable reputation.
Correlated path/auditor outages remain ambiguous: they may freeze admission and
trigger safety repair, but cannot alone create a conclusive slash. Slash and
appeal semantics remain those of ADR 0005 and the future challenge/conflict
policy.

A requested drain enters `draining` before deadlines are missed. A correctly
completed drain is penalty-free and must not count as flapping. Software may
not trap a user into contributing indefinitely; incomplete accepted leases
have only the consequences disclosed when they were admitted.

### Credential reset and operator correlation

An unauthenticated fresh pseudonym begins at zero and receives only probationary
exposure. This makes whitewashing costly in elapsed useful service without
claiming to stop it. Where policy and privacy mode permit, placement can
conservatively limit aggregate exposure to credentials sharing observed or
declared operator, device-root, prefix, ASN, region, hosting account, discovery
source, or correlated-performance evidence. Indistinguishable providers count
as one failure bucket for durability.

Those observations are fallible and may be privacy-sensitive. They cannot prove
one human or physical disk, and they never authorize denial or punishment of
an IP address, CGNAT cohort, household, unrelated device, VPN/Tor/I2P user, or
cloud tenant. A privacy route that hides correlation receives a less confident
diversity label and conservative placement cap, not a hidden identity penalty.

## Invariants

An accepted implementation must preserve all of the following:

- every new/reset unauthenticated provider credential starts at zero and under
  the current probation cap;
- unvested performance holdback never counts as spendable personal match;
- holdback and any repair deduction remain within the precommitted attributable
  once-funded exposure and have a finite terminal horizon;
- no provider lifecycle state or specialized capacity counter can exceed the
  installation resource ledger or class repair reserve;
- promotion follows independently measured service, not offers, age, payment,
  identity count, or self-created demand;
- a late valid proof may resolve correctness while the distinct recorded
  primary-SLO incident still drives bounded hysteresis;
- one failure/repair lineage cannot be charged, slashed, or used to derate the
  same entitlement twice;
- correlated infrastructure evidence changes placement confidence and exposure
  only; it does not prove or punish a person;
- ambiguous correlated network/auditor failure is nonpunitive; and
- clean drain remains possible and is not reclassified as failure.

## Rejected or deferred alternatives

- **Immediate full trust and full spendable credit:** rejected because one new
  credential could create liability larger than its observed service history.
- **Identity age, stake, payment, token wealth, or advertised capacity as
  maturity:** rejected because none proves storage service and each rewards
  wealth or cheap Sybils.
- **Global portable reputation:** rejected because it creates tracking,
  retaliation, context collapse, and a new identity authority.
- **IP, ASN, CGNAT, device, or geography bans:** rejected as inaccurate and
  prone to collective punishment. Conservative failure-domain exposure is not
  a ban.
- **Immediate punitive slash on a timeout:** rejected because transport and
  auditor failures are ambiguous.
- **Erase every incident after a late successful proof:** rejected because it
  lets flapping externalize repeated repair and operational work.
- **Unlimited or renewable holdback/fine:** rejected; exposure and time are
  precommitted and capped.
- **Mandatory continued hosting to avoid penalty:** rejected. Clean drain and
  the right to stop remain required.
- **Fixed production thresholds in this proposal:** deferred until measured
  class-specific workloads and failure traces exist.

## Abuse, privacy, and operational consequences

Probation limits blast radius but reduces early utilization and can lengthen
the time an honest new provider needs to earn usable match. The client must show
the active cap, evidence still needed, held amount, earliest release, incidents,
cooldown reason, next review, appeal path, and drain consequences before the
operator accepts work. No interface may imply that holdback is interest,
investment, guaranteed future value, or punishment for being new.

Frequency/recency history, operator correlation, routes, and timing can reveal
a provider's activity. Retain only bounded outcome data and role-local opaque
handles for the declared horizon. Do not put room/object semantics, filenames,
contacts, portable identity roots, or content hashes into maturity records.
Service-facing projections disclose only the class, current cap/state,
generation, expiry, and evidence needed for admission.

Schedulers must account for probation concentration when estimating durability.
Nominal shard count cannot treat many new or correlated providers as mature
independent failure domains. Dashboards report raw offers, probationary
capacity, held earnings, measured useful supply, correlated discounts, repair
liability, and mature eligible capacity separately.

## Migration and compatibility

The current M0 `holdback_until_ms` field maps only to a pending evidence
deadline. It does not prove or encode provider maturity, repair exposure,
hysteresis, operator correlation, or a lifecycle transition. No existing M0
counter or synthetic test fixture is promoted into mature production status.

The future `ProviderProbationRecord`, provider policy, evidence, capacity,
repair-cost, and lifecycle schemas require stable IDs, canonical bytes,
versioned state transitions, bounded retention, compatibility vectors, and
externally authenticated recovery. On first activation, a provider starts in
the accepted probation profile unless an explicit authenticated continuity
transition revalidates its history under that same profile. Even then, personal
match never moves between credentials.

A policy update cannot retroactively increase holdback, repair charge, slash
cap, lease duration, or cooldown for an accepted assignment. It may reduce new
admission immediately for safety. Breaking state or scoring semantics require a
new version and explicit migration; inability to verify the latest state fails
closed for new work while preserving retrieval, appeal, export, and clean
drain.

## Evidence required before acceptance and implementation

Acceptance requires, at minimum:

1. versioned provider-lifecycle, probation, holdback, capacity, incident,
   repair-cost, and transition schemas with positive, negative, replay,
   boundary, and cross-version vectors;
2. measured class-specific maturity windows and caps derived from declared
   churn, primary/retry latency, lease exposure, correlated loss, repair SLO,
   false-punishment, and false-accept targets;
3. deterministic fixtures repeatedly abandoning failed credentials and
   enrolling at least 100,000 aliases, proving that each begins at zero and
   cannot exceed probationary exposure or spend held units;
4. alternating primary misses and valid in-grace proofs, demonstrating that
   correctness can recover without erasing frequency/recency hysteresis and
   without a duplicate charge or slash;
5. correlated path/auditor outage tests that trigger safe repair/admission
   reduction but no conclusive punishment without independent evidence;
6. real timed retrieval, reconstruction, provider withholding, outsourcing,
   premature deletion, and repair-flapping experiments with published raw
   results and confidence bounds;
7. exact once-funded repair attribution tests proving that holdback,
   deductions, slash, refund, and appeal cannot charge one lineage twice;
8. crash/restart/rollback races across installation and provider ledgers,
   lifecycle generations, holdback release, cooldown, quarantine, appeal, and
   clean drain;
9. operator/failure-domain and Sybil simulations for clustered and
   cloud-diverse adversaries, with explicit inability to prove unique people,
   disks, operators, or buildings;
10. privacy review of retained observations and accessible moderated usability
    tests for probation, holdback, incident, cooldown, appeal, and drain; and
11. independent storage-security, abuse, privacy, and implementation review
    with remediation.

Passing the current M0 holdback tests is supporting state-machine evidence only
and does not establish any production threshold.

## Moratoria

This proposal does not lift either active moratorium. The crypto-economic
moratorium prohibits a live/value-bearing reward, token bond, validator market,
auction, economic slashing contract, bridge, or cash path. Provider maturity
and holdback may be modeled with valueless local units; they cannot be presented
as an investment, transferable asset, or live financial penalty. Any future
federation provider bond is a separate shielded-clearing decision and supplies
no personal-match maturity by itself.

The workload-safety moratorium independently prohibits external anonymous job
intake, requester-supplied or arbitrary code, private AI work, and training or
fine-tuning. Storage audit, reconstruction, and repair runners must remain
fixed, reviewed, and resource bounded; maturity does not authorize broader
compute.

## Unresolved questions

- What class-specific observation windows, promotion steps, assignment caps,
  cooldown thresholds, and recovery hysteresis satisfy measured repair SLOs?
- Which exact liability measure bounds rolling holdback without overcharging
  replicated/erasure-coded or repeatedly repaired objects?
- Which primary/retry routes and auditor-conflict rules make an incident
  conclusive rather than correlated ambiguity?
- What authenticated continuity should survive a legitimate provider key
  rotation, and which history must be discarded for privacy?
- Can any consented operator-admission evidence reduce whitewashing without
  becoming unique-humanity theater or excluding privacy-network users?
- How long may incident and correlation evidence remain necessary for live
  leases, appeals, and replay defense before anchored compaction?
- Who governs exceptional quarantine and appeal, and how are conflicts among
  auditors, accusers, repair selectors, and replacement providers excluded?
- How should emergency correlated-exit admission freezes interact with
  probation caps without preventing timely clean drain?
