# Cooperative capacity implementation guide

This is the maintained cooperative-capacity implementation specification
([`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md) companion). The master
plan defines the full target; this file records how current executable
components map to it and what remains blocked or unimplemented.

[ADR 0003](adrs/0003-privacy-first-cryptographic-capacity-market.md) accepts
only the future privacy-first common-token market direction and keeps it under
the crypto-economic moratorium. Storage matching, provider maturity, audit
randomness, bounded compaction, installation accounting, and relay selection
remain proposals in [ADRs 0005 through 0010](adrs/README.md). Restating the
master requirements here neither accepts those proposals nor selects their
open numeric policies or production mechanisms.

The messaging client and private routers already exchange messages and
encrypted media. The proposed capacity market remains separate. Its Rust
components contain bounded local models and recovery fixtures. There is no
market enrollment, live service auditing, public clearing or reward path.

## Confirmed community requirements for later capacity work

The [community policy](DISCORD_COMMUNITY_BETA_PLAN.md#later-shared-storage-reciprocity-and-vps-nodes)
is required input for community storage and service accounting. The owner
confirmed useful contributed backing for shared-storage consumption, including
replication overhead (plan for 3:1 or more), scoped donations and a finite donated
reserve. Exact provider-byte-time classes, coding/placement, bootstrap and caps
remain later parameters; this does not accept all proposed ADR formulas.

A VPS may have its own limited, revocable storage-node operational credential,
never the user's identity, recovery or content-decryption private keys. Service
authentication, actual storage proofs and independent hosting are separate
checks. Member contribution grace, archive retention and host withdrawal/handoff
are distinct clocks; the policy defines notice, exit and capacity-shortfall
requirements. Storage withdrawal grants no global erasure authority over others'
content, and storage possession grants no membership, decryption or history vote.

This work is later than the first native A1/A2 alpha/beta. It adds no contributor
daemon or paid infrastructure prerequisite to native text messaging. Keep the
protected exemptions below, the existing cryptographic boundaries and moratoria.
No network, delegated VPS enrollment, remote audit or reward implementation is
accepted by recording these requirements.

## System purpose

The Cooperative Capacity Mesh is optional infrastructure beneath communication.
Explicitly opted-in desktop/server nodes may eventually provide encrypted
storage, mailboxes, caches, repair, scoped relay bandwidth, keyless protected-
media forwarding, or reviewed batch compute. Payload-service nodes receive no
native content keys.

The optional Capacity Federation lets unrelated communities bank independently
verified service in one mandatory-shielded fixed-supply token and later bid on
a different compatible resource. It remains separate from messaging and from
strict personal storage reciprocity.

Contribution must never be required for identity, revocation, leaving,
migration, export, deletion, abuse reporting/appeal, emergency control, basic
protected text, or authorized direct/local paths.

## Changing an optional host

This is a design for **LATER-01**. Start with encrypted DM attachments.
Today’s [manual copy](MEDIA.md#copy-between-relays) and
[full read](MEDIA.md#verify-a-full-relay-copy) are available in development
builds. Wobbegong does not open subscriptions, charge users or guarantee
retention. This design leaves the economic restrictions in place.

### Choose and leave services independently

The user can keep a local copy, use a permitted volunteer host, run a host
or choose an outside provider. A subscription covers one provider, service
and scope. A storage subscription cannot enroll the user in routing,
mailboxes, discovery or compute. It grants no community role. Ending one
subscription leaves the others alone. Basic protected text, local access,
identity, recovery, revocation, export, migration, deletion and abuse
reporting stay free even if every provider refuses service.

Before approval, show the operator, verified endpoint, files in scope,
quota, retention, renewal terms, costs and exit deadline. Keep a separate
local record for each approval in the encrypted vault. Bind it to the
provider key, limited service credential, scope, budget, expiry and terms
version. Give the provider access only to opaque objects under that
agreement. Never transfer identity, recovery or content keys. Disclose
that each host sees timing, network addresses and sizes, and that matching
ciphertext can link copies. Keep the contact and file list on the client.

Start with renewal off. A changed key, broader scope, higher limit or new
terms require fresh approval. Stop new assignments when authorization,
funding or available capacity runs out. Show the last confirmed read,
remaining retention and any exit deadline while export is still possible.
Keep contribution grace, archive retention and host withdrawal separate.
None can extend a revoked user’s access.

### Move one authorized copy

1. **Plan.** Show the selected source and destination, their keys, copy
   count, shared failure risks and temporary space needed on both hosts.
   Require consent for the transfer and for a full destination read.
   Keep the old placement until the user switches or the source leaves.
2. **Copy.** Recheck current access, pinned identities, expiry and quotas.
   Authenticate the complete source on the client before forwarding
   ciphertext. Record each item as pending, acknowledged, verified or
   interrupted in the encrypted vault. Identify it by the local reference,
   version and both service approvals. Leave content and keys out of logs.
3. **Read back.** Fetch every part from the destination alone. Check part
   authentication, size and whole-file digest. A local cache, fallback
   router, upload acknowledgment or availability report cannot satisfy
   this check. After interruption recheck authorization and read the
   destination first to avoid uploading a second copy unnecessarily.
4. **Switch.** Recheck access and approval versions at commit. For verified
   items, atomically record the new placement and completion together.
   List all remaining gaps. Relinquish an old lease only with separate
   approval and when the requested protection remains. Never withdraw
   unrelated files to finish one move. No result proves remote erasure.

**Cancel** stops new work immediately and disables renewal for the selected
service. Explain what may already have been sent and show any confirmed
end date. An outside provider may require separate cancellation. Display
that step until confirmed. A withdrawal or revocation interrupts pending
work even across restart. Clear obsolete checkpoints on deletion. If the
only source disappears, report the item as unavailable and offer another
authorized source or local export where possible. A mailbox must
[drain separately](ROUTER_LINKS.md#drain-a-router-before-stopping-it).

### Measure what was actually readable

For each approved host, show the observation window and last success.
Count explicit full reads once per logical attempt, including timeouts,
missing data and authentication failures in the denominator. Report
offline, cancelled and skipped checks separately. With no completed
attempts show **unknown**. Show verified bytes and elapsed time alongside
the fraction. Keep only bounded aggregates locally. Background probes
require a separate frequency and byte budget. Two successful reads and
one timeout means **2 of 3 reads succeeded**. That sample cannot establish
uptime, operator independence, durability or earned credit.

In a local design check, a destination acknowledged an upload and went
offline. A read pinned to it failed while the source remained readable.
Blocking uploads to a third router prevented migration there. After restart
the destination served all 131,137 encrypted bytes with the sender and old
router offline. The recipient stored no media locally. Subscription
management, durable migration checkpoints and provider independence remain
outside this check.

## Evaluation of optional service markets

**Recommendation for LATER-03** — Keep markets disabled. Users can already
host a router or help a contact without joining one. The cost of a market
would include separate enrollment, service measurement, independent
verification, dispute handling and resource enforcement. The current
product cannot verify the independence of two operators or prove that
the same storage has not been offered twice. No evidence here justifies
those costs or tying basic communication to a balance.

At the evaluation, the Linux `wbg-daemon` build and runtime dependency
graph with all daemon features contained no contributor, capacity-bank
or federation implementation. [Router activity](../crates/wbg-daemon/src/router_traffic.rs)
sets `verified_for_credit` to false. A [full media read](MEDIA.md#verify-a-full-relay-copy)
reports unverified service. A successful transfer alone cannot identify
who should receive credit.

Use these comparisons if a separate local simulation is proposed.
The baseline is a client with no market installed.

| Condition | Required behavior compared with the baseline |
| --- | --- |
| Enrollment declined or service unavailable | Identity, protected text, permitted local paths, recovery, revocation, leaving, export, deletion and abuse reporting remain available on exactly the same terms. |
| One service cancelled | Revoke only its credential and future assignments. Preserve other services and the user’s ability to retrieve or migrate authorized data under the disclosed retention terms. |
| Shared storage falls short | Pause new uncovered storage and show notice and export options. Preserve personal contributions, finite donations, grace and withdrawal deadlines separately. Participation cannot purchase a waiver of reciprocity. |
| Two services claim one disk or link | Reject excess assignments before consuming foreground or repair capacity. A second identity, provider account or receipt cannot increase the physical limit. |
| Provider disputes a result | Isolate that claim. Never withhold messages, grant community authority or alter deletion rights. |

Any regression in a protected operation rules out integration. The
comparisons are acceptance criteria for future work. The current
evaluation activated no market, token, financial reward or workload.

## Honest capacity claim

More participants improve the system only when their reachable, compatible,
audited useful contribution exceeds the extra payload demand plus replication,
repair, audit, discovery, retry, standby, validation, and control overhead they
create.

For every resource class/lane `r`, publish measured supply `S_r`, demand `D_r`,
overhead `H_r`, service-level results, and confidence intervals. A cohort is
scale-positive only when:

```text
LCB(delta useful supply_r) > UCB(delta demand_r + delta overhead_r)
```

for every required dimension and its declared SLO passes. Accounts, advertised
capacity, idle offers, benchmarks, suspended phones, unreachable peers, and
unverified bytes contribute zero to the numerator.

Banked value is not banked hardware. A future balance permits a best-effort bid;
hard service requires exact compatible online capacity, funding, physical locks,
and provider obligations at request time.

## Current implementation map

| Area | Executable component | What it establishes | Still missing |
| --- | --- | --- | --- |
| Carrier admission | `wobbegong-protocol` | Bounded opaque frames; canonical two-phase claim/replay behavior including a validated `path_epoch` field | Encryption, durable replay owner, transports, anti-amplification, and authenticated durable path-epoch allocation/fencing |
| Installation resources | `wobbegong-resource-ledger` | Checked overlapping reservations, restart reconciliation, bounded local journal, optional authenticated exact-tip open | Native host scanner, daemon integration, independent rollback anchor, dishonest-host proof |
| Contributor control | `wobbegong-contributor-control` and `wobbegong-contributor-service` | Off-by-default explicit consent/caps, durable pause/resume/drain/stop replay, stale-generation rejection, bounded torn-tail recovery, and closed workload/network/value gates | Resident daemon, native host observation and enforcement, aggregate cross-role coordinator, dashboard, externally anchored freshness, and real cleanup deadlines |
| Personal storage match | `wobbegong-storage-match` | Same-credential quality-preserving provider byte-time, holdback, bounded slash/appeal, one-use transitions | Durable global evidence registry/coordinator, actual proof/retrieval traffic, placement/repair |
| Relay capacity | `wobbegong-relay-pool` | Measured-offer admission, physical-link deduplication, reservation and delivery receipts, bounded recovery | Packet relay, destination capability, traffic enforcement, link/operator independence, final settlement |
| Fixed work | `wobbegong-work-verification` | Independently funded fixed-runner assignment, conflict-filtered validation, crash-ambiguous intent recovery | Runtime/sandbox, external jobs, real verifier, complete coordinator/finality |
| Legacy value fixtures | clearing/economics/mint/state-store/capacity-bank crates | Valueless purpose/nullifier/conservation/journal/projection tests | Target common shielded token, wallet, BFT, anchors, market, production composition |
| Recycling oracle | `wobbegong-federation-recycling` | Valueless fixed class supply, uniform no-age selection, transfers/tax, locks, bounded local journal | Private common supply, beacon, live-set proof, BFT, service integration, external finality |
| Mobile policy | `wobbegong-platform-policy` | Pure fail-closed contribution/delivery decisions from caller observations | Native OS observation, reservation/cancellation, app, push, device testing |

Every “verified” current input crosses a mandatory injected verifier boundary.
The crate does not supply production signatures, trust roots, randomness,
consensus, host observation, or service proof unless explicitly stated.

## Contributor roles and consent

Roles are separately enabled and scoped:

- storage/mailbox/cache/repair provider;
- participating relay or bandwidth helper;
- protected-media edge;
- fixed-runner compute contributor;
- proof attester or application verifier;
- recovery guardian;
- accounting witness/issuer; and
- future clearing validator.

No role follows from installing a client, joining a community, viewing an
object, receiving a message, owning tokens, or enabling another role.
Contribution starts `Off`. Consent records resource classes, scopes, schedule,
storage, ingress/egress and monthly data, packet/connection/process, CPU/GPU/
memory/IOPS, power/thermal, privacy, retention, and failure/penalty ceilings.

`Pause now` rejects new work and cancels or safely checkpoints active work
within a published deadline. `Drain` rejects new obligations while completing
or policy-authorized-migrating existing ones, then releases reservations.
Neither a remote peer nor consumer can impose a hidden preservation hold. The
machine owner retains practical root control, so the protocol cannot guarantee
continued storage or computation against them.

Phones are leaf clients by default. Opportunistic foreground/charging cache,
bandwidth help, or reviewed fixed work must stop whenever current OS execution,
charging, metering, roaming, battery, thermal, storage, or egress policy fails.
Mobile capacity is never labeled durable or continuously schedulable.

## Installation-wide physical accounting

One installation root owns all overlapping storage, ingress/egress, packet,
connection, process, CPU/GPU, memory/VRAM, IOPS, power, and time-window budgets.
Specialized roles consume projections from that root rather than maintaining
independent capacity counters.

For each storage allocation pool, admission must preserve at least:

```text
active lease bytes
+ pending upload bytes
+ repair scratch bytes
+ packing, metadata, and filesystem reserve
<= configured allocatable bytes
```

IOPS, ingress/egress, audit work, files/inodes, connections, and time windows
have separate aggregate ceilings and cannot be hidden inside the byte equation.
A sparse file, reflink, deduplicated extent, reservation in another cooperating
process, or the same bytes offered through another local identity/domain cannot
be counted twice by honest software.

Reservations use half-open windows, checked arithmetic, protected host
headroom, one-use idempotency/source IDs, and explicit lifecycle state. A
projection delegated to a specialized role cannot be released and immediately
rebooked through another role. Fresh admission remains closed after initial
startup and every restart until authoritative host observation reconciles
files, processes, devices, sockets, and other live consumers.

The current resource-ledger journal is locally durable and detects its specified
torn/corrupt frames. Local checksums do not stop a party from replacing it with
an older internally valid history. Production uses authenticated exact tips and
eventually an externally anchored compaction/epoch rollover; deleting retained
IDs or truncating state to regain capacity is forbidden.

## Encrypted storage pipeline

The future storage path is:

```text
endpoint inner E2EE object
  -> pack/pad immutable segment or file version
  -> erasure-code ciphertext
  -> reserve exact physical provider bytes and overhead
  -> place opaque shards under scoped capabilities
  -> lease, challenge, retrieve, reconstruct, repair, renew or expire
```

Storage providers, repair stewards, discovery services, and accounting roles do
not receive filenames, room IDs, plaintext, file keys, recovery keys, or a
general object namespace. Capability-derived private lookups and unrelated
role-local identifiers reduce cross-plane correlation; they do not prove that
operators or physical locations are independent.

Each storage service class names durability profile, `(k,n)`, actual provider
byte expansion, uptime/retrieval/latency/IOPS requirements, lease/audit/repair
intervals, failure-domain policy, metadata and minimum allocation cost,
headroom, and deletion/expiry behavior. Cold/intermittent contribution cannot
fund a hot mailbox merely by applying a multiplier.

One provider receives at most one authenticated coded shard per stripe. For
every correlated-loss class the profile claims to survive, each simultaneous
loss set must satisfy `shards_in_loss_set <= n-k`; indistinguishable providers
collectively add at most one shard to independent-health evidence. Extra
correlated copies may improve read availability but do not improve the stated
durability threshold.

An object is not `durable under profile X` until at least
`k + safety_margin` policy-distinct counted providers have current persistence
receipts and fresh unpredictable audits, and the client remotely reads a
policy-selected `k`-shard set and reconstructs/authenticates the complete inner
ciphertext without its local upload buffer. The label expires with the
profile's audit/reconstruction freshness. Before that, use `local`,
`replicating`, or `durability not established`; later loss uses
`under-replicated`, `repairing`, `at risk`, `expired`, or an authenticated
unrecoverable state rather than weakening the profile.

No real packing, erasure coding, placement, provider protocol, audit network,
retrieval, or repair coordinator exists yet.

## Verified personal 1:1 storage match

For each credential and storage quality class `c`:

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

A cancellation or terminal refund only releases the unused part of one prior
lock or debit. It does not add new lifetime entitlement, and its one-use
lineage must prevent a late settlement and refund from both succeeding.

Contribution counts actual physical provider bytes over completed time after
quality discounts and holdback. It must be independently assigned, audited,
retrievable service for another authorized consumer. Self-storage, advertised
disk, acknowledgements, future offers, transfers, sponsor grants, bearer value,
other resource classes, and account count add zero.

Consumer cost counts the sum of actual provider bytes after replication/erasure
expansion plus audit/repair headroom exactly once. Minimum allocation, object,
lease, metadata, IOPS, mutation, operation, and retained-state quotas prevent
millions of tiny objects from bypassing byte accounting.

A timeout starts probation rather than immediate punishment. A valid in-grace
proof restores eligibility. One conclusively failed evidence generation may
cause one predeclared bounded slash after conflict checking and appeal. A
deficit blocks new affected-class durable uploads/renewals and preserves
retrieval/export through a signed grace; it does not delete identity, local
data, membership, unrelated balances, or prepaid leases.

The current `storage-match` crate enforces local checked transitions through
mandatory hooks but is memory-only. Production needs durable whole-account
coordination, authenticated time, global assignment/evidence non-reuse,
operator/failure-domain policy, and real storage proof/retrieval evidence.

## Audits, maturity, and repair

An acknowledgement or Merkle sample alone does not establish durable service.
The production profile combines unpredictable committed-ciphertext challenges,
elapsed byte-time, actual timed retrieval, periodic threshold reconstruction,
and repair tests under a published false-accept model and conflict policy.

New providers enter probation. Earnings vest through holdback only after enough
independent elapsed evidence, and simultaneous liability remains conservatively
limited. Audit randomness binds the complete candidate/assignment state before
the unpredictable seed; retired authority or backdated time cannot revive old
evidence. Conflicting auditors freeze/probate and trigger investigation rather
than letting one favorable result win.

Repair uses scoped ciphertext-only capabilities, consumes reserved bandwidth,
IOPS, scratch, and new provider bytes, and cannot broaden plaintext or key
access. Correlated drain/loss forecasts can freeze new admission before repair
headroom fails. The UI reports under-replicated, repairing, at-risk, or lost
instead of weakening the declared durability profile.

Every production repair-authority profile declares `(m,q,f_b,f_u)` and must
satisfy:

```text
q > f_b
2 * q > m + f_b
q <= m - f_b - f_u
```

The normal target is at least `(6,4,1,1)`. A visibly labeled `q=1`
development profile has no malicious-authority tolerance and cannot produce a
normal durability-security indicator. Each signer checks the unchanged
authority epoch, exact object/version/generation, replacement evidence,
placement policy, and monotonically contracting successor capability. A
successor can authorize only the exact one-for-one replacement, cannot reset a
cumulative read/write/egress/CPU budget or extend expiry, and cannot broaden
domains, roster, quorum, coding profile, deletion, or renewal authority.
Changing those fields requires a separate current policy-administration
capability; exhaustion while endpoints are offline reports `at risk`.

Each durability domain also declares a conservative per-class admission
reserve, repair bandwidth/IOPS floor, provider/failure-domain concentration
cap, lease/audit staggering window, and thresholds for `constrained`,
`admission frozen`, and `at risk`. Forecast drain and abrupt correlated loss;
freeze new durable work before remaining headroom cannot repair within SLO,
and resume only after fresh measured recovery plus hysteresis. A contributor's
right to pause or drain is not delayed indefinitely to preserve an optimistic
capacity claim.

## Mailboxes, caches, and swarms

An unknown sender receives at most a revocable expiring capability for one tiny
padded request envelope under sender/recipient/domain/installation quotas.
Before acceptance it grants no attachment, history, durable renewal, repair,
fanout, route disclosure, or notification amplification.

Mailboxes store bounded opaque encrypted event packs. Caches and swarms are
distinct from durability. With separate consent, an authorized fetcher may
seed each independently authenticated ciphertext block after verification using
a private rotating swarm handle and bounded rarest-first scheduling. Viewing
sensitive content never automatically advertises the viewer as a provider.

A versioned `MailboxProfile` declares replica count `r`, observed
failure-domain rule, `min_recoverable`, TTL, maximum audit age, persistence and
audit receipts, byte/count quotas, and retry deadline. The initial release
target uses at least three full-envelope replicas in policy-distinct observed
buckets and fresh evidence from all three before the sender discards its only
copy. Test every allowed loss combination through `r - min_recoverable`; at
zero valid reachable copies, retrieval fails explicitly. Carrier acceptance,
mailbox persistence/audit, recipient-device acknowledgment, and durable-history
health remain separate states.

Cold objects retain a durable authorized origin/seed. Cache availability never
upgrades object durability or personal storage credit.

## Participating bandwidth and relay pools

After explicit desktop/server consent, one shared physical-link ceiling is the
minimum of the user's lane/data caps, a conservative share of measured
sustainable bidirectional bandwidth, and current headroom after protected local
traffic. The daemon may derate below that ceiling; no update, restart, or
community policy may raise it.

Signed relay offers are short-lived hints. Positive selection uses independent
observations of delivery, throughput, latency/loss, acceptance, reachability,
congestion, and availability. Negative congestion hints can reduce use but
untrusted positive claims do not improve ranking. Endpoint-local path health is
not global reputation or identity evidence.

Reservations bind exact control/event/bulk/audio/video lanes, destination
capabilities, bitrate/bytes, duration, connections, hops, standby, and physical
allocation. Every hop/branch consumes a bounded child of one hidden parent
budget before work. Relays cannot dial arbitrary destinations or become open
proxies. Actual delivered authorized service—not offers or idle reservation—may
produce a provisional receipt.

The current relay state/store implements only offer/measurement/reservation/
settlement accounting and recovery. There is no packet-forwarding daemon,
network enforcement, abuse desk, or economically final receipt.

## Protected-media edges

Larger calls may use SFrame-blind ingress/edge SFUs. A capable consented desktop
listener can become a keyless bounded edge only after reachability, upload,
churn, and physical-reservation checks. Insufficient-uplink participants remain
leaves.

The topology is authenticated, acyclic, depth/fanout bounded, and call-epoch
scoped. Publishers send one protected simulcast/SVC set plus at most one bounded
standby; branches receive only selected encrypted layers. Aggregate media
demand remains proportional to delivered layers/listeners, and an all-camera
grid can approach quadratic demand. No implementation exists yet; see
[`MEDIA.md`](MEDIA.md).

## Fixed-runner compute

The current work state machine accepts only manifest-bound fixed-runner
metadata under mandatory independent funding, physical-capacity, time, and
validation hooks. It does not run or sandbox code.

Future compute requires an independent runtime-policy authority, immutable
reviewed runner/parser, exact resource and network limits, two-phase scheduling,
job-local keys and explicit plaintext recipients, complete application
checkpoints, application-specific verifier fault/conflict rules, and immediate
pause/drain. See [`COMPUTE.md`](COMPUTE.md).

The workload-safety moratorium prohibits external anonymous intake,
requester-supplied or arbitrary code, private AI work, and training/fine-tuning.

## Resource accounting and optional federation

Service evidence is provisional until its owning durable producer state, one-
use source claim, economic transition, complete-state finality, and external
anchor agree. Raw output fields never become value by caller assertion.

The target federation has one mandatory-shielded common fixed supply. Resource
and SLO classes remain contract, proof, market, and physical-lock dimensions;
prices float through private quotes/bids. Ordinary requester escrow funds work,
and a deterministic tax pays bounded validator/verifier/insurance/recycling
shares after proof. Validator weight is token independent, and there is no
proof-of-work, inflation, idle-capacity emission, bridge, cash path, or token
governance.

The position-visible recycling kernel and legacy typed economics/mint crates are
valueless M0 fixtures, not a transparent pilot. Strict personal storage match
never crosses into the token. See [`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md).

### Beneficiaries and community treasuries

A future contributor chooses the initial reward destination before accepting
work: a private shielded wallet, an explicitly authorized multisignature
community treasury, or a project pool. An assignment-local one-time beneficiary
authorization binds the output ceiling, policy scope, expiry, exact output
commitment, and any required treasury threshold so a scheduler, member, or
verifier cannot substitute a destination after service is delivered. Later
bearer possession controls spending, but contribution and treasury control add
no identity, membership, moderation, governance, placement, or validator
weight.

Treasury assets and settlement liabilities remain separate, nonnegative
partitions of the fixed supply. A treasury can fund a project or reservation
only from a pre-funded, single-use generation; it cannot overdraw, reuse one
unit for several obligations, convert a member's personal storage match, or
redirect an already bound personal earning. A shortage queues or freezes the
affected optional work without consuming protected communication capacity.

### Private spot bids and hard reservations

Spot service uses private posted quotes for small recurring work and, only
after independent review, epoch-batched threshold-encrypted sealed bids for
larger jobs. A funded order names exact resource/compatibility/SLO dimensions,
quantity, deadline, locality and privacy constraints, maximum price, proof
policy, and deterministic tie-breaking. A spot token or winning bid is a
best-effort purchase: it may queue, reprice through a fresh accepted quote,
partially fill, or reject when compatible supply is absent.

A hard reservation is instead a short-dated, nonfungible provider/window
contract. It becomes final only when one common-token escrow, compatible
provider bonds, and every exact physical capacity dimension are atomically
locked. Storage bytes/IOPS, ingress and egress, CPU/GPU time, RAM/VRAM, scratch,
power/thermal, process slots, and the time window retain separate reservation
granularity; unlike units are never collapsed into a token total. Every lock
references one installation-ledger generation and one specialized-provider
generation so the same capacity cannot simultaneously back another role,
community, scheduler, spot offer, or reservation. Funding, bond, and physical
locks advance together or not at all, and exactly one fulfilled, cancelled,
defaulted, or expired outcome releases their single-use lineage.

### Marginal capacity and liability accounting

For every service class or transport lane `r`, every independently binding
resource dimension `d`, and reservation window `w`, publish compatible measured
useful supply, service demand, protocol/verification overhead, obligations, and
required safety headroom in the same unit:

```text
net_margin[r,d,w]
  = useful_supply[r,d,w]
  - service_demand[r,d,w]
  - protocol_and_verification_overhead[r,d,w]

unbacked_liability[r,d,w]
  = max(0,
        active_obligations[r,d,w]
        + proposed_reservations[r,d,w]
        + required_headroom[r,d,w]
        - compatible_committed_capacity[r,d,w])
```

Admission requires `unbacked_liability[r,d,w] = 0` for every required
dimension. A joining cohort is called marginally scale-positive only when the
lower confidence bound of its useful-supply change exceeds the upper confidence
bound of its added demand plus overhead in every required dimension and the
declared SLO still passes. Spare disk cannot hide an egress, verifier, VRAM,
failure-domain, or deadline deficit.

Separately prove the common-token partition at every final clearing state:

```text
recycling/public-service pool + shielded unlocked balances
+ escrows/pending settlements + provider/validator bonds
+ validator/verifier fee pool + insurance/dispute reserve = fixed supply S
```

Token conservation does not prove physical backing. Dashboards therefore show
the token partition, outstanding escrows and settlement liabilities, and the
per-class/window physical margins above without publishing holder balances,
losing bids, semantic identifiers, or exact provider locations.

The crypto-economic moratorium prohibits a live wallet, token, validator
network, reward, auction, slashing contract, or value-bearing/public market.

## Privacy, abuse, and deletion

Payload, key/recovery, proof, compute, and clearing roles use unrelated local
identifiers and least-privilege capabilities. No non-endpoint service principal
receives both content-bearing payload and a usable content key for one scope.
This does not stop timing/size/address correlation or prove operator separation.

Every public/network boundary requires pre-authentication size/work limits,
stateless return-routability where possible, rate/connection/packet/CPU/queue
ceilings, bounded retry/fanout/amplification, per-operator/failure-domain quotas,
and incident/complaint handling. Valid tiny records are also bounded; replay
tombstones cannot be silently evicted.

Deletion stops renewal/advertising, revokes future capabilities, queues scoped
garbage collection, and reports local/remote-known/remote-unknown state. It
cannot prove that a hostile provider, recipient, backup, or legal preservation
copy was erased. Providers cannot inspect E2EE content, so moderation relies on
endpoint/user-authorized evidence and bounded network/service policy rather
than a decryption backdoor.

## Required implementation sequence

Before any network capacity claim:

1. select reviewed endpoint encryption and canonical object/event formats;
2. implement the Linux desktop client and separately pausable contributor
   daemon under ADR 0004;
3. build the installation-wide native resource scanner and durable coordinator;
4. implement encrypted object packing, storage placement, leases, audit,
   retrieval, reconstruction, repair, mailbox request gating, cache/swarm, and
   scoped relay traffic;
5. add failure-domain, Sybil, maturity/holdback, conflict, abuse, and bounded
   compaction policies with adversarial simulations;
6. publish measured useful supply/demand/overhead/SLO results; and
7. pass independent security, privacy, abuse, and operations review.

GrapheneOS, broader Android, and Apple clients follow the platform order and
remain opportunistic leaves unless a separately tested foreground role applies.

An optional capacity-federation pilot additionally requires every gate in
[`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md) and a later ADR explicitly
lifting the named economic capabilities. External or broader compute also needs
a separate later ADR lifting the workload-safety gate.

## Required schemas and simulations

The missing machine-readable capacity schemas include contribution offers,
installation/provider ledgers and reservations, storage classes/leases/
placement/repair/mailbox/cache/swarm/relay objects, path health, evidence/audit/
slash state, budgets and allocations, compute objects, and federation market/
clearing objects listed in the master plan.

The release suite must cover malicious providers, repair stewards, requesters,
relays, verifiers, validators, issuers, and restored nodes; overbooking,
outsourcing, withholding, false offers, Sybils/eclipse, correlated exit,
small-record exhaustion, stale restore, double spend, mass redemption, market
withholding, and pause/drain; and deterministic 1k/10k/100k-node supply/demand/
overhead runs with published assumptions and raw results.

Until these exist, the current workspace is an accounting/recovery foundation,
not a cooperative network.
