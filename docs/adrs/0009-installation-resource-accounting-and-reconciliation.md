# ADR 0009: Installation resource accounting and reconciliation

- Status: proposed
- Date: 2026-08-02

## Context

One Wobbegong installation may eventually run storage, mailbox, cache, repair,
relay, media, verification, and fixed-runner compute roles. Those roles can use
different processes, identities, schedulers, communities, or federations while
still competing for the same disk, filesystem, uplink, CPU, GPU, memory, IOPS,
power, process, connection, and concurrency limits.

Independent role-local counters would let the same physical capacity be promised
several times. Restart makes this worse: files, sockets, processes, device work,
or reservations may survive while an in-memory scheduler forgets them. A clean
shutdown also does not prove that the host remained unchanged while the service
was stopped.

The master plan therefore requires one crash-safe installation root, specialized
provider ledgers as projections rather than independent budgets, and
authoritative reconciliation before admission reopens. The maintained
[cooperative-capacity](../COOPERATIVE_CAPACITY.md),
[key/data separation](../KEY_DATA_SEPARATION_AND_RECIPROCITY.md), and
[threat model](../THREAT_MODEL.md) documents preserve three important limits:

- local accounting can prevent cooperating software from overbooking but cannot
  prove an operator did not run a hidden second ledger or lie about hardware;
- process, key, IP, and account separation do not prove physical independence;
  and
- reserving a resource is neither proof of service nor authority to mint value.

The current `wobbegong-resource-ledger` crate implements a useful local M0
kernel, but not a host scanner, contributor daemon, cross-process coordinator,
OS enforcement layer, or external rollback anchor. This proposal defines the
target contract without treating that kernel as a deployable service.

## Proposed decision

If accepted, every contributing installation will have exactly one authoritative
`InstallationResourceLedger` for every physical allocation domain controlled by
the cooperating software. All Wobbegong contributor roles on that installation
will reserve through that root before acknowledging work. A specialized storage,
relay, media, repair, or compute ledger will consume a durably delegated child of
the root; it will not create an independent physical-capacity counter.

The initial production implementation will be a separately pausable,
least-privilege local service on the Linux desktop/host milestone. Clients will
use authenticated local IPC. Mobile clients will remain opportunistic leaves and
will not advertise durable or continuously schedulable capacity.

“Exactly one” is an honest-installation invariant, not a cryptographic proof that
root or administrator cannot start an undisclosed second implementation.

## Allocation domain and resource model

An allocation domain is the smallest local authority that can serialize every
cooperating claim on a set of physical bottlenecks. Its durable identifier must
be installation-local and must not be reused as a network identity, user
identity, federation member, or economic account.

The initial vector retains the M0 dimensions:

- storage bytes;
- ingress and egress bytes per second;
- packets per second;
- CPU millicores and GPU milli-devices;
- RAM and VRAM bytes;
- IOPS and power in milliwatts; and
- processes, connections, and concurrency slots.

Production policy must additionally represent constraints that cannot safely be
collapsed into those units, including filesystem/inode pools, daily or monthly
transfer, device-specific GPU limits, thermal state, battery or power source,
schedule, wake/background eligibility, and platform policy. A new dimension or
unit requires a versioned schema change; it cannot be smuggled into a label or
converted through an undocumented multiplier.

Rates and occupancy are reserved over a half-open interval `[start, end)` in one
installation-defined rollback-resistant monotonic time domain. Consumed totals,
such as monthly bytes or CPU time, are separate monotonic budgets. Wall-clock
time, service evidence time, and an economic settlement horizon are not
interchangeable with the root scheduling clock.

## Capacity invariant

For every tracked resource `r` and point `t`, the authoritative successor state
must satisfy:

```text
protected_headroom[r, t]
  + sum(active_or_delegated_root_reservations[r, t])
  <= observed_conservative_capacity[r, t]
```

Reconciled live consumers are represented as root reservations and therefore
appear exactly once in the sum. If two labels share a bottleneck, policy maps
them to the same root dimension or a stricter shared parent. The ledger must not
add mutually exclusive limits or hide an unmodeled bottleneck in a scalar
“capacity unit.”

Capacity and protected headroom are conservative operator policy derived from
current host observation. Uncertainty, stale observation, thermal pressure,
foreground use, or an unclassifiable allocation can only reduce available
capacity or close admission; none can expand it.

Root reservation admission must be atomic and durable before an external
acknowledgement. It binds:

- a one-use idempotency key and owner/service identity;
- a typed class and exact resource vector;
- a half-open window and expected root generation;
- the applicable policy and observation generation; and
- the downstream delegation commitment, when delegated.

Checked arithmetic is mandatory. A retry with identical canonical input returns
the retained result. Reuse with changed input, a stale generation, an empty
window, or a zero/invalid delegation commitment fails closed.

## Delegation to specialized ledgers

A root reservation may be delegated once to an exact downstream projection. The
delegation commitment must bind the target role, local service identity,
resource vector, interval, scope, schema/policy versions, and downstream
reservation identity. Sibling services receive unrelated handles.

For every delegated root reservation:

```text
sum(child maximum allocations for each resource and overlapping time)
  <= delegated root maximum
```

A specialized ledger may narrow or subdivide the reservation but may not widen
units, extend time, change the root generation, borrow protected headroom, or
redelegate outside the allowed role. A root delegation remains counted until its
window ends or a future protocol proves an authorized terminal handback. A
child's success flag, receipt, or local deletion is not sufficient by itself to
release the parent.

Storage, relay, and compute evidence remains service-specific. Root reservation
proves only that cooperating local software durably excluded overlapping use at
admission time.

## Startup and reconciliation

Genesis and recovery are distinct operations. Creation is allowed only for a
new, explicitly initialized allocation domain. Opening missing, empty,
incomplete, incompatible, or unverifiable state must not silently create a new
root.

Admission starts closed on genesis and on every restart, including after a clean
shutdown. Before reopening, an authoritative host-observation adapter must:

1. acquire exclusive mutation authority for the allocation domain;
2. load and validate the durable ledger and its expected recovery evidence;
3. enumerate configured filesystems, files/extents where relevant, processes,
   cgroups or equivalent controls, devices and GPU contexts, sockets,
   connections, rate limiters, staging/checkpoint areas, and other declared live
   consumers;
4. compare observations with retained active and delegated reservations;
5. retain known obligations conservatively, add untracked live allocations as
   idempotent recovered reservations, and explicitly adjudicate any stale entry;
6. reject the entire batch on conflict, overflow, insufficient capacity,
   ambiguous ownership, stale generation, or observation failure; and
7. durably commit one successor generation before admission becomes ready.

An explicitly empty observation is valid only when the authoritative adapter
successfully inspected every configured source and found no untracked consumer.
“Scanner unavailable” is not an empty result.

Reconciliation is not only a boot action. Material hot-plug, filesystem resize,
network change, power/thermal transition, contributor-policy change, lost child
process, or detected accounting drift must derate or close affected admission
until a bounded re-observation commits. OS enforcement and admission should be
coordinated closely enough that an unbounded scan-to-reserve race cannot emerge.

## Persistence, recovery, and bounded state

Every mutation must create a strictly increasing generation, persist and sync a
canonical bounded successor before exposure, and poison the writer after an
indeterminate append until recovery determines the exact durable state.

Local framing and checksums may detect torn writes and corruption, but are not
rollback authentication. Production recovery needs an exact canonical tip
authenticated outside the ledger root. A stale, missing, conflicting, or
unavailable tip closes admission. The external checkpoint must advance before a
one-use downstream result can cross a higher-trust or future value boundary.

Reservation records, reconciliation observations, labels, proofs, frames,
journal bytes, and recovery evidence must have hard count, byte, and work limits
checked before cloning or expensive verification. Terminal idempotency and
delegation records cannot be silently evicted to make room.

Compaction is an offline, versioned epoch transition. It must authenticate the
old exact tip and new genesis, preserve all still-live reservations and the
minimum replay/non-reuse commitments, and support crash recovery at every step.
Deleting rows, truncating a valid prefix, or starting a fresh root at quota is
not compaction.

## Consent, pause, and drain

Contribution begins `Off`. The root policy records user ceilings, protected
foreground/control/audio floors, roles, scopes, schedules, networks, power and
thermal constraints. Join, update, restart, or remote policy may automatically
reduce those limits but cannot raise or broaden them without fresh local consent.

`Pause` closes new contributed admission immediately and tells each child to
cancel or application-checkpoint within its declared bound. `Drain` closes new
admission while eligible obligations complete or migrate. The root ledger alone
does not stop a process, close a socket, erase a file, or prove cleanup; the
operator surface must show child acknowledgement, residual observed consumers,
deadlines, and any declared obligation consequence. Reconciliation verifies the
post-pause or post-drain state.

## Abuse, privacy, and operational consequences

- Minimum useful allocations plus per-role count, mutation, retry, queue, and
  proof-work limits prevent tiny reservations from exhausting durable state.
- Untrusted callers cannot choose physical-domain identity, observation results,
  protected floors, root generations, or delegation commitments without local
  authority verification.
- Admission and OS controls must cover pending/staging work, repair scratch,
  backups, metadata, packet/connection pressure, and failure cleanup rather than
  only the advertised payload size.
- A compromised contributor/root administrator can lie, disable enforcement,
  run a second root, pledge capacity elsewhere, or tamper with observations.
  Overlapping stress/audit evidence, conservative policy, quarantine, and any
  future bounded bonds reduce consequences; they do not prove honest hardware.
- The root may observe local role, schedule, process, device, and aggregate usage
  metadata. It receives no content plaintext, room identifiers, content keys,
  object semantics, wallet secrets, or general network destination authority.
  Logs and dashboards use local opaque references and bounded aggregates.
- Backup and restore must fence duplicate installation identities, authenticate
  the exact generation, and reconcile the restored host before writes. A copied
  ledger must not make two machines one physical allocation domain.
- Migrations use expand/contract compatibility, a verified backup, explicit
  irreversible markers, and forward recovery. Old unit semantics are never
  reinterpreted in place.

## Alternatives considered

### Independent ledger per role

Rejected. It cannot safely represent shared disk, uplink, accelerator, power, or
foreground headroom and makes cross-role overbooking the default.

### Trust OS metrics without durable reservations

Rejected. Metrics are observations, not atomic claims, and lose accepted
obligations across restart. OS controls are still required as enforcement behind
the durable admission decision.

### Static quotas with no reconciliation

Rejected as the complete design. Static ceilings are useful safety bounds but do
not account for surviving processes, files, sockets, delegated work, or changing
host capacity.

### Global consensus or a blockchain for host admission

Rejected. A remote ledger cannot observe local physical truth, adds latency and
availability dependencies, and would violate the separation between messaging,
local resource safety, and future economic clearing.

### Hardware attestation as proof of non-pledging

Deferred as an optional evidence source. It can add supply-chain, privacy, and
operator assumptions and still does not prove global non-outsourcing or future
availability. The base design remains honest about this limit.

## Current M0 evidence and gaps

The current [resource-ledger crate](../../crates/resource-ledger/README.md)
already exercises these local properties:

- thirteen typed resource dimensions, checked arithmetic, half-open windows,
  protected headroom, overlap accounting, and generation compare-and-swap;
- explicit `Active`, `Delegated`, and `Released` states with one-use
  idempotency/delegation bindings;
- admission closed until bounded initial and restart reconciliation;
- create-only genesis, existing-only open, and optional exact-tip verified open;
- complete synced successor snapshots, protected frame lengths, torn-tail versus
  corruption distinction, hard record/journal limits, and exclusive local store
  ownership; and
- tests for collisions, overbooking, restart, corruption, rollback-tip mismatch,
  delegated non-rebooking, and reconciliation failure atomicity.

It does not provide the host-observation adapter, OS reservation/cancellation,
cross-process contributor service, clock source, periodic drift reconciliation,
specialized storage/provider ledgers, authenticated recovery implementation,
compactor, mobile integration, external coordination, or proof that declared
hardware and link identities are honest. Its local checksum chain is not
cryptographic or independently rollback-resistant.

No current test, `LedgerRecoveryTip`, reservation, or delegation authorizes a
live service, economic reward, or production capacity claim.

## Acceptance gates

This ADR remains proposed, and no production support claim may rely on it until
all applicable gates pass:

1. Publish versioned machine-readable `InstallationResourceLedger`, root
   reservation, observation, delegation, policy, recovery-tip, and epoch-
   transition schemas with canonical positive/negative/cross-version vectors.
2. Model-check or property-test conservation for every resource dimension,
   overlapping window, child subdivision, release/expiry, integer boundary,
   replay, and concurrent compare-and-swap ordering.
3. Demonstrate one exclusive local owner across processes and crash at every
   reserve, delegate, reconcile, pause/drain, checkpoint, and compaction boundary.
4. Build the Linux host-observation/enforcement adapter and test filesystems,
   sparse/reflink/deduplicated data, processes, sockets, devices, accelerators,
   cgroups or equivalents, rate limits, hot-plug, clock/boot transitions, and
   scanner failure.
5. Simultaneously stress storage, relay/media, repair/audit, compute,
   verification, staging, and hard reservations through different local
   identities, domains, schedulers, and child processes without exceeding a root
   dimension or protected floor.
6. Prove every acknowledged child allocation has a durable root ancestor, child
   maxima cannot exceed it, exact retries are stable, and no handback or crash
   permits rebooking the same capacity.
7. Pass stale/duplicate restore, missing/corrupt/rolled-back journal, conflicting
   recovery tip, disk-full, quota exhaustion, migration, and externally
   authenticated compaction tests.
8. Show pause and drain meet declared deadlines and reconciliation finds every
   residual donated process, socket, transfer, file allocation, reservation,
   checkpoint, and device allocation.
9. Publish privacy-minimized metrics, support-bundle redaction, backup/restore,
   incident, and manual recovery procedures.
10. Run malicious-host and hidden-second-root fixtures and document the measured
    detection limits without a unique-hardware or global non-pledging claim.
11. Complete independent security, privacy, operations, and abuse review and
    remediate findings before a production-capacity label.

## Moratoria

This proposal does not lift either independent moratorium.

- The crypto-economic moratorium continues to prohibit a live or transferable
  token, economically valuable reward/faucet, production wallet, validator
  network, auction, slashing contract, bridge, cash path, custom production
  circuit/MPC/randomness protocol, or public market. Root reservations and M0
  receipts are valueless local safety fixtures.
- The workload-safety moratorium continues to permit only local synthetic or
  narrowly reviewed fixed-runner fixtures and prohibits external anonymous job
  intake, requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning.

Lifting one moratorium would not lift the other or prove physical capacity.

## Open questions

- What stable installation/boot identity and monotonic-clock construction works
  across reinstall, sleep, dual boot, VM migration, and restore without becoming
  a portable tracking identifier?
- Which Linux observation and enforcement mechanisms are required, and which
  remain optional evidence, for each resource dimension?
- How should dynamic capacity and protected floors change without invalidating
  already accepted child obligations?
- What exact child handback proof permits early release while preserving replay,
  crash, and ambiguity safety?
- Which minimum replay commitments survive bounded epoch compaction?
- How are multiple genuine physical pools on one host represented without either
  double counting shared bottlenecks or forcing unrelated hardware into one
  failure domain?
- Which parts of the design can be reused safely on GrapheneOS, Android, and
  Apple given their background and resource-observation limits?

Related requirements are in the [master plan](../../MASTER_BUILD_PROMPT.md),
[operations](../OPERATIONS.md), and [testing plan](../TESTING.md).
