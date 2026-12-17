# ADR 0010: I2P-pattern native relay selection

- Status: proposed
- Date: 2026-08-02
- Source review: 2026-08-02 against the linked official I2P documentation;
  I2P itself cautions that implementation-specific peer-selection details vary
  by implementation/version, so this proposal adopts patterns rather than
  copying current constants

## Context

Wobbegong needs optional native relay paths that can use explicitly contributed
bandwidth without becoming an open proxy, global reputation system, or promise
that every new account improves the network. Relays must serve different lane
and privacy requirements, adapt to congestion and churn, explore new capacity,
and preserve foreground/control/audio resources.

I2P supplies useful patterns rather than a protocol to copy wholesale:

- users bound shared bandwidth;
- destinations maintain local tunnel pools rather than one global route;
- peer selection uses locally observed profiles and bounded exploration; and
- tunnels are short-lived and rebuilt rather than permanent global paths.

Wobbegong also needs stricter explicit contribution consent, typed physical
reservations, destination-scoped capabilities, lane-specific behavior, and
honest metadata labels. A native Wobbegong multi-hop relay is **not** I2P and
does not inherit I2P's anonymity analysis, cover traffic, netDB behavior, or
threat model. Using I2P through a local router/SAM adapter remains a separate
optional carrier design described in [transports](../TRANSPORTS.md).

The current `wobbegong-relay-pool` crate implements bounded local offer,
measurement, reservation, delivery-evidence, and recovery state. It does not
discover peers, compose tunnels, select paths, forward packets, enforce a
destination capability, measure the network, or provide anonymity. This proposal
defines the missing selection contract without reclassifying that M0 fixture as
a relay service.

## Proposed decision

If accepted, Wobbegong will adapt I2P's tunnel-pool and locally observed peer-
selection patterns into endpoint-local, lane-specific native relay pools.

Each `TunnelPool` will be local to one endpoint and keyed by an exact:

- destination capability and contact/session epoch;
- service lane;
- privacy requirement and permitted route family;
- local routing-policy generation; and
- bounded lifetime.

The pool will contain candidate offers, qualified observations, primary leases,
bounded exploratory leases, and at most the policy-authorized warm successors.
It will not be published as a portable profile, room member list, global relay
ranking, or federation-consensus object.

Selection will be random within locally qualified performance tiers, subject to
hard compatibility and diversity constraints. A bounded exploratory fraction
will test new or under-observed candidates with low-risk, quota-limited traffic.
Self-advertised positive performance will never improve selection weight.

## Separation from I2P carrier use

Two different paths must remain visible and independently configurable:

1. **I2P carrier:** an endpoint uses a separately installed or reviewed I2P
   implementation through a constrained local router/SAM binding. Wobbegong
   treats the overlay as an untrusted carrier and relies on its documented
   behavior and current implementation.
2. **Native cooperative relay:** Wobbegong composes destination-scoped hops from
   explicitly opted-in `RelayOffer`s and enforces its own reservations,
   forwarding capabilities, path wrappers, and local selection policy.

A `PrivacyClass::AnonymityOverlay` label or an I2P-shaped tunnel length does not
prove that a native path is anonymous. The UI and API must say which carrier or
native path is actually in use and what each adjacent participant can observe.

## Offer and discovery boundary

A `RelayOffer` is a short-lived authenticated eligibility hint. It declares a
role-local offer identity, effective operator and observed failure-domain
buckets, installation-root physical-link commitment, generation, maximum
offered throughput, protected headroom, enabled lanes, route exposure class,
and expiry.

Offer publication contributes zero useful capacity and earns nothing. Discovery
may combine retained known-good peers, verified introductions, manual/QR
bundles, multiple operator-selected rendezvous services, bounded signed DHT
hints, and Tor/I2P rendezvous. Each source is independently disableable and no
one source may satisfy an entire diversity requirement or control the complete
routing view.

Discovery records must be signed, short-lived, replay-safe, size-bounded, and
cheaply rejectable before proof or dialing work. Private records use capability-
derived rotating lookup material and reveal no room name, portable identity,
contact graph, content hash, message history, or content key. A peer record may
not cause unsolicited third-party dialing.

## Qualification and local path health

An offer becomes eligible for ordinary traffic only after current independent
observation authenticates the exact offer generation and establishes a
conservative lower bound. Qualification policy names its observer/fault
assumptions, freshness, latency, loss, reachability, and proof bounds. The relay
cannot be its own independent observer.

Endpoint-local `PathHealth` records may include:

- acceptance and rejection/constrained state;
- delivered throughput lower bound and path bottleneck;
- RTT, jitter, loss, queueing, and deadline misses;
- reachability class, observed uptime, failure, and recovery;
- build, handshake, cancellation, and close results; and
- observation time, expiry, route generation, and evidence provenance.

Positive state requires delivered or independently measured behavior. A relay's
own “fast,” “available,” or “unconstrained” flag is never positive evidence.
Authenticated `constrained` or `rejecting` state may derate or remove a candidate
because ignoring it would increase overload; it cannot raise reputation later.

Health is encrypted local state with bounded retention and decay. It is not a
transferable score, identity credential, moderation signal, token balance,
validator weight, or proof of operator independence. Sharing detailed histories
would create tracking, retaliation, and gaming risks.

## Candidate eligibility and selection

Before selection, a candidate must satisfy all hard filters:

- fresh offer generation and nonexpired qualification evidence;
- requested lane, payload/packet shape, and route-family compatibility;
- privacy requirement without fallback or downgrade;
- destination-scoped next-hop capability and return-routability policy;
- available installation-root reservation for the exact interval and maximum;
- local/operator policy, abuse state, version, and jurisdiction constraints;
- no path loop, repeated hop, forbidden role collision, or exceeded depth;
- per-source, operator, failure-domain, prefix, ASN, region, implementation, and
  correlated-failure ceilings selected by policy; and
- bounded dial/build attempts, fanout, retries, proof work, and queue space.

Different keys, IP addresses, ASNs, regions, or discovery sources are imperfect
signals, not proof of separate people, machines, uplinks, or operators. Nodes
that cannot be distinguished under available evidence count as one conservative
bucket. If policy-compliant diversity is unavailable, selection degrades or
fails rather than silently relaxing the policy.

Eligible candidates are assigned to locally defined performance tiers using
conservative lower bounds and lane SLOs. Selection is randomized within the
best permitted tier rather than deterministically choosing one globally fastest
relay. Policy may spread use across qualified buckets to reduce capture and
overload, but may not give positive weight to identity count, claimed bandwidth,
token balance, or unverified popularity.

The exact randomization and weighting require a machine-readable policy and test
vectors before acceptance. Selection randomness is local load distribution, not
consensus randomness, economic lottery randomness, or a production
cryptographic beacon.

## Bounded exploration

Each pool may reserve a small configured fraction of build attempts and low-risk
traffic for new or under-observed candidates. Exploration must have independent
ceilings for bytes, packets, connections, time, concurrent paths, proof work,
and per-source/operator exposure.

An exploratory relay cannot carry identity recovery, membership change, safety
reports, high-value control, or the only copy of an unacknowledged operation
until the relevant qualification gate passes. Failure, manipulation, or silence
reduces the local candidate state without creating portable negative reputation.
Repeated identity creation cannot multiply exploration share because budgets are
also bucketed by the available operator/link/prefix/source evidence.

Exploration stops first during load, abuse, privacy uncertainty, or protected-
lane pressure.

## Tunnel lease and route composition

A `TunnelLease` binds:

- pool/policy generation, destination capability, lane, privacy class, and
  path/session epoch;
- an ordered acyclic hop list and fresh path-local handles;
- minimum, target, and maximum throughput plus byte, packet, duration,
  connection, hop/depth, retry, and standby ceilings;
- one purpose-bound parent accounting authorization;
- one delegated installation-root `RelayReservation` per hop before traffic;
- start, expiry, renewal/build deadline, and terminal state; and
- metadata exposure and failure/degradation behavior.

For any path, usable throughput is bounded by its slowest qualified/reserved hop.
It is never the sum of hop offers. Every hop, retry, duplicate, FEC byte, probe,
and standby transmission consumes the same hidden parent budget lineage and is
counted in overhead/amplification. Child maxima cannot exceed the parent.

A relay receives only predecessor/successor path handles, authorized lane,
quota, expiry, and forwarding material. The next hop is capability-bound; the
relay cannot choose arbitrary hosts, ports, protocols, or Internet destinations.
Loop prevention, hop authentication, return routability, anti-amplification,
connection/packet/byte/CPU/memory/queue limits, and egress policy are enforced
before substantial forwarding.

## Lane policy

The initial target policy is deliberately different by lane:

- `CONTROL` and `TEXT/EVENT` may use one or two native relay hops and one bounded
  warm successor; Tor or I2P is a separately selected privacy carrier.
- `AUDIO` prefers direct delivery or one measured low-latency relay with a
  bounded successor. Late frames expire.
- `VIDEO_BASE` and `VIDEO_ENHANCEMENT` use direct paths or the separately
  authorized protected-media/SFrame topology, not a generic native multi-hop
  tunnel.
- `USER_BLOB` and `CACHE` prefer authorized resumable block transfer/swarm paths;
  a circuit is for bounded bootstrap or fallback.
- `AUDIT/REPAIR` uses spare capacity except for a separately declared critical-
  repair floor near durability danger.
- `COMPUTE_SPOT` is optional and is shed before protected communication.

The current relay crate models only `Control`, `Event`, and `UserBlob`. Adding
audio, video, cache, repair, or compute lanes requires new schemas, scheduling
and failure semantics, resource integration, and tests; an enum addition is not
runtime support.

## Lease rotation and failover

Lease lifetimes are short, bounded, and jittered within policy so a relay cannot
force permanent affinity and clients do not rotate in a synchronized wave.
Renewal requalifies the exact offer generation and creates fresh handles,
session/nonce space, outer wrapping, reservations, and expiry.

Make-before-break is permitted only within the explicit standby and duplicate
budgets. A successor must pass compatibility, privacy, authentication, capacity,
and path-safety checks before traffic moves. The endpoint reuses only the already
safe inner ciphertext; each copy receives fresh path protection. Application
event IDs provide endpoint-level deduplication after authenticated reassembly.

A carrier acceptance is not recipient delivery. UI states distinguish building,
qualified, active, constrained, successor ready, migrating, failed, expired,
carrier accepted, and device acknowledged. If no permitted path survives, work
stays in its bounded encrypted queue or expires; the client does not downgrade.

## Consent, abuse, privacy, and operations

Native relay participation is separately opted in and starts `Off`. The local
operator selects lanes, communities/public scope, upload share, protected
foreground reserve, daily/monthly transfer, schedule, network/power conditions,
connections, packets, CPU/memory, and immediate pause/drain behavior. Remote
policy and software updates may derate, never silently raise or broaden, consent.

Every physical relay reservation descends from the one installation-wide root
defined by the proposed
[resource-accounting ADR](0009-installation-resource-accounting-and-reconciliation.md).
Foreground/control/audio floors preempt optional contribution. A relay offer is
withdrawn or marked constrained when current headroom falls; already accepted
obligations follow their declared drain/terminal policy.

The design must resist:

- Sybil offers, fake link identities, colluding observers, self-measurement, and
  just-in-time borrowing of another path;
- DHT/rendezvous eclipse, malicious introductions, route capture, deterministic
  fastest-peer concentration, and exploration farming;
- reflection, amplification, arbitrary dialing, port scanning, open-proxy use,
  complaint laundering, and unbounded egress;
- tiny-offer/probe/reservation state exhaustion, proof amplification, retry
  storms, slowloris behavior, and synchronized lease churn;
- replay, stale generations, time/authority rollback, conflicting terminal
  outcomes, and restart loss; and
- traffic-analysis claims that confuse peer-IP hiding, multi-hop routing, Tor,
  I2P, or padding with anonymity against a global observer.

Relays still observe adjacent endpoints or route handles, timing, lane, sizes,
loss, quota, expiry, and failure behavior. Colluding hops or an observer at both
ends may correlate traffic. Local selection and path-health logs therefore use
rotating opaque identifiers, bounded cardinality/retention, access control, and
no content, room, filename, portable identity, or stable cross-route event ID.

`Pause` rejects new relay work immediately and cancels or safely checkpoints
active contributed forwarding within the disclosed deadline. `Drain` rejects
new leases while eligible accepted leases close or migrate. The dashboard shows
offers, qualified lower bounds, reservations, actual bytes, overhead,
amplification, failures, exploration, and residual sockets without exposing
social graphs or semantic destinations.

## Capacity claim

For each lane and measured cohort, Wobbegong may claim positive marginal relay
capacity only when:

```text
LCB(delta reachable qualified useful supply)
  > UCB(delta payload demand
        + discovery/probe/hop/standby/retry/FEC/churn overhead)
```

and the lane SLO still passes. Account, offer, or relay count is never the
numerator. A suspended phone, unreachable peer, unmeasured offer, or contributor
whose own demand exceeds useful supply can make the cohort neutral or negative.

## Alternatives considered

### Require I2P for every relayed path

Rejected. I2P remains a valuable optional privacy carrier, but it cannot replace
lane-specific direct/WebRTC paths, local community relays, storage transfer, or
the project's own consent and physical-accounting requirements. It also creates
a mandatory external dependency.

### Claim native multi-hop relays are an anonymity network

Rejected. Wobbegong does not implement I2P's complete protocols, cover behavior,
peer population, research history, or threat model. Native paths receive only
precise peer-hiding and metadata labels supported by measurement.

### Select the globally fastest or highest-ranked relay

Rejected. A portable global score leaks history, centralizes traffic, rewards
gaming, amplifies false observations, and makes capture easier. Path evidence is
local, expiring, and purpose-specific.

### Pure uniform selection over every advertisement

Rejected. It gives malicious, unreachable, or incompatible Sybils equal access
to protected traffic. Randomness applies only after qualification and hard
filters, with a separately bounded exploration path.

### Token-, stake-, identity-, or node-count weighting

Rejected. None proves bandwidth, reachability, independence, or correct
forwarding; all would couple relay selection to economic or identity capture.

### One permanent relay per contact

Rejected. It creates stable metadata, correlated failure, overload, capture, and
poor recovery. Bounded short leases and compatible successors are required.

## Current M0 evidence and gaps

The current [relay-pool crate](../../crates/relay-pool/README.md) demonstrates:

- authenticated bounded `RelayOffer` records in `Control`, `Event`, and
  `UserBlob` lanes, with declared operator/link/failure buckets and expiry;
- zero supply from an offer alone, independent fresh lower-bound measurement,
  quorum/fault-bound qualification, self-measurement rejection, and exact
  physical-link-ID deduplication;
- privacy-class checks, one-use funded and installation-root reservation hooks,
  overlapping-capacity accounting, and end-exclusive windows;
- bounded independently accepted delivery evidence and one provisional receipt;
- authenticated time/authority-epoch fences, offer requalification, retained
  replay records, and hard state limits; and
- exclusive crash-safe `RelayPoolStore` recovery with local-unanchored and exact-
  tip-verified modes.

Its verifier traits are injected boundaries, not implementations of signatures,
host/link truth, external finality, or network measurement. Its declared
`AnonymityOverlay` class does not connect to I2P or prove anonymity.

The crate has no `TunnelPool`, `TunnelLease`, endpoint-local `PathHealth`, path
selector, randomized tier selection, exploration controller, DHT/rendezvous,
route handshake, packet forwarder, destination capability, share controller,
fair scheduler, NAT traversal, multipath failover, or application deduplication.
Receipts are provisional and valueless. Different declared link IDs are not
proof of different physical uplinks or operators.

## Migration and compatibility

The M0 `RelayPool`, `RelayOffer`, `RelayMeasurement`, `RelayReservation`, and
store snapshots remain unstable local evidence. This proposal does not silently
reinterpret them as the public tunnel protocol.

Implementation must introduce versioned `RelayPoolPolicy`, `TunnelPool`,
`TunnelLease`, `RelayAssignment`, endpoint-local `PathHealth`, destination-
capability, and path-terminal schemas. Existing M0 records may be imported only
through an explicit bounded migration that preserves generations, one-use sets,
reservations, time fences, and “provisional/valueless” status. Unknown or
incompatible state fails closed.

Rollout should begin in shadow selection with synthetic/local relay fixtures,
then opt-in Linux test nodes. Shadow results cannot send user traffic or earn
value. Rollback is permitted only while stored schemas and path/session safety
remain compatible; an old selector cannot reopen a privacy downgrade or replay
window.

## Acceptance gates

This ADR remains proposed, and no native relay support claim may rely on it until
all applicable gates pass:

1. Publish the machine-readable schemas above with canonical positive,
   negative, boundary, replay, downgrade, and cross-version vectors.
2. Specify and independently review the exact qualification, tiering,
   randomization, exploration, diversity, decay, expiry, and negative-signal
   algorithms; prove input ordering cannot bias equivalent selections.
3. Simulate false high-bandwidth/reachability offers, colluding observers,
   eclipsed discovery, correlated bottlenecks, churn, and at least 100,000 Sybil
   identities. Claims add no positive weight before independent evidence, and
   exploration remains within every bucket and resource cap.
4. Show one slow hop bounds the path, every hop/standby/retry/copy consumes its
   root and parent budget, and no child allocation, close/refund, or crash can
   multiply capacity.
5. Pass arbitrary-dial, port-scan, loop, reflection, return-routability,
   amplification, packet/byte/connection/CPU/memory/queue, retry, and open-proxy
   adversarial tests before any public listener.
6. Demonstrate direct, one-hop, policy-selected two-hop, warm-successor,
   constrained, failed-successor, and all-route-unavailable behavior for each
   eligible lane without nonce reuse, correlation-identical outer copies,
   duplicate application, or privacy downgrade.
7. Capture traffic and inspect logs at endpoints, relays, rendezvous, and
   operators; publish the exact metadata allowlist and fail tests on content,
   keys, room/filename semantics, portable identities, or stable cross-route
   handles.
8. Integrate the installation root and OS enforcement. Saturation, foreground
   load, metering, schedule, power/thermal changes, pause, and drain must derate
   or stop contribution without violating protected control/audio floors.
9. Measure per-lane useful supply, demand, overhead, amplification, latency,
   loss, churn, and confidence on reproducible topologies. Report neutral and
   negative cohorts rather than only successful runs.
10. Test corrupt/stale/rolled-back stores, offer/authority rotation, migration,
    quota exhaustion, restart, duplicate restore, and bounded compaction.
11. Complete independent protocol, security, privacy, DDoS/abuse, and operations
    review and remediate findings.

Actual I2P carrier support has separate SAM/router, netDB failure, traffic,
policy, packaging, and platform tests. Passing native-relay tests cannot be used
as evidence that the I2P adapter works, or vice versa.

## Moratoria

This proposal does not lift either independent moratorium.

- The crypto-economic moratorium continues to prohibit a live or transferable
  token, economically valuable reward/faucet, production wallet, validator
  network, auction, slashing contract, bridge, cash path, custom production
  circuit/MPC/randomness protocol, or public market. Offers, measurements,
  reservations, path health, and current receipts remain valueless fixtures.
- The workload-safety moratorium continues to permit only local synthetic or
  narrowly reviewed fixed-runner fixtures and prohibits external anonymous job
  intake, requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning. A relay capability may not be used to smuggle prohibited work.

Lifting one moratorium would not lift the other, establish relay anonymity, or
prove physical-link independence.

## Open questions

- What exact qualified-tier and within-tier randomization balances capture,
  overload, latency, and deterministic testability without a global reputation?
- What exploration fraction and traffic classes are safe for a friends-scale
  bootstrap, and how does it adapt without becoming Sybil-controlled?
- Which observer topology and fault assumptions are necessary for initial
  qualification, and when is endpoint-local delivery history sufficient?
- Which operator/prefix/ASN/region/source correlations are useful enough to keep
  despite their privacy, NAT/CGN, VPN, and false-classification costs?
- What lease-length and jitter distributions avoid both stable correlation and
  synchronized churn?
- How much standby capacity is reserved versus built on demand for each lane?
- Should policy-selected two-hop native paths be enabled in the first pilot, or
  should the initial runtime remain one-hop while the schemas retain bounded
  composition?
- How long may encrypted local path health survive contact deletion, account
  removal, or incident preservation requirements?

Related requirements are in the [master plan](../../MASTER_BUILD_PROMPT.md),
[transport/import research](../../TRANSPORT_AND_IMPORT_MATRIX.md),
[cooperative-capacity specification](../COOPERATIVE_CAPACITY.md), and
[operations](../OPERATIONS.md).

I2P patterns referenced by the proposal:

- [Tunnel routing and pools](https://i2p.net/en/docs/overview/tunnel-routing/)
- [Peer profiling and selection](https://i2p.net/en/docs/overview/peer-selection/)
- [Bandwidth sharing](https://www.i2p.net/en/docs/guides/router-console-config/)
- [Performance limits](https://i2p.net/en/docs/overview/performance/)
