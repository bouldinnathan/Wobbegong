# Research index and evidence policy

Wobbegong's design research is maintained in several source-backed documents.
This index records their scope, snapshot date, adopted lessons, and review
rules. A dated observation is evidence for a design decision, not a guarantee
that a vendor, platform, law, price, API, or project still behaves the same way.

## Canonical research records

| Record | Snapshot | Scope |
| --- | --- | --- |
| [`RESEARCH_AND_DESIGN_FIXES.md`](../RESEARCH_AND_DESIGN_FIXES.md) | 2026-07-26 | Discord, TeamSpeak, Mastodon/ActivityPub, legal/safety realities, multi-transport/import limits, Sia-inspired capacity, I2P participation, key/data separation, and the selected technical baseline |
| [`TRANSPORT_AND_IMPORT_MATRIX.md`](../TRANSPORT_AND_IMPORT_MATRIX.md) | 2026-07-26 | Twelve requested transport/import options, supporting native paths, policy/API limitations, metadata, route capability, and release gates |
| [`COOPERATIVE_CAPACITY.md`](COOPERATIVE_CAPACITY.md) | 2026-07-27 | Sia-, I2P-, and BOINC-inspired storage, relay, repair, media-edge, compute, accounting, simulations, and scaling boundaries |
| [`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md) | 2026-07-27 | Tailscale, Golem, Sia, Zcash, Monero, Render, Akash, privacy/operations lessons, and the selected fixed-supply shielded market direction |
| [`KEY_DATA_SEPARATION_AND_RECIPROCITY.md`](KEY_DATA_SEPARATION_AND_RECIPROCITY.md) | design companion; federation override dated 2026-07-27 | Custody separation, guarded recovery, evidence labels, physical and accounting limits, strict personal storage match, and legacy economic threat-model material |
| [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md) | constraints rechecked 2026-08-02 | Linux/GrapheneOS/Android/Apple delivery gates and current GrapheneOS, broader Android, Apple, and UnifiedPush constraints |
| [`ADR 0010`](adrs/0010-i2p-pattern-relay-selection.md) | I2P sources rechecked 2026-08-02 | Proposed use of tunnel-pool, local-observation, bounded-exploration, and user-set bandwidth patterns without claiming native I2P anonymity or copying version-specific constants |

The master build plan incorporates these records but does not erase their
snapshot dates. When a maintained specification and an older research passage
conflict, the accepted ADR and current implementation-status documents govern.
In particular, ADR 0003 supersedes the older typed/vintaged federation economy,
and ADR 0004 fixes the platform delivery order.

## Evidence standard

Use evidence in this order:

1. standards and protocol specifications;
2. official source, API, policy, platform, and legal publications;
3. peer-reviewed research and independent audits;
4. reproducible measurements and source-code behavior; and
5. community reports only as examples of pain or failure, never as prevalence
   estimates.

For every unstable fact, record the source, access/review date, exact claim it
supports, and implementation decision that depends on it. Re-check before a
spike, release, policy submission, or support claim. Do not copy a search-result
summary when a primary source exists.

Security and privacy marketing terms are not evidence. “E2EE,” “zero
knowledge,” “decentralized,” “anonymous,” “trustless,” “proof of storage,” and
“hardware backed” require an exact protocol, threat model, implementation,
measurement, and failure boundary.

## Competitor and ecosystem lessons

### Discord

Retain low-friction invitations, persistent communities, expressive media,
voice, screen sharing, and a rich integration experience. Avoid mandatory
central custody, ambient bot access, unclear E2EE boundaries, vendor-only
hosting, and licensing or upload limits imposed on self-hosters.

Design response: native endpoint encryption, portable identity, replaceable
homeservers and carriers, capability-scoped bots, local export/import, and no
self-hosted user/room/slot licensing caps.

### TeamSpeak

Retain operator control, low-latency relayed voice, local identity concepts,
and self-hosting. Avoid single-server isolation, proprietary slot licensing,
fragile recovery, fragmented text/add-on behavior, and assumptions that its
query/plugin APIs offer general client or media integration.

Design response: a federated native protocol, reviewed media E2EE, stable
extension contracts, signed packages, truthful platform features, and only
documented/version-tested TeamSpeak import/carrier roles.

### Mastodon and ActivityPub

Retain federation, local governance, portability intent, and open APIs. Do not
use ActivityPub as the sole private-message security, room-state consistency,
portable identity, or real-time voice protocol.

Design response: ActivityPub can publish explicit public profiles and
announcements; private Wobbegong identity, restricted rooms, history, and media
remain in the native protocol. Migration claims distinguish native signed root
continuity from what generic ActivityPub peers may ignore.

### Tailscale

The useful pattern is separating a replaceable coordination/control plane from
encrypted peer data paths, with NAT traversal and relays as fallback. This does
not remove metadata, endpoint compromise, or the need for explicit identity and
policy authority.

Design response: keep project-operated discovery/rendezvous/relay optional,
authenticate every route decision, offer direct/relay alternatives, and never
make the coordination service a content-key holder.

### Signal and Proton

Strong application encryption still coexists with platform push, account
recovery, abuse response, metadata, key consistency, operational availability,
and legal obligations. Provider statements must be read as scoped claims, not
proof that all endpoints and metadata are private.

Design response: opaque/minimal push, no phone number in the base protocol,
explicit recovery modes, witnessed key consistency, replaceable services,
metadata inventories, and honest endpoint/recipient limitations.

### Sia

Useful ideas include encrypted erasure-coded placement, leases/contracts,
audits, local host scoring, repair, and parallel retrieval. A blockchain is not
needed for messages, and a sampled storage proof does not prove unique disk,
operator independence, current full retrieval, or future availability.

Design response: keep messaging off-ledger; use independently assigned opaque
storage, physical reservations, maturity/holdback, unpredictable audits plus
timed retrieval/reconstruction, repair reserve, and strict same-credential
quality-preserving 1:1 personal storage accounting.

### I2P

Useful ideas include explicit user-bounded shared bandwidth, purpose-specific
tunnel pools, locally observed peer performance, exploration among qualified
peers, and conservative congestion signals. More routers do not make every
flow faster; slow hops, demand, overhead, churn, and reachability matter.

Design response: one consented installation link ceiling, lane-specific pools,
measured positive selection, short-lived offers, local path profiles, bounded
standby/fanout, and a net-capacity claim only when confidence-bounded useful
supply exceeds demand plus overhead.

### BOINC, Golem, Render, and Akash

Distributed compute needs exact workload classes, compatible resources,
scheduling, sandboxing, data policy, checkpoints, and application-specific
validation. Market matching or a signed job does not make requester code safe,
and redundant computation solely for reward is waste.

Design response: fixed reviewed runners/parsers, independent runtime-policy
authority, installation-wide physical reservations, two-phase scheduling,
explicit plaintext recipients, complete checkpoints, useful verification, and
no external arbitrary/private-AI work under the workload-safety moratorium.

### Zcash, Monero, and zero-knowledge systems

Shielded commitments, confidential values, one-use nullifiers, scoped viewing,
and supply proofs are relevant to a privacy-first capacity market. They do not
automatically provide permissioned finality, service verification, auction
privacy, metadata anonymity, or forced uniform selection from the complete
current unspent set.

Design response: one mandatory-shielded fixed supply, service escrows and taxes,
purpose-bound nullifiers, mature permissioned finality, independent complete-
state anchors, scoped disclosures, and a queue when the system pool is empty.
Private uniform reclamation remains disabled pending a separate reviewed live-
set/selection construction.

## Cross-cutting conclusions

- The product is a local-first encrypted overlay with optional homeservers and
  replaceable direct, relay, anonymity, platform, and store-forward paths—not a
  pure full mesh or mandatory global service.
- Native content is encrypted before a carrier, but every carrier still leaks a
  documented subset of timing, size, address, account, and routing metadata.
- Import is a local authorized plaintext transformation, not a hidden bridge;
  it preserves provenance, original security, and incompleteness.
- Useful capacity is measured after demand, redundancy, repair, audit,
  scheduling, validation, and protocol overhead. Accounts and idle offers add
  no useful supply.
- Personal cooperative durability is nontransferable verified 1:1 provider
  byte-time. The optional common federation token is a best-effort market claim,
  not physical storage or guaranteed compute.
- Federation and E2EE distribute roles; they do not remove moderation, privacy,
  copyright, child-safety, app-store, node-operator, or lawful-process duties.
- Open source improves auditability and replaceability but is not itself proof
  of security, privacy, decentralization, or legal compliance.

## Research backlog

Before Phase 0 exits, produce or refresh:

- measured client architecture spikes on the required platform order;
- reviewed endpoint crypto, MLS/history, media E2EE, QUIC/WebRTC, secure-storage,
  and permissioned-finality library comparisons;
- NAT traversal, relay privacy, Tor/I2P performance, DHT eclipse/privacy, and
  carrier-conformance measurements;
- real storage proof/retrieval/repair, provider collusion, correlated exit, and
  fixed-cost state-exhaustion experiments;
- fixed-runner CPU/GPU isolation, checkpoint, validation, and workload privacy
  reports;
- common-supply formal models, shielded wallet/proof feasibility, private market
  leakage/correctness, validator economics, and anchor recovery analysis;
- platform, accessibility, battery/thermal/background, installer, and update
  studies; and
- deployment-specific privacy, moderation, legal operations, licensing,
  sanctions/export, and app-store review.

Every research output names its decision owner, reviewed alternatives, source
dates, open uncertainties, required reproducer or vectors, and the ADR or gate
it informs. A research spike does not itself lift either moratorium or create a
production support claim.
