# Operations

## Status and safety boundary

This document is the target operator contract for Wobbegong deployments. It is
not a deployment guide for working services.

The repository currently contains pre-alpha Rust foundations, tests, synthetic
hosts, and one local-only contributor-control CLI. It has no production client,
homeserver, API gateway, network listener, database schema, queue worker,
carrier daemon, resident contributor daemon, container image, Compose stack,
installer, migration runner, backup command, or signed release pipeline. The
contributor CLI only persists modeled consent/caps/lifecycle state; it launches
no process and opens no network path. Passing `cargo test` is not evidence that
a deployable network exists. Operators MUST NOT expose current crates as public
services.

The compact/scale-out metadata, immutable-blob, transactional-outbox,
migration, backup/restore, and fencing contract is proposed in
[`ADR 0015`](adrs/0015-storage-engine-blob-and-deployment-topology.md). Its
database, object backend, and deployment tools remain unselected.

Two independent moratoria remain in force in every deployment profile:

- The crypto-economic moratorium forbids live or value-bearing credits, wallets,
  validator networks, rewards, auctions, economic slashing contracts or bond
  slashing, bridges, cash conversion, public markets, and custom production
  cryptography. It does not prohibit the valueless, nontransferable personal
  storage-match failure deduction and appeal state machine described in
  proposed ADR 0005.
- The workload-safety moratorium forbids external anonymous job intake,
  requester-supplied or arbitrary code, private-AI execution, training, and
  fine-tuning. Only local synthetic or narrowly reviewed fixed-runner fixtures
  may be used.

An environment flag, operator role, private deployment, or authorization grant
cannot waive a moratorium. Lifting one does not lift the other.

## Operational principles

A future deployment MUST be self-hostable without a project-operated activation,
license, directory, telemetry, update, wallet, validator, or recovery service.
Compact and scale-out profiles MUST speak the same public protocol and enforce
the same cryptographic and authorization rules.

Defaults MUST be private, bounded, least-privilege, and recoverable. Loss of an
optional external dependency should produce an explicit degraded, read-only,
offline, or queued state rather than bypass validation or silently lose work.

## Deployment profiles

| Profile | Intended use | Required shape | Exposure |
| --- | --- | --- | --- |
| Local development | Protocol and UI work | One host, synthetic fixtures, disposable state | Loopback by default |
| Small community | Friends or one small community | One supported host with durable database and blob storage | Explicit TLS or verified direct setup |
| Split-role community | Higher availability or traffic | API, workers, database, blobs, media, and relays separated | Public endpoints individually enabled |
| Horizontal scale-out | Many communities or heavy traffic | Stateless gateways, durable queues, HA metadata, object storage, and scalable workers | Load-balanced, failure-domain aware |
| Private/offline | No public DNS or intermittent network | Verified contact exchange, local/direct routes, store-and-forward | No mandatory public directory |
| Capacity federation | Future cross-community contribution | Separate placement, evidence, transfer, and clearing roles | Disabled while the crypto-economic gate is closed; compute classes additionally remain disabled while the workload-safety gate is closed |

Profiles change topology, not authority. A small-node operator does not gain
endpoint keys, and a scale-out deployment does not weaken consistency or privacy.

## Service and trust separation

The production design MUST separate these roles logically and, for public or
scale-out deployments, by process identity and credential:

- endpoint client and its identity/content keys;
- homeserver API and authorization enforcement;
- metadata database and ciphertext blob storage;
- bounded asynchronous workers and schedulers;
- carrier, mailbox, relay, rendezvous, and directory adapters;
- TURN/SFU media services;
- importer, connector, bot, and webhook workers;
- contributor daemon and capacity transfer workers;
- placement/repair controller and persistent encrypted placement bus;
- moderation, abuse, security, privacy, and legal operations; and
- any future clearing validator, wallet, or market component, kept disabled and
  isolated from room and endpoint keys.

Each role MUST have its own service account, network policy, credentials,
filesystem access, database grants, resource budget, and audit identity. Combining
roles on a small node MUST be visible in setup and documentation, including the
union of data that the combined process can access. No server role may receive
endpoint content keys merely for convenience.

## One-command small-node target

A supported release SHOULD provide one documented entry point for a fresh small
node, whether implemented with Docker Compose, Podman Compose, or an equally open
path. The target lifecycle is `init`, `preflight`, `up`, `status`, `backup`,
`restore`, `upgrade`, and `down`; these are interface requirements, not commands
present in this repository today.

The entry point MUST:

- generate a versioned configuration and unique credentials without default
  passwords;
- pin compatible images and schema versions and verify signatures;
- bind only to loopback until an administrator completes exposure preflight;
- create durable database, blob, queue, and backup locations explicitly;
- leave federation, relaying, contribution, connectors, and telemetry off until
  separately consented to;
- show exact ports, domains, storage paths, data roles, and resource limits;
- be idempotent or stop with a recoverable explanation; and
- offer a documented migration to split-role and scale-out profiles without a
  protocol fork or destructive re-enrollment.

The scale-out target MUST document replicas, leader or lease ownership, queue
partitions, database and object-store requirements, failure domains, and safe
capacity changes. “Just add replicas” is not a consistency design.

Guided setup MUST cover domain or verified no-DNS mode, TLS, optional mail/push,
storage, federation posture, retention, backups, relay/media, and updates. Route
setup treats direct QUIC/WebRTC, TURN/circuit relays, Tor onion endpoints, I2P
destinations, IRC, ownCloud/WebDAV mailboxes, and optional closed-platform
accounts as independent choices with their own consent, credentials, metadata,
health, policy date, quota, and kill switch. Displaying a choice does not claim
that its adapter is implemented, approved, or currently permitted.

## Configuration and secrets

Configuration MUST use a validated, versioned schema with explicit units and
safe bounds. Unknown critical settings, duplicate keys, invalid combinations,
and unsafe permissions MUST stop startup. Environment variables SHOULD point to
secret material rather than contain large secrets directly.

Secrets MUST be stored in permission-restricted files or a supported secret
manager. Identity roots, TLS keys, database credentials, federation keys,
connector credentials, backup keys, update-signing keys, and future economic
keys MUST be distinct and independently rotatable. Production secrets MUST NOT
appear in images, sample files, command histories, metrics, traces, crash dumps,
or support bundles.

Rotation MUST support overlap, key identifiers, expiry, revocation, and rollback
of the configuration without resurrecting revoked keys. A startup report SHOULD
list secret age and rotation status without revealing secret values.

## Domain, TLS, and bootstrap

Public HTTP, WebSocket, and media endpoints MUST use supported TLS with hostname
verification and an automated or documented manual certificate-renewal path.
Operators MUST receive expiry alerts before service impact. TLS authenticates an
endpoint; it does not replace portable identity or federation authorization.

Public-domain setup SHOULD guide DNS, ACME, reverse proxy, origin validation,
mail/push choices, and separate administrative endpoints. A no-DNS path MUST
also exist for private communities through authenticated QR or manual contact
exchange. It MUST display and verify identity fingerprints rather than asking a
user to trust an IP address or transport certificate as identity.

Network preflight MUST test advertised and observed addresses, NAT behavior,
QUIC/WebRTC reachability, required UDP/TCP ports, TURN credentials, SFU routing,
relay fallback, and optional Tor or I2P adapters. Every adapter MUST show its
credentials, metadata exposure, policy date, health, and kill switch before use.

## Startup, health, and dependency failure

Startup MUST acquire any migration or singleton lease, validate schema and
protocol compatibility, verify durable identities, reconcile journal anchors,
and check required storage before accepting traffic. Missing durable state MUST
NOT cause automatic genesis or identity replacement.

Liveness, readiness, and degraded health are distinct. Readiness MUST remain
false when a process cannot safely enforce authorization, persist accepted work,
or reconcile its authoritative journal. Optional integrations may fail
independently, with their routes disabled and queued work bounded.

Shutdown MUST stop new admissions, publish a draining state, finish or checkpoint
bounded work, release leases, flush durable journals, and report anything left
for replay. Forced restart must preserve idempotency.

## Queues, quotas, and backpressure

All queues MUST be durable where loss changes protocol state and bounded in item
count, bytes, age, retries, CPU, memory, tenant share, federation peer share, and
work class. Capacity MUST be reserved before acknowledgement. Enqueue and effect
operations require stable idempotency keys.

Retry policy MUST use bounded exponential backoff with jitter and an absolute
deadline. Poisoned or invalid work belongs in a size-bounded quarantine or
dead-letter path with safe redaction, not an infinite retry loop.

Backpressure MUST propagate to the admitting boundary. Circuit breakers and load
shedding SHOULD preserve identity recovery, authorization, safety reports,
interactive messages, and live-audio control before bulk history, previews,
imports, repair, and optional contribution. Disk watermarks MUST reserve space
for audit, recovery, and clean shutdown. A peer cannot amplify work across
federation without paying the local admission cost and limits.

A spam emergency mode MAY tighten message-request, invite, join, mention,
preview, attachment, federation, and expensive-effect admission independently.
It is bounded, reasoned, reversible, and audited; it cannot disable export,
appeal, identity recovery, or the protected emergency communication floor.

## Data stores, backup, and restore

The production metadata target is a transactional store such as PostgreSQL.
Ciphertext blobs may use a filesystem or S3-compatible object store. Small-node
alternatives must preserve the same transactions and recovery invariants. Caches
and optional queues are replaceable only when their loss cannot erase accepted
authoritative state.

Backups MUST cover server and federation identity material, versioned
configuration, secret references or sealed secrets, metadata, policy and audit
state, journal anchors, and ciphertext blobs needed by the selected profile.
They MUST NOT contain endpoint content keys. Backup sets MUST be encrypted,
authenticated, generation-labeled, access-controlled, and stored off-host under
a documented retention policy.

Every profile MUST publish an RPO and RTO before beta. Backup success means a
scheduled restore drill has verified database integrity, blob references,
identity continuity, authorization state, anchors, and client reconnect behavior.
An untested archive is not a backup.

A restored server MUST start fenced until it proves it is the authorized
generation. Duplicate restored instances using the same identity MUST be
detected and one side quarantined. Split-brain resolution MUST use leases,
quorum/term state, immutable generations, and reconciliation rules; wall-clock
timestamps or last-writer-wins MUST NOT merge ownership, policy, accounting, or
audit state.

## Migration, update, and rollback

Migrations MUST be versioned, checksummed, resumable where possible, and tested
against representative backups. Online changes SHOULD use expand-and-contract:
deploy readers compatible with both forms, migrate, verify, switch writers, then
remove the old form in a later release.

Upgrade preflight MUST verify free space, backup freshness, schema path,
protocol compatibility, signing trust, and irreversible steps. Scale-out updates
require a canary and mixed-version compatibility window. Irreversible migrations
must be flagged before consent and provide tested forward recovery.

Rollback is permitted only while binary, schema, protocol, and stored-event
formats remain compatible. A rollback MUST NOT re-enable revoked credentials or
downgrade a safety rule. Signed updates require a manual recovery path that does
not depend on project infrastructure.

## Observability with privacy

Metrics MUST describe service health, capacity, latency, errors, queue pressure,
and bounded reason categories. Logs and traces MUST NOT contain plaintext
content, content keys, bearer credentials, source filenames, exact social graphs,
stable cross-route identifiers, detailed bids, future balances, or semantic
object identifiers when an opaque local reference suffices.

Structured authorization logs SHOULD retain decision reason codes, policy
generation, and trace digests rather than duplicating sensitive traces. Sampling,
cardinality limits, access control, redaction, and retention MUST be explicit.
Telemetry leaving the deployment is opt-in, inspectable, and nonessential.

Dashboards SHOULD show:

- request success, saturation, latency, error budgets, and dependency health;
- queue depth/age, retries, rejection, shedding, and quarantine pressure;
- database, object, backup, restore, certificate, and key-rotation status;
- federation reachability and amplification/circuit-breaker state; and
- advertised, reserved, audited, reachable, diversity-discounted,
  repair-reserved, and consumed contribution capacity.

Dashboard labels MUST be bounded and privacy reviewed.

Cooperative-mesh views SHOULD additionally show shard threshold and safety
margin, provider/failure-domain concentration, audit and retrieval results,
repair backlog/headroom, mailbox quorum, cache hit/service rate, relay
reservations, Sybil discounts, ticket issue/redemption, lease expiry, and an
explicit `durability not established` state. Cost estimates may be shown only
from operator-configured inputs and must not introduce semantic object labels.

A future capacity-federation dashboard remains unavailable while the
crypto-economic moratorium is in force. After a gate-lifting ADR, its minimum
privacy-bounded view is local shielded balance; aggregate common-supply
partitions; supply, demand, queue age, and indicative price by exact resource,
compatibility, and SLO bucket; escrows and liabilities; tax, validator,
verifier, insurance, and recycling pools; provider/validator bonds and
concentration; reservation backing/headroom; settlement/refund backlog;
auction, proof, clearing, and checkpoint health; scoped-disclosure status; and
`normal`, `constrained`, `spot only`, `reservation frozen`, `market frozen`, or
`clearing frozen`. It never publishes exact holder balances or losing bids, and
dashboard or clearing failure never blocks protected communication or
domain-local service. Compute buckets, assignments, and obligations remain
disabled until the independent workload-safety moratorium is separately lifted
for their exact capability.

## Contributor daemon and capacity operations

Contribution MUST run in a separately packaged, least-privilege daemon, off by
default. Planned modes are Off, Community helper, Bandwidth helper, Matched
storage, Desktop contributor, Always-on host, Relay/media operator, and Batch
compute contributor. A future clearing validator is a separate advanced role,
not a contributor-daemon feature.

Before consent, setup MUST explain network exposure, data classes, storage and
bandwidth limits, CPU/GPU use, electricity and battery impact, availability,
retention, deletion, audit evidence, repair obligations, and legal contact role.
Hard quotas and OS-level controls MUST bound disk, network, CPU/GPU, memory,
concurrency, temperature, and schedule.

Pause atomically rejects new donated work and cancels or application-checkpoints
every active donated operation within a published, tested deadline. Drain stops
new admission and completes or policy-authorized-migrates only bounded accepted
obligations; a successful clean drain is not a slash. Emergency stop terminates
safe-to-cancel work, preserves the minimum reconciliation record, and never
falsifies evidence. Local status MUST distinguish offered, assigned, reserved,
active, verified/audited, unreachable, diversity-discounted, repairing,
repair-reserved, releasable, and consumed resources. Matched-storage views also
show active provider-byte-time, locked match, bounded slash/debt, audit/repair,
grace, and projected expiry. Compute views separately show accepted/pending
work, resource ceilings, scratch, checkpoints, and expiry; they remain fixture-
only while the workload-safety moratorium is in force.

The daemon cannot accept external anonymous workloads, arbitrary code, private
AI work, or live reward-bearing work while the corresponding moratorium is in
force. Tests remain local, synthetic, and fixed-runner. Storage proofs,
bandwidth receipts, or compute evidence are not room authorization.

## Incident, abuse, privacy, and legal routing

Every deployment MUST publish local contacts for security, moderation/abuse,
privacy, and legal requests, with a backup escalation route. Combined roles must
be disclosed. Project documentation cannot promise that a volunteer operator has
staff or legal authority they do not have.

The incident runbook MUST define severity, detection, containment, evidence
minimization, service isolation, credential rotation, user notice, recovery,
post-incident review, and criteria for restoring writes. It MUST cover compromised
devices, server/federation keys, malicious peers, connector exfiltration,
capacity fraud or resource exhaustion, privacy leakage, data corruption,
split-brain, and supply-chain compromise.

Operators SHOULD be able to freeze a peer, connector, contribution class, future
economic lane, or privileged mutation independently. A freeze does not decrypt
content, rewrite history, erase appeals, or waive due process. Moderation,
privacy, legal preservation, export, and deletion follow their dedicated
workflows; there is no universal operator backdoor.

## Disaster recovery matrix

| Failure | Required response |
| --- | --- |
| Metadata database loss | Fence writes, restore a verified generation, reconcile blobs and anchors |
| Ciphertext blob loss | Stop dangling publication, repair from authorized replicas, report unrecoverable references |
| Server identity-key loss | Do not auto-create identity; use documented recovery and peer/client re-verification |
| Endpoint content-key loss | Server backup cannot recover it; follow endpoint recovery semantics |
| Queue loss or corruption | Rebuild only derivable work, quarantine uncertainty, never invent acceptance |
| Split brain | Fence both if necessary, select by quorum/term policy, reconcile before writes |
| Anchor or verifier unavailable | Enter bounded degraded mode; never substitute an untrusted success |
| Contributor disappears | Expire reservations, trigger bounded repair, preserve reconciliation evidence |
| Region or host loss | Restore offsite state within declared RPO/RTO and detect duplicate identity |
| Federation isolation | Continue safe local work, bound outbound queues, revalidate on reconnect |

Recovery exercises MUST include total-host loss, corrupt backup, stale restore,
duplicate restore, expired certificates, unavailable project infrastructure, and
loss of one operator. Results and unresolved gaps must be recorded.

## Release and supply-chain operations

Releases MUST use pinned dependencies, reviewed lockfile changes, automated tests,
license and vulnerability checks, reproducible-build work, and documented
provenance. Each distributed artifact and container MUST have checksums, a signed
manifest, an SPDX or CycloneDX SBOM, supported platform/architecture metadata,
configuration compatibility, and a revocation path.

Signing keys MUST be separated from build workers, threshold- or hardware-
protected where practical, rotated under a documented ceremony, and recoverable
without silently trusting a replacement. Containers SHOULD run non-root with a
read-only base, explicit writable volumes, a minimal capability set, and resource
limits. Stable, beta, and development channels must not share implicit trust.

There are no compliant release artifacts today. Public distribution remains
blocked until licensing, security reporting, artifact signing, migration,
backup/restore, and platform acceptance gates are satisfied.

## Platform sequence

Delivery order is:

1. Linux desktop reference client and Linux-hosted small node;
2. GrapheneOS without a Google-services dependency;
3. broader Android distributions;
4. Apple platforms, with platform-compatible background, notification, and
   networking behavior; and
5. Windows later.

Mobile clients are intermittently connected endpoints, not assumed always-on
relays, storage hosts, validators, or compute providers. Android and Apple
background execution, storage, thermal, and push restrictions require explicit
degraded behavior. Before its stage, the only allowed later-platform native
activity is ADR 0004's manually invoked, one-shot, aggregate-capped, disposable,
nonblocking shared-boundary probe. A compile probe or emulator screenshot is not
platform support; each platform needs install, identity, messaging, call,
offline, upgrade, recovery, accessibility, battery, and privacy acceptance
evidence.

## Operational acceptance gates

Before a deployment profile is called supported, CI and release evidence MUST
demonstrate:

- fresh installation, restart, clean drain, and complete uninstall semantics;
- backup, off-host restore, duplicate-restore fencing, and declared RPO/RTO;
- upgrade, mixed-version operation, compatible rollback, and forward recovery;
- authorization and last-owner enforcement during concurrency and failure;
- queue saturation, disk-full, dependency loss, partition, and load shedding;
- certificate and credential expiry, rotation, and revocation;
- privacy review of logs, metrics, traces, diagnostics, and support bundles;
- signed artifact, SBOM, provenance, and vulnerability-response workflows; and
- the relevant platform acceptance suite in the required delivery order.

Until these tests and services exist, operations documentation must keep target
requirements separate from implemented behavior and demonstrations must remain
local and non-production.

Related documents:

- [Architecture](ARCHITECTURE.md)
- [Authorization](AUTHORIZATION.md)
- [Protocol](PROTOCOL.md)
- [Threat model](THREAT_MODEL.md)
- [Privacy](PRIVACY.md)
- [Moderation](MODERATION.md)
- [Legal operations](LEGAL_OPERATIONS.md)
- [Platform support](PLATFORM_SUPPORT.md)
- [Roadmap](ROADMAP.md)
- [Security policy](../SECURITY.md)
