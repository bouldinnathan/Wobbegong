# Architecture

Wobbegong is being built as small, reviewable vertical slices. The executable
code currently covers the security and accounting foundations of the optional
cooperative-capacity subsystem plus a synthetic experimental Linux client
boundary, a framework-neutral lifecycle fixture, GTK4 and Qt Quick controls,
and an internal staging check. It does not yet implement a product messaging
client, homeserver, carrier daemon, wallet, consensus network, cryptographic
mint, distributable package, or arbitrary-workload runner.

Canonical user-facing entities and confidentiality modes are defined in
[`VISION.md`](VISION.md#product-model). Component names below do not create a
second identity, room, contribution, or exposure model.

## Target product topology

The intended product has one portable endpoint core surrounded by replaceable
native clients, homeservers, carriers, and optional service planes. This is a
target architecture; only the M0 components and explicitly experimental Linux
boundary/fixture/control/staging entries in the current-component table exist.

```text
native client
  ├── identity/device and authorization state
  ├── semantic event/history model
  ├── endpoint crypto and endpoint-only separation catalog
  ├── file/media protection
  └── route and contribution policy
          |
          +--> direct QUIC/WebRTC or replaceable carrier adapters
          +--> optional homeserver/mailbox and federation peers
          +--> optional ciphertext storage/cache/repair/relay/media services
          +--> manifest-authorized fixed compute workers/verifiers
          `--> optional separate shielded capacity-clearing federation
```

Messaging and identity do not depend on the capacity-clearing branch. A wallet,
validator outage, empty resource pool, or contributor pause cannot block
protected control/basic text, identity recovery/revocation, leaving, migration,
export/deletion, abuse reporting, or an otherwise authorized local/direct path.

### Endpoint content and carrier boundary

```text
plaintext semantic event
       |
       v
canonical event + authorization at endpoint
       |
       v
reviewed endpoint encryption
       |
       v
immutable inner ciphertext + encrypted semantic manifest
       |
       v
fresh path wrapper, padding, replay/capability admission
       |
       v
sandboxed adapter -> untrusted carrier
```

On this carrier path, only the authorized endpoint core sees the plaintext
event and its content keys. The adapter receives opaque path-scoped ciphertext,
lane, expiry, padding class, and the minimum route handle. It does not receive
filenames, semantic room IDs, portable identity keys, an address book, or
another adapter's credentials. A consented bot, recorder, transcriber,
publisher, or compute worker is a separate conspicuous decrypting-participant
boundary with its own scoped copy, key epoch, recipients, and retention; it
does not turn the carrier adapter into a decrypting service.

### Homeserver, federation, and storage

```text
authorized endpoint
  | signed/encrypted membership and event state
  v
optional homeserver/mailbox <----> authorized federation peer
  | bounded opaque event/file objects
  v
ciphertext blob/storage abstraction
```

Homeservers provide authorized room/control ordering, offline queues, and
ciphertext storage under the room's declared authority model. Federation is
room/community scoped, not global consensus. A server cannot infer membership
authority from possession of ciphertext or a carrier address.

### Cooperative encrypted durability

```text
endpoint-created inner ciphertext
       |
       v
pack and pad immutable segment/file version
       |
       v
erasure-code after encryption
       |
       +--> opaque shard host A
       +--> opaque shard host B
       +--> opaque shard host C ...
       |
       v
scoped keyless repair steward -> replacement host
```

The endpoint-only manifest knows content meaning, key, shard layout, and
authorized recipients. Shard hosts and repair stewards use unrelated role-local
handles and receive no usable content key. Durability requires fresh valid
retrieval/reconstruction evidence under the named `(k,n)`, placement, and
failure-domain assumptions; distinct addresses do not prove independent
operators.

### Protected live media

```text
endpoint capture -> encode -> protected media frame
                              |
                              v
                       TURN / blind SFU
                              |
                              v
authorized endpoint -> authenticate/decrypt -> decode/play
```

DTLS-SRTP protects WebRTC hops. A separate reviewed encoded-frame E2EE binding
keeps media content from TURN/SFU/edge roles while exposing only required
routing, congestion, deadline, simulcast/SVC, and fanout metadata. Recording or
transcription is a visible decrypting endpoint and changes the recipient set.

### Manifest-authorized compute

```text
source endpoint authorization
       |
       v
separate job-local encrypted copy + manifest
       |
       +--> selected fixed-runner worker(s)
       `--> assigned application verifier(s)
                       |
                       v
          encrypted checkpoint/result -> requester
```

Workers receive only the task copy and keys named by the manifest, never the
source room/object key. Clearing receives only a one-use final receipt and
settlement commitments, not task plaintext or coordinates. The workload-safety
moratorium currently permits only local synthetic narrow fixed-runner fixtures.

### Optional shielded capacity clearing

```text
shielded requester escrow + encrypted bid batch
                    |
                    v
        private compatibility/price clearing
                    |
                    v
selected service contract + exact physical locks
                    |
                    v
 independently verified milestone / one-use receipt
                    |
                    v
 provider net + validator/verifier/insurance/recycling tax split
                    |
                    v
          recycling/public-service pool
                    |
                    +--> empty pool: queue reward
                    `- - - > later-only private uniform reclamation research
                              (disabled; no transparent fallback)
```

The complete fixed-supply partition, escrows, bonds, receipts, nullifiers,
member state, and market outcomes share one permissioned finality/checkpoint
plane with independent anchors. Messages, identities, moderation, task
plaintext, object locations, and losing bids remain off-ledger. The dashed
private-uniform-reclamation path is later-only research, not an implemented
transition; an empty first-profile pool queues instead of revealing holders or
inflating supply.

## Trust-boundary summary

| Principal | Can normally observe | Must not receive or control |
| --- | --- | --- |
| Endpoint | Authorized plaintext/keys, local identity/history, endpoint-only mappings | Another user's secrets or ungranted service authority |
| Homeserver/federation peer | Authorized control metadata, opaque content, timing/size, server-local membership projection | Native conversation plaintext/keys or global identity authority |
| Carrier/relay | Adjacent route, timing/size/lane, opaque path handles and ciphertext | Semantic events, content keys, portable identity, unrestricted proxy destination |
| Payload/storage/repair | Opaque objects/shards, scoped lease/audit/repair handles | Content/recovery keys, semantic object/room names |
| TURN/SFU/media edge | Protected frames and required media-routing/quality metadata | Encoded plaintext media or media keys |
| Conspicuous decrypting participant | Only the room/call/job/publication plaintext, keys, purpose, and retention explicitly authorized for it | Ambient history, another scope's keys, hidden membership, or silent continued access after removal |
| Compute worker/verifier | Exact job-local copy and fields authorized by one manifest | Source room/object key, unrelated history, wallet/recovery authority |
| Recovery guardian/witness | Role-local share or recovery-policy freshness state | Payload coordinates/ciphertext, active identity key, room administration |
| Clearing validator | Commitments, nullifiers, proofs, supply partitions, market/checkpoint state | Messages, contacts, rooms, filenames, task plaintext, content keys |
| Importer/connector | Exact authorized source plaintext or third-party credential | Ambient native content, root/wallet keys, implicit carrier permission |

Process, key, or network separation on one machine does not prove different
physical operators. Cross-role correlation, timing, sizes, IPs, rare tasks, and
small cohorts remain metadata risks even when content is encrypted.

## Platform boundary and delivery order

The shared Rust core owns canonical protocol, cryptographic orchestration,
authorization, storage/accounting models, and conformance vectors. Native
wrappers own secure-storage APIs, background lifecycle, push, media/capture,
permissions, accessibility, packaging, signing, and OS observation. A wrapper
must not reimplement protocol/security rules in UI code.

Promotable delivery follows [ADR 0004](adrs/0004-platform-delivery-order.md):
Linux desktop, GrapheneOS with no required Google services, broader Android,
then Apple (iOS and macOS). Windows is a post-Apple packaging target unless a
superseding ADR reschedules it. No later-platform cross-target job is currently
configured or run. The only permissible early probe is manually invoked,
one-shot, aggregate-capped, disposable, and nonblocking; it is not runtime/
support evidence and cannot become recurring CI or reorder promotion gates. See
[`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md).

## Current component boundaries

| Component | Owns | Must not own or infer |
| --- | --- | --- |
| `wobbegong-protocol` | Bounded ciphertext frames, two-phase opaque capability claims, expiry, and accepted/pending scoped replay admission | Plaintext events, content keys, portable identities, encryption, cross-store atomicity, or durable replay reconstruction |
| `wobbegong-messaging-core` | Fail-closed, process-local orchestration of already sealed envelopes through opaque route capabilities and direction/mode/operation-qualified carrier ports; bounded delivery state, carrier-local progress, ambiguity fencing/reconciliation, retryable unavailability, and exact terminal ciphertext reclamation | Content or path encryption, a production encryption enable path, semantic events, identities, keys, decrypt authority, stable wire bytes, fragmentation, durable queues/replay/tombstones, route planning, adapters, or network delivery |
| `wobbegong-resource-ledger` | One installation-wide, overlap-aware physical resource budget; explicit genesis/recovery; locally durable reservations; optional externally authenticated exact-tip recovery | Resource credit value, hardware honesty, work validity, or federation finality |
| `wobbegong-storage-match` | Same-credential, quality-preserving, verified one-for-one provider byte-time; proof-bound audits, monotonic holdbacks, evidence-bound slashes and appeals | Bearer value, self-storage rewards, stronger service from weaker storage, or proof of a unique disk/human |
| `wobbegong-relay-pool` | Measured useful relay supply, physical-link deduplication, reservations, delivery settlement, complete-snapshot recovery, and an externally authenticated exact-tip open mode | Open proxying, earnings for idle offers, guaranteed bandwidth, or consensus/finality |
| `wobbegong-work-verification` | Fixed-runner manifests, independently funded assignments, conflict-filtered validation, versioned command recovery, and crash-ambiguous source-consumption intents | Arbitrary code execution, sandboxing, cryptography, self-funded rewards, or external finality |
| `wobbegong-federation-clearing` | Legacy valueless M0 complete-note verification orchestration, destination-independent nullifiers, purpose-bound spends, checkpoints, and anchor-finality rules; superseded as a production bearer-note path by ADR 0003 | The target shielded settlement protocol, a signature scheme, consensus implementation, wallet, or token price |
| `wobbegong-federation-economics` | Legacy valueless M0 typed asset/liability/backing, budget, bond, reservation and terminal-partition fixture; superseded as a market design by ADR 0003 | The target common shielded token, note validation, external finality, market pricing, or physical scheduling |
| `wobbegong-federation-mint` | Legacy valueless M0 permit-bound, crash-idempotent threshold-share orchestration; superseded as a wallet design by ADR 0003 | A shielded wallet/circuit, home-grown partially blind signature construction, or release of upstream liability |
| `wobbegong-federation-recycling` | Fixed-supply class pools, pseudonymous revocable positions, taxed transfers, one-use rewards/compensation sources/locks/releases, uniform unlocked-unit reclamation, epoch and retained-state caps, and canonical local command recovery | Beacon generation, cryptography, consensus, networking, cross-subsystem atomicity, private ownership, cross-resource exchange, or personal storage match |
| `wobbegong-federation-state-store` | Explicit create/existing-open durable intent/applied journaling around deterministic composite transitions | Rollback resistance, external checkpoint/anchor finality, secret storage, or consensus |
| `wobbegong-capacity-bank` | Narrow, checked projections between clearing, economics and physical-capacity subsystems; typed Work/Relay receipt commands; one-projection-per-source claims; classified outer apply/rebuild ordering | Authority to reinterpret raw, provisional, lossy, unanchored, or unverified data as final |
| `wobbegong-platform-policy` | Portable validation of observed mobile wake dependencies, continuous opportunistic constraints, and per-task storage/egress preflight | Native OS observation or reservation, push delivery, secure storage, background guarantees, or durable mobile capacity |
| `wobbegong-client-core-api` | Experimental, deterministic Linux-spike boundary with process-allocated opaque handles, bounded synthetic profile/room/timeline/action state, cancellation/retry rules, profile-scoped diagnostics, and permanently disabled contribution explanations | Stable ABI/IPC semantics, real identity/content/secrets, networking, persistence, cryptography, product authorization, value, workloads, or platform support |
| `wobbegong-client-core-stdio-host` | Strict experimental v1 plus isolated opt-in v2 and v3 projections of the synthetic core over one bounded, versioned anonymous standard-I/O pipe pair; exact request ordering and fail-closed moratorium denials | A listener, daemon, network/filesystem/secret-store interface, arbitrary input surface, stable protocol, package, or support claim |
| `clients/linux-desktop-spike-fixture` | Framework-neutral canonical eight-operation v1 lifecycle, isolated fourteen-operation v2 room-browsing vector, and isolated 36-operation v3 composer/attachment-metadata vector, with independent strict Python oracles and bounded actual-host runners; pins both-moratoria denials and locked-state redaction | A stable product schema/vector, independent interoperability implementation, real composition/file transfer, benchmark, sandbox, framework decision, installable client, or support claim |
| `clients/linux-gtk4-spike` | Linux-only GTK4 synthetic v3 control source, bounded child-host framing, fail-closed protocol/controller behavior, fixed preview/manual attachment lifecycle, and headless fixture checks | Framework selection, installable/reference client status, product messaging or file transfer, display/device/accessibility evidence, native service integration, or Linux support |
| `clients/linux-qt6-qml-spike` | Linux-only native C++/Qt Quick v3 pre-probe over the same strict child boundary, with embedded QML, a custom response parser, a sealed Linux-6.3+ executable image, hostile-host checks, exact-leader shutdown, a dedicated single-flight worker, and local offscreen lifecycle/post-construction cancellation checks | A deadline for first-launch filesystem I/O, CXX-Qt, real composition/file transfer, transactional cancellation, event-stream backpressure, serious-candidate evidence, subprocess containment, framework selection, displayed/accessibility/device evidence, release load-path hardening, package integration, performance baseline, or Linux support |
| `packaging/linux-spike-staging` | Internal-only deterministic FHS-shaped `DESTDIR` fixture for the GTK/host spike, including modes, hashes, hidden launcher metadata, and narrow ELF observations | A Debian/Arch/AppImage package, installer, public artifact, license resolution, package-manager lifecycle, reproducibility/signing review, or Linux support |
| `packaging/wobbegong-local-linux` | Private unsigned portable/Debian/RPM/Arch installer inputs for the existing numeric-IPv4-loopback Wobbegong Local plaintext prototype, with an exact allowlisted payload and install smoke checks | The Linux reference client, E2EE or remote transport, a service/update activation path, public distribution, signed/reproducible packages, a completed native package-manager lifecycle, displayed/accessibility/device evidence, or Linux support |

The federation-facing clearing, economics, mint, recycling, journal, and
adapter components remain development-grade orchestration even when their
state-machine tests pass. Production use requires durable composition, reviewed
cryptographic/randomness and permissioned-BFT implementations behind their
fail-closed interfaces.

## Platform delivery boundary

There is no installable end-user/reference client or supported deployment
platform yet. The experimental Linux `ClientCoreApi`, strict standard-I/O
child host, canonical fixture, GTK4 control, Qt/QML pre-probe, and internal
staging tree are bounded spike evidence only. The separate Wobbegong Local
installer fixtures package only the already-runnable plaintext loopback slice
and do not enter the Linux product promotion path. The GTK/host staging tree is
not a package, and the Qt path is neither CXX-Qt nor a serious candidate: its
worker is asynchronous but cancellation is a nontransactional whole-session
abort. No displayed GUI/device/accessibility, native service, complete native
package-manager lifecycle, network, or product path has been demonstrated.
Promotion is serialized as Linux desktop, GrapheneOS without required Google
services, broader Android without weakening that path, and then Apple
platforms. Windows remains a post-Apple desktop packaging target unless a
superseding ADR reschedules it. The portable mobile policy crate is shared-core
evidence only; no later-platform cross-target job is configured or run. Neither
policy code nor the manual one-shot aggregate-capped disposable/nonblocking
probe exception changes support status, becomes recurring CI, or advances a
later platform. See [`ADR 0004`](adrs/0004-platform-delivery-order.md) and the
executable [`platform support matrix`](PLATFORM_SUPPORT.md).

Every retained M0 control plane pins count and/or logical-byte ceilings before
fresh expensive work or mutation. Replay and one-use tombstones are never
silently evicted to regain capacity; long-lived operation therefore still
requires a future deterministic, externally anchored compaction/epoch-rollover
protocol. Reaching a limit freezes fresh growth while retained exact retries
remain available.

## Value and capacity flow

The following is the older M0 bearer-output experiment. It remains useful
scaffolding for purpose/nullifier and finality tests, but its open-ended mint,
exchange, and burn path is **not** the target shielded fixed-supply market:

```text
independently funded demand
          |
          v
fixed work / storage / relay assignment
          |                         installation-wide physical ledger
          |                                      |
          +--------------- requires -------------+
          |
          v
independently verified useful delivery
          |
          |  one-use typed service-receipt command
          |  (implemented for the valueless legacy-M0 fixture)
          v
local economic output intent -- full-state checkpoint + anchor receipts
          |
          v
reviewed threshold partially blind mint --> private bearer note
          |
          v
complete note + holder-bound purpose request
          |
          v
clearing nullifier (spent once) -- full-state checkpoint + anchor receipts
          |
          v
exactly one: job budget | exchange input | reservation funding | bond
          |
          v
one terminal lineage: settlement | refund | compensation | return | burn
```

The newer M0 recycling oracle instead moves existing same-class units among
pool, spendable, and locked partitions. It has no exchange input and no
terminal mint or burn. It remains a transparent policy fixture. Its own local
journal is implemented, but it is not atomically connected to Work/Relay
receipts, clearing, the composite economics journal, or external anchors. ADR
0003 replaces both experiments as the future production target.

An offer, benchmark, heartbeat, node count, self-created request, or unused
reservation never enters the earning edge. “Banked” credits are conserved
claims on best-effort compatible service, not warehoused CPU time or a promise
that providers will still be online months later. The design permits a
future-capacity promise only while exact compatible physical capacity, funding,
and a one-use provider bond are locked for the requested window; the current
prototype does not yet expose that end-to-end guarantee.

The implemented work and relay state machines stop at verified local outcomes;
their durable stores do not turn those outcomes into federation value. The
capacity-bank adapter translates a complete recovered Work/Relay receipt into a
bounded, versioned legacy-M0 economics command. It requires a mandatory reviewed
proof, separate one-use source nullifier and request authorization, fresh
component-wise-fenced time/authority epoch, exact funded source, beneficiary,
typed terms, verified units, and nonextending horizon. Its public path syncs an
outer intent, exact-claims the source, syncs the applied marker, then installs a
staged economy; ambiguous inner persistence remains pending for exact restart
replay. Decoding never implies trust, and retained claims rerun producer lookup,
receipt/authorization verification, and mapping review under a pinned policy
generation. Raw producer fields are never sufficient. The remaining boundary is
a concrete producer-store policy and one coordinator spanning producer,
physical, and economic recovery plus an independently authenticated full-state
anchor. Personal `StorageMatchAccount` value intentionally never crosses this
boundary or mints bearer credit.

### Target shielded capacity market

The accepted future direction is one mandatory-shielded, fixed-supply
settlement token per opt-in capacity federation. A participant may earn through
one verified resource class and later bid on another. Resource/SLO classes
remain explicit in offers, contracts, proofs, and physical locks, while private
quotes and epoch-batched sealed bids set their prices against the common token.
The token is neither stored hardware nor a fixed conversion promise. Genesis
places every unit in the recycling/public-service pool; there is no founder,
member, or validator premine, sale, airdrop, or idle-capacity allocation.

Requester escrow funds ordinary work. Each verified settlement moves the
provider's net payment and a ceiling-rounded tax into bounded validator,
verifier, insurance, and recycling/public-service pools. Validators are paid a
capped epoch share for useful BFT, proof-checking, data-availability, beacon,
and recovery duties; validator weight is independent of token wealth and
provider earnings. There is no proof-of-work or inflationary block reward.

Commitments, confidential values, one-use nullifiers, supply/escrow/tax proofs,
and final roots belong to the settlement plane. Messages, identities, rooms,
moderation, plaintext bids and job manifests, content locators, and provider
locations do not. Detailed work travels over separately encrypted paths to the
selected provider and assigned verifiers.

The crypto-economic moratorium is active. This architecture may produce only
specifications, formal models, valueless test vectors, simulations, and isolated
fixtures until the gates in
[`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md) pass and a later ADR
explicitly authorizes activation. Private uniform reclamation is a separate
research gate; the first shielded profile queues an empty-pool reward rather
than inflating or revealing holders.

A separate workload-safety moratorium blocks external anonymous job intake,
requester-supplied or arbitrary code, private AI work, and training/fine-tuning.
Local synthetic fixed-runner fixtures do not lift that gate, and lifting the
economic moratorium would not lift it either.

The common-token conservation target is:

```text
recycling/public-service pool
+ shielded unlocked balances
+ escrows and pending settlements
+ provider/validator bonds
+ validator/verifier fee pool
+ insurance/dispute reserve
= immutable federation supply
```

### M0 fixed-supply recycling policy oracle

The M0 policy prototype replaces open-ended or age-expiring credit issuance
with uniform-random recycling. `wobbegong-federation-recycling` now
implements the deterministic state transition plus a bounded local
`RecyclingJournal`. A mandatory pure verification hook validates each
caller-supplied successor root against the fully staged transition. The journal
pins genesis, canonicalizes versioned typed commands, syncs before exposing the
staged successor, replays through normal verification/expected-state gates,
and optionally checks an independently authenticated expected tip. Only a
physically incomplete final frame is recoverable. It does not calculate or
anchor canonical roots itself, operate a randomness beacon, run consensus,
network a coordinator, translate service receipts, or hide owners. The
existing output-permit and mint-share crates remain development scaffolding
rather than part of a live value path.

For each independently conserved resource class `c`, genesis fixes `S[c]` and
places all units in `pool[c]`. Classes include storage quality, bandwidth lane
and SLO, and compute compatibility; units never convert across classes. The
state machine must preserve:

```text
pool[c] + spendable[c] + locked[c] = S[c]
```

The kernel's reward transition is:

```text
independently assigned service
          |
          v
independently verified, one-use reward source
          |
          v
final reward + eligible-set commitment
          |
          v
class pool first -- shortfall? --> public unpredictable random seed
                                      |
                                      v
                         uniform sample of eligible unlocked units
                                      |
                                      v
                  atomic old-unit nullification + equal reissue
                                      |
                                      v
                               beneficiary wallet

ordinary transfer -- disclosed class-local tax --> class pool
```

The draw samples without replacement by conserved credit unit, not by account,
wallet, position, owner, or number of commitments. Every eligible unit
therefore has the same probability even if an owner splits or combines
positions. The beneficiary's existing unlocked units remain in the candidate
set; moving value between identities or earning through a fresh identity cannot
shelter an existing hoard. Only authenticated, bounded locks for real accepted
service obligations—including job, escrow, and reservation locks—are excluded. Every
request binds an obligation ID, purpose commitment, amount, and terminal epoch;
the hook must authenticate the real assignment/counterparty and reject
self-created, renewable-without-service, or unreasonably distant locks. The
kernel consumes each obligation/lock/release ID once, expires locks when an
authenticated reclamation epoch reaches their bound, and delegates proof of a
real bounded obligation to `VerificationHooks`. A signed per-class/per-epoch
reclamation ceiling limits churn. Once pool units and that ceiling are
exhausted, the kernel rejects without over-issuance or reclaiming locked value;
a durable bounded fair reward queue belongs to the future
coordinator layer.

Credits have no recorded age, oldest-first order, expiry clock, minimum-age
rule, or age-dependent lottery weight. The kernel fully stages deterministic
selection, expiry, conservation, and exact retained-state accounting before it
invokes any reward verification hook. Contribution verification sees only the
fields finalized before randomness, never random words or selected owners. A
mandatory pure successor hook validates the caller-supplied root against the
complete staged transition. `VerificationHooks::verify_randomness` then
authenticates the beacon, epoch, and full `RandomnessBinding` as the final
fallible operation before the infallible in-memory commit, so an accepted draw
cannot be rerolled by an ordinary later error. The reward/compensation source
and randomness ID are consumed once, while the epoch is monotonic and subject
to a cumulative reclamation cap. An exact retry is idempotent and a reroll is a
conflicting transition. The kernel maps authenticated random words with
unbiased rejection sampling; it neither creates nor cryptographically validates
beacon output itself. Production integration must
combine independently committed contributions or a reviewed public randomness
beacon, define withholding/fallback behavior, and prevent the coordinator from
choosing the candidate set after learning the seed.

Each transfer moves its net units to the recipient and returns a disclosed tax
to the same class pool. The kernel computes
`ceil(gross_units * tax_basis_points / 10_000)` for each transfer, so splitting
a payment cannot lower its aggregate tax and may increase it. Its class policy
requires `1 <= tax_basis_points <= 9_999`, arithmetic is checked, gross units
must be positive, and a zero-net transfer is rejected. One service
receipt may cause either a direct taxed payment or a system-funded verified
contribution reward, never both. Reclamation is not a punishment or proof of bad behavior;
the current crate has no slashing transition. A future adjudicated-slashing
adapter must return forfeited transferable units to the same pool without
changing `S[c]`.

The kernel's disconnected M0 fixture is deliberately coordinator-visible: its
pseudonymous position/owner commitments, balances, locks, reward evidence, and
draw effects would be public to an integrating coordinator. The moratorium
forbids turning that fixture into a live-value pilot or privacy fallback. The
local journal does not provide a coordinator's ACID transaction spanning
producer stores, economics, clearing, or external anchors. Its deterministic
tests can establish local conservation, one-use behavior, and restart replay,
but not holder anonymity, censorship resistance, consensus finality, or
independent rollback resistance. Ordinary Zcash-style commitments and
unlinkable spend nullifiers cannot by themselves identify the complete current
unspent set for a forced draw. A future shielded federation therefore needs a
reviewed
revocable anonymous-slot accumulator, MPC/threshold selection, or equivalent
construction; owner commitments, destination-independent nullifiers,
fixed-denomination slots, batching, and zero-knowledge proofs may be components.
It remains research until a concrete reviewed protocol demonstrates exact
unit-weighted sampling, complete candidate inclusion, atomic forced
nullification/reissue, wallet synchronization, and resistance to omitted
candidates, seed bias, rerolls, and timing correlation.

This transferable system remains categorically separate from
`StorageMatchAccount`: personal native durability is same-credential,
quality-preserving 1:1 provider byte-time, is nontransferable, has no genesis
pool or lottery, and cannot be funded by federation units, taxes, rewards, or
reclamation.

`RelayPoolStore` and `WorkCoordinatorStore` are now the exclusive local durable
owners of their deterministic state machines. The relay store appends and
syncs bounded complete successor snapshots; its existing-state API distinguishes
an explicitly rollback-vulnerable local open from an externally authenticated
exact-tip open. The work store replays versioned canonical typed commands and
syncs a permanent genesis-created prepared-intent slot before an indeterminate
funding/capacity verifier can consume a source. Opening reconstructs
reservations, outcomes, replay sets, indexes, aggregate capacity, and
time/authority watermarks before fresh mutation; a missing, unresolved,
partial, or noncanonical work intent slot keeps admission closed. Frame lengths
are protected by a redundant complement, and short tails must match the next
header prefix. Both stores accept only a physically incomplete final frame as
torn-write recovery and fail closed on complete corruption. Their receipts
remain provisional: the typed adapter durably prevents a second economic
projection of one source and now owns the outer economics intent, but concrete
producer-store recovery, complete subsystem coordination, and full-state
external finality are still required before any value can be exposed.

## Finality layers

There are deliberately three different meanings of “committed”:

The recycling ledger's `committed_state` receipt is not external finality. When
used through `RecyclingJournal`, it means the canonical command was synced and
the deterministic successor was installed locally. An independently
authenticated expected tip can detect omission at open, but only quorum
finality and independent anchors over a complete canonical state can stop a
coordinator from authorizing or presenting an alternative history.

1. After mandatory initial/restart host reconciliation, a local physical
   reservation is durably committed by one installation's resource ledger. It
   prevents cooperating roles on that installation from overbooking the
   reconciled capacity. Genesis and recovery are separate; local recovery still
   permits clean-prefix rollback, while verified recovery requires an externally
   authenticated exact generation/snapshot tip.
2. A federation command is durably marked locally applied by the opaque
   journal. The journal can replay its bytes after a crash using fixed-width
   ordering metadata and one copied payload at a time. A versioned decoder and
   rebuild path now exists for the exact Work/Relay-to-legacy-economics command,
   including a durable source-nullifier claim, classified outer intent, and
   staged economic settlement; a general composite decoder and coordinator
   spanning each producer store are still missing. Its optional owned diagnostic
   snapshot copies all retained payloads. Pure prevalidation can reject before
   an intent is written;
   a definite post-intent rejection receives a durable tombstone and forces a
   clean rebuild, while a crash remains pending. Local application is never
   safe to expose as final value.
3. A value-bearing federation result is externally final only after the
   configured clearing quorum and independent full-state checkpoint anchors
   accept it.

Collapsing these layers would allow crash retries, stale restores, or a
partitioned member to duplicate value or promise capacity it does not own.

## Deployment profiles

- **Local personal matching:** one credential earns only audited provider
  byte-time it actually supplied and initially spends it only in that exact
  storage class; completed use and active reservations share one conserved
  entitlement, and it cannot transfer that value as a bearer token. The current crate requires
  an injected reviewed evidence/time/slash verifier but remains an in-memory
  state machine; its account and watermark must be durably journaled by the
  integrating coordinator before any service is exposed.
- **M0 disconnected fixture:** one honest local journal can recover and stop
  ordinary double-spends while exercising the position-visible uniform-random
  recycling oracle. A hypothetical operator could inspect the
  account graph, bias an unaudited draw, censor, violate supply, waive charges,
  or roll history back. It cannot accept money, external jobs, or production
  clients and supplies no fallback for the future shielded market.
- **Independent-community capacity market:** moratorium-gated target using a
  mature permissioned replicated state machine, external full-state anchors,
  one common mandatory-shielded fixed-supply token, private quotes/sealed bids,
  service escrows and taxes, and bonded provider/validator duties. A shielded
  random-reclamation proof is an additional unresolved requirement; the first
  profile queues when its system pool is empty. The repository currently
  supplies only deterministic accounting and integration fixtures.

Messaging must continue to work if every cooperative-capacity component is
disabled, frozen, insolvent, partitioned, or permanently lost.

## Secret and plaintext boundaries

The carrier API begins at ciphertext and deliberately has no encryption or
plaintext accessor. The federation journals accept public canonical transition
material or opaque commitments only. Wallet secrets, redemption private keys,
mint shares, content keys, task plaintext, model data, and decrypted results
must remain in their dedicated endpoint or reviewed-runtime stores.

The current work-verification crate describes admission and settlement; it is
not a sandbox. While the workload-safety moratorium is active, no external
runtime crosses that boundary; only local synthetic or narrow reviewed fixed-
runner fixtures are permitted. A later nonlocal pilot begins with public/non-
sensitive or ciphertext-only tasks after an ADR lifts its exact gate. Any still-
later normal provider receiving selected task plaintext is a conspicuous,
manifest-bound decrypting recipient only for a separately created job copy and
receives no source room/object key. M0 also rejects multi-copy manifests until
cumulative funded/accepted issuance is retained per manifest. AI training,
requester containers, custom operators, plugins, kernels, shaders, drivers, and
executable model formats remain disabled.

## Scale model

Useful capacity grows only when additional participants contribute fresh,
independently measured physical supply. The current relay state machine counts
an identical declared physical-link ID once, uses conservative lower-bound
measurements, reserves operating headroom, and fences fresh transitions with a
component-wise monotonic wall-time/authority-epoch watermark. It cannot prove
that two different IDs or installation namespaces are separate uplinks;
production qualification therefore still requires authoritative installation/link
binding plus simultaneous bottleneck and correlation tests. Storage uses
physical provider byte-time rather than logical bytes.
Implemented work/relay projections must acquire a role-scoped, one-use child of
the live installation root reservation. Future specialized roles must use that
same boundary so one disk, uplink, CPU, or GPU cannot be sold simultaneously
through multiple roles.

This takes the useful pattern from I2P—participants can add relay supply—while
rejecting “more identities means more capacity.” Repeated identical link or
operator identifiers do not multiply measured supply or quorum weight; aliases
that evade those identifiers remain an explicitly unproven malicious-provider
boundary until the production measurement gate above exists.
