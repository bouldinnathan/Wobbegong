# Vision

Wobbegong is intended to become an open, privacy-first communications system
for communities that want Discord-like ease, durable knowledge, and live media
without giving one mandatory provider custody of their identities, content, or
infrastructure. It also explores an optional cooperative-capacity network in
which people can contribute useful storage, bandwidth, or narrowly controlled
compute now and request a different resource later.

This document summarizes the product destination in
[`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md). It is not a claim that
the destination has been implemented. The authoritative current milestone and
component boundaries are recorded in [`ROADMAP.md`](ROADMAP.md) and
[`ARCHITECTURE.md`](ARCHITECTURE.md).

## Who Wobbegong is for

- **Friends and gaming communities** that want simple invitations, persistent
  chat, low-latency push-to-talk, voice, video, screen sharing, clips, GIFs,
  memes, and community moderation without depending on one global operator.
- **Software teams and technical communities** that need Markdown, code,
  threads, Q&A, durable files, searchable knowledge, bots, Git/CI workflows,
  export, and migration alongside live conversation.
- **Community operators and self-hosters** that want replaceable homeservers,
  directories, relays, mailboxes, media forwarders, and storage providers with
  explicit policy and resource controls rather than vendor licensing limits.
- **People with intermittently spare resources** who knowingly opt a desktop
  or server into one bounded storage, cache, mailbox, relay, repair, media-edge,
  verification, or fixed-runner compute role and can stop sharing cleanly.
- **Unrelated communities that explicitly federate capacity** and want to earn
  a privacy-preserving, federation-scoped settlement token from independently
  verified useful service, then bid it on a different resource weeks or months
  later. This market is optional and remains disabled by the active moratoria.
- **Mobile users** who need secure leaf clients. Phones are not presumed to be
  durable storage, always-on relays, media edges, or validators; any
  opportunistic contribution must be explicit, revocable, and constrained by
  current device conditions.

## Product model

The same terms apply in the user interface, protocol specifications, policy,
and operator documentation:

- An **identity** is a person and their verified devices. It is portable and
  is not owned by a provider.
- A **provider/homeserver** queues encrypted events, participates in messaging
  federation, and applies its local service policy. It is replaceable and is
  not the identity root.
- A **community** is a governed collection of rooms, roles, integrations, and
  retention rules. A **room** is a persistent membership and policy boundary
  for text, files, threads, and an optional live call. A **DM/group** uses the
  same room primitives with a simpler private-conversation surface.
- A **directory** is an optional discovery source, never an identity owner.
  A **rendezvous/mailbox** is a replaceable path-discovery or queued-ciphertext
  service, never an identity or key authority.
- A **relay/TURN/SFU** is a replaceable network or media helper. It receives
  only the ciphertext and explicitly allowed routing/media metadata needed for
  its role, not private media keys.
- A **cooperative contributor** explicitly offers one bounded ciphertext
  storage, mailbox, cache, repair, relay, or protected-media role. That role
  grants no membership, identity trust, moderation power, or content key.
- A **batch-compute contributor** separately opts into signed, allowlisted,
  bounded work under a declared runtime, isolation, resource, network, privacy,
  checkpoint, and verification policy. An ordinary worker that receives task
  plaintext is a conspicuous decrypting principal only for that job copy.
- A **capacity federation** is an optional clearing market among otherwise
  unrelated communities. It has one federation-scoped mandatory-shielded
  fixed supply and explicit service classes, contracts, verification, escrow,
  tax, bond, default, and exit rules. It is not messaging federation, identity,
  governance, or personal storage match.
- A **community capacity treasury** is a separately authorized, preferably
  multisignature reward beneficiary. Treasury control grants no membership,
  moderation, identity, placement, or validator authority.
- A **placement/repair controller** selects storage providers and tracks opaque
  object health. It is replaceable, ciphertext-only, and is not room, identity,
  or key authority.
- A **content event** is one authenticated logical multimodal item whose
  semantic headers and body are protected for authorized recipients. Its
  authentication is room/device scoped rather than automatically globally
  linkable or publicly transferable.
- A **transport envelope** is a path-specific padded replay-safe wrapper around
  bounded inner ciphertext. A **carrier adapter** sends and receives that
  envelope for one route under declared capabilities and never decrypts it.
- An **importer** is a user-authorized endpoint plaintext boundary that reads a
  selected official API/export/open-history source, attaches provenance, and
  encrypts a new native event. One-time import never silently grants continuous
  access or a carrier session.

Every native conversation has one persistent base mode:

- `Restricted E2EE`: only explicitly authorized current member devices and
  conspicuous consented decrypting participants receive content keys.
- `Open-membership encrypted`: admitted members may read and copy future
  content, while passive carriers and nonmember infrastructure still receive
  ciphertext only. This mode is not marketed as confidential.

There is no native `Server-readable` room mode. Public web or ActivityPub
output is a separately authorized `Published copy`, and an external native-
plaintext bridge does not preserve Wobbegong confidentiality. Show exposure
modifiers independently: `Carrier path`, `Decrypting bot`, `Import source`,
`Published copy`, `Recording`, `Transcription`, `Locally indexed`, and
`Archived by a recipient`. None replaces or obscures the base mode.

## Jobs the product should do

### Communicate without infrastructure expertise

A person following an invitation should be able to create or recover an
identity, join a community, send a message or meme, and enter voice without
learning federation or transport vocabulary. Advanced hosting, route, key,
policy, and protocol state should remain inspectable rather than becoming a
prerequisite for ordinary use.

One authenticated event model should cover text, Markdown and code, files,
images, reactions, recorded media, live voice/video, screen sharing, and call
state. Endpoint encryption should protect native conversation content before
it reaches a homeserver, carrier adapter, relay, mailbox, object store, TURN
server, or SFU.

### Remain useful through partial outages and blocking

With a valid verified contact record, uncompromised endpoints, and at least one
mutually permitted capable route, peers should be able to establish or resume
an authenticated encrypted session without a mandatory project-operated
service. Direct paths, replaceable relays, multiple carrier adapters, and
store-and-forward routes should fail over without changing identity or event
semantics and without silently weakening a route policy.

Degradation must be honest. A surviving mailbox route may deliver queued text
while live media is unavailable. Total route blocking, local or global network
shutdown, radio jamming, and the loss of every rendezvous path remain possible.

### Own, move, and govern community data

Communities should be able to operate independently, choose federation and
retention policy, migrate providers, export their data, and use scoped bots and
integrations. Closed-platform imports must use official APIs, user-requested
exports, or open history protocols. Route substrates such as IP, Tor, and I2P
are not fabricated into content importers.

End-to-end encryption does not erase moderation or legal responsibilities.
The target uses endpoint safety, user-controlled reports, narrowly disclosed
evidence, community governance, appeals, and operator workflows rather than a
universal decryption key.

### Turn verified spare capacity into useful shared capacity

An opted-in desktop or server should be able to offer a hard-capped role
without receiving room membership, moderation authority, portable identity
secrets, or native conversation keys. Storage providers hold opaque encrypted
shards; relays forward scoped ciphertext lanes; media edges forward protected
frames; and compute providers receive only the exact job plaintext and job-local
keys disclosed by that job's policy.

More participants improve the network only when their resources are reachable,
compatible, independently measured, and useful after replication, repair,
audit, coordination, and their own demand. Accounts, heartbeats, advertised
disk, and idle offers do not count as capacity.

Personal native durable storage has a stricter rule than the optional market:
a credential may consume no more actual third-party provider byte-time than
its paired devices have already supplied as independently assigned, audited,
retrievable provider byte-time of compatible quality after discounts,
holdbacks, and slashing. A weaker contribution cannot buy a stronger storage
class. Self-storage, bearer tokens, sponsorship, and other work do not create
this nontransferable entitlement.

### Bank useful work without pretending to bank hardware

An explicitly joined capacity federation should eventually allow a participant
to earn one common, mandatory-shielded, fixed-supply token through verified
storage, bandwidth, repair, availability, compute, or validation service and
later bid it on another resource. Resource and service-level classes remain
explicit in offers, contracts, evidence, and physical locks; live prices
express scarcity.

A token is not stored disk, CPU time, or bandwidth and cannot guarantee that a
compatible provider will be online months later. Ordinary work is requester-
funded. Useful-service earning, bounded service taxes, one-use compensation
sources, escrows, bonds, nullifiers, finality, and physical reservations are
intended to stop replay and double spend. Validation must perform useful
security duties; proof-of-work and deliberately wasted storage, bandwidth,
compute, or energy are excluded.

The full fixed supply begins in the recycling/public-service pool, with no
founder allocation, sale, airdrop, validator premine, or reward for claimed
capacity. Uniform random recycling without credit-age tracking remains a
later research goal. The first future shielded profile must queue an empty-pool
reward unless a separately reviewed private forced-reclamation construction
passes its gates.

## Product principles

1. **Simple at the surface, inspectable underneath.** Ordinary communication
   should not require distributed-systems expertise; security, route, custody,
   and degraded-state details must still be visible when relevant.
2. **Encrypt at endpoints and distrust carriers.** Native semantic content and
   content keys never rely on a carrier's TLS or marketing claim. Carrier and
   nondecrypting service principals receive only the minimum ciphertext and
   metadata needed for their bounded role. A consented decrypting participant
   is instead a conspicuous scoped recipient, never an implicit carrier power.
3. **Use reviewed cryptography and consensus.** Wobbegong will not invent its
   own production cryptography, zero-knowledge system, randomness protocol, or
   replicated-state-machine consensus.
4. **Fail closed instead of silently downgrading.** An anonymity-only route
   never falls back to clearnet, and a ciphertext-only mode never falls back to
   a platform-readable conversation.
5. **Keep communications independent.** Identity, contacts, rooms,
   moderation, protected control/basic text, personal storage matching, and
   packet delivery do not depend on a token, wallet, validator set, or
   contributor being available.
6. **Contribution is explicit and bounded.** Every resource role is opt-in,
   revocable, measurable, and limited by disk, memory, CPU/GPU, bandwidth,
   energy, time, data, and network policy. A contributor gains no implicit
   social or governance power.
7. **Reward delivered service, not appearances.** Offers, identities,
   benchmarks, heartbeats, self-created demand, and idle hardware earn nothing.
   Verification is specific to the resource and must account for conflicts,
   retries, overhead, and failure.
8. **Conserve both logical value and physical capacity.** One installation-wide
   ledger prevents cooperating roles from knowingly reserving the same local
   resource twice. Future settlement uses one-use lineages and a fixed supply;
   neither mechanism proves that a hardware or operator identity is unique.
9. **Open and replaceable by default.** Protocols, reference implementations,
   exports, and infrastructure roles should be open and self-hostable. Vendor
   push and closed-platform APIs are minimized, capability-labeled
   dependencies rather than hidden authorities.
10. **Make limits and evidence part of the product.** Durability, anonymity,
    independence, availability, scale, and privacy are claims only when their
    named assumptions and tests pass. Unknown and degraded states remain
    explicit.
11. **Preserve consent, safety, and user exit.** Bots have no ambient access;
    recording and transcription require consent; contribution can pause and
    drain; deletion reports its actual reach; and E2EE has no content backdoor.
12. **Ship in reviewable vertical slices.** Architecture decisions, threat
    models, test vectors, adversarial fixtures, packaging evidence, and
    limitations precede production claims.

## Non-goals

Wobbegong does not promise:

- unstoppable, untraceable, or perfectly anonymous communication;
- protection after an endpoint is compromised, a recipient copies or forwards
  content, every route is blocked, all recovery material is lost, or enough
  storage shards are captured or deleted;
- that public keys, IP prefixes, ASNs, device attestations, accounts, or
  discovery records prove unique humans, machines, operators, or physical
  failure domains;
- that every new user automatically increases bandwidth, storage, compute, or
  durability, or that a banked token guarantees future physical supply;
- a blockchain, wallet, or market in the messaging hot path;
- proof-of-work, inflationary mining, idle-capacity rewards, token-weighted
  governance, a chain per community, bridges, cash redemption, exchange
  listing, or an investment/profit product;
- anonymous arbitrary-code execution, requester-controlled runtimes, private AI
  training or fine-tuning, or tightly synchronous wide-area training under the
  current workload-safety moratorium;
- scraping, credential harvesting, client impersonation, self-bots, or policy
  evasion to integrate closed services;
- provider access to E2EE plaintext for universal scanning or a moderation
  backdoor; or
- production security, availability, durability, rollback resistance, or
  economic value from passing the current local state-machine tests.

## Staged platform order

Promotable clients are delivered in this fixed order:

1. an installable, device-tested **Linux desktop reference client**;
2. a signed **GrapheneOS** client whose normal operation requires no Google
   services;
3. **broader Android** distribution and device/OEM support while preserving
   the no-Google path; and
4. **Apple**, including iOS and macOS integration, packaging, and physical-
   device tests.

Windows remains a post-Apple desktop packaging target unless a superseding ADR
reschedules it. Native work for a later stage waits for the preceding exit
gate. The sole early exception is a manually invoked, one-shot, predeclared
aggregate-time-boxed, disposable, and nonblocking shared-boundary compile probe
or minimal lifecycle call. It cannot become recurring CI or a client and cannot
reorder the promotion gates. Detailed exit criteria are in
[`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md) and the decision is recorded in
[ADR 0004](adrs/0004-platform-delivery-order.md).

## Honest current status

As of the current repository state, Wobbegong is pre-alpha research plus Rust
M0 protocol and accounting foundations. The Linux-hosted workspace tests pass,
but there is no end-user application or supported deployment platform.

Implemented code currently includes:

- a bounded opaque carrier-envelope and replay-admission boundary;
- a locally crash-safe, overlap-aware installation resource ledger with
  explicit genesis/recovery and optional authenticated-tip recovery;
- verified-hook-driven, quality-preserving one-for-one storage-match
  accounting, bounded slashing, and appeals;
- measured relay-pool and fixed-runner work-verification state machines with
  bounded local recovery;
- valueless clearing, economics, mint, recycling, journaling, and projection
  fixtures for conservation, replay, crash, and one-use-transition tests;
- an experimental bounded Linux client-core/standard-I/O boundary, synthetic
  v1/v2/v3 fixtures, GTK4 and Qt Quick controls, and internal staging checks,
  none of which is an installable or supported client; and
- a portable mobile policy evaluator; no GrapheneOS, broader Android, or Apple
  cross-target job is currently configured or run.

Those components do **not** yet provide endpoint encryption, identity and room
protocols, a product client, homeserver, carrier daemon, media stack, native
mobile wrapper, real storage placement/auditing, compute sandbox, shielded wallet,
zero-knowledge circuits, randomness beacon, BFT validator network, global
cross-subsystem coordinator, or independently anchored finality. Synthetic
ciphertext bytes are used in examples and tests; the protocol crate does not
encrypt them or prove that a caller did.

The coordinator-visible recycling fixture is not the target private token and
must not become a transparent fallback. The clearing/economics/mint code is
legacy M0 scaffolding rather than an authorized value path. Local journals and
checksums detect selected corruption and recover torn writes, but local state
alone does not prevent a valid-prefix rollback.

Two independent moratoria remain active:

- the **crypto-economic moratorium** prohibits a live or value-bearing token,
  wallet, reward, validator network, auction, bridge, cash path, or public
  capacity market; and
- the **workload-safety moratorium** prohibits external anonymous job intake,
  requester-supplied or arbitrary code, private AI work, and training or
  fine-tuning.

Specifications, formal models, synthetic valueless fixtures, deterministic
simulators, and isolated reviewed-library experiments are permitted. Only a
later ADR naming the exact capability and completed independent review gates
may lift either moratorium; lifting one never lifts the other.

## What success looks like

Wobbegong succeeds when a person can use a polished community client without
understanding its topology; native content remains protected from every carrier
and service role not explicitly authorized as a conspicuous decrypting
participant; independently operated infrastructure can be replaced without
changing identity; loss and degradation are reported truthfully; and optional
sharing produces measured net useful capacity without making communication
depend on economics.

Later capacity-federation success additionally requires demonstrable fixed-
supply conservation, double-spend resistance, shielded accounting, independent
finality and recovery, service-specific verification, bounded validator pay,
private market behavior, honest scarcity, and safe workload execution. Until
those properties pass the master plan's adversarial gates and independent
review, they remain design objectives rather than product capabilities.
