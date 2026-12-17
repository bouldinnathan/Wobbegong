# Threat model

## Status, scope, and claim boundary

This is the working threat model for Wobbegong's intended communications,
cooperative-capacity, and optional capacity-federation architecture. The design
source of truth is [`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md); the
implemented component boundaries are in [`ARCHITECTURE.md`](ARCHITECTURE.md).

Wobbegong is pre-alpha and has not received an independent security review. It
must not be used for sensitive communications, valuable resource credits,
hostile arbitrary workloads, or a public federation. This document separates:

- **Implemented M0 fixtures:** bounded local Rust state machines and injected
  verification interfaces used to test invariants with synthetic data; and
- **Future production design:** endpoint E2EE, identity/device state, native
  clients, networking, storage placement and audits, sandboxed work, shielded
  accounting, reviewed BFT finality, external anchors, and operational
  response procedures that do not yet exist.

An M0 type named `ciphertext`, `proof`, `verified`, `randomness`, `checkpoint`,
or `receipt` does not establish that property end to end. In several crates the
test harness supplies synthetic bytes or a fail-closed hook. Passing local unit
tests proves only the tested deterministic transition under its inputs.

## Security objectives

The intended system prioritizes these properties:

1. **Content confidentiality and authenticity:** only authorized endpoints and
   explicitly declared, conspicuous decrypting participants receive usable
   plaintext or content keys, each within its exact room/call/job/publication
   scope. Ordinary carriers and infrastructure never qualify.
2. **Authorization integrity:** identity, device, membership, bot, importer,
   repair, relay, storage, work, and spending capabilities cannot be silently
   broadened or replayed.
3. **No silent downgrade:** route, E2EE, anonymity, bot, and platform policies
   fail closed when a requested mode cannot be preserved.
4. **Event and accounting uniqueness:** duplicate delivery is harmless at the
   application layer; one resource, receipt, reward source, spend lineage,
   reservation, or compensation source cannot authorize two outcomes.
5. **Bounded resource use:** network amplification, retained control state,
   storage, bandwidth, CPU/GPU, memory, energy, and egress stay within explicit
   consent and admission limits.
6. **Honest durability and availability:** the UI distinguishes local,
   queued, replicating, durable-under-a-named-profile, under-replicated,
   repairing, at-risk, expired, and unavailable states using fresh evidence.
7. **Recoverable, ordered state:** crashes and ambiguous writes do not create a
   competing spend or reservation; production value waits for quorum finality
   and independently retained complete-state anchors.
8. **Communication/economics separation:** identity, messages, rooms,
   moderation, personal storage matching, and protected control/basic text do
   not depend on a wallet, ledger, validator network, or capacity contributor.

Availability is conditional, not absolute. The communication target assumes
uncompromised endpoints with a valid verified contact record, or an
uncompromised bootstrap path, and at least one reachable mutually permitted
carrier for the requested lane. Durable recovery additionally requires a
reachable valid reconstruction threshold under the selected profile or an
authorized complete replica.

## Assets

| Asset | Required protection |
| --- | --- |
| Message, file, filename, reaction, relationship, image, voice, video, screen-share, and semantic event plaintext | Confidentiality and authenticity to the authorized endpoint set plus exact consented decrypting participants; no carrier-readable downgrade |
| Content, room, epoch, job-local, device, identity, recovery, and wallet keys; recovery factors and shares | Least-privilege custody, secure local storage, rotation/revocation, and no non-endpoint key/payload combination for one scope except an explicitly authorized decrypting task recipient for a separately created manifest-bound job copy; that exception receives no source room/object key or unrelated data |
| Portable identity, device membership, room membership, roles, moderation decisions, capabilities, invites, and access/OAuth tokens | Authenticity, freshness, revocation, replay resistance, scope isolation, and recoverability without a mandatory project authority |
| Contact records, room and membership graph, presence, identity links, content type, object locators, search indexes, timing, size, IP/network identity, push metadata, file metadata, and route state | Minimize and compartmentalize disclosure; document unavoidable adapter- and lane-specific leakage |
| Endpoint local state, encrypted backups, placement manifests, shard handles, recovery policies/bootstrap bundles/checkpoints, and moderation/report evidence | Confidentiality where applicable, integrity, freshness, bounded disclosure and recovery, and honest deletion state |
| Physical disk, link, CPU/GPU, RAM/VRAM, energy, device, and egress budgets | Explicit consent, atomic reservation, overlap-aware accounting, continuous policy enforcement, and clean drain |
| Personal `StorageMatchAccount`, audit evidence, holdbacks, slashes, appeals, and provider-byte-time reservations | Same-credential, nontransferable, quality-preserving 1:1 conservation and protection from replay, self-credit, and abusive slashing |
| Work manifests, task inputs/results/checkpoints, verifier decisions, and runtime policy | Exact plaintext-recipient disclosure, provenance, isolation, bounded execution, correctness evidence, and one-use settlement |
| Future shielded notes, commitments, nullifiers, bids, escrows, bonds, taxes, settlement roots, wallet backups, and immutable supply | Confidentiality as declared, conservation, uniqueness, finality, availability, recovery, and scoped auditability |
| Availability of communication, mailbox, relay, media, storage repair, verification, and clearing services | Graceful degradation, bounded queues, multipath recovery, admission control, and explicit failure rather than policy weakening |

## Security non-goals

The system cannot guarantee secrecy or recovery after endpoint compromise,
recipient forwarding or recording, coercion of an authorized person, loss of
all keys and recovery factors, capture or deletion of a reconstruction
threshold, or compromise of a declared trust threshold. It does not promise
perfect anonymity, resistance to a global traffic observer, delivery through a
total network shutdown, proof of unique people/hardware/operators, guaranteed
future capacity, universal remote deletion, or safety for arbitrary hostile
code. These cases must remain visible limitations, not implicit guarantees.

## Actors and adversary capabilities

### Endpoints and people

- An **honest endpoint** follows the protocol and protects its local secrets.
- A **compromised endpoint** may expose keys, plaintext, local indexes, device
  state, and future wallet material, and may emit valid malicious actions under
  its authority.
- An **authorized but malicious recipient** may screenshot, record, copy,
  republish, or falsely report content. E2EE cannot prevent recipient betrayal.
- A **malicious inviter, member, moderator, room owner, or community operator**
  may abuse legitimate powers, fork policy views, spam, censor, or manipulate
  reports.
- A **spammer, raider, phisher, or malicious file sender** may exploit invites,
  message requests, mentions, attachments, previews, reports, and expensive
  downstream work. A **support agent** may solicit secrets or misuse legitimate
  recovery and incident-handling access. No support role is a key authority.

### Communication and storage services

- A carrier adapter, ISP, proprietary platform/API, federation peer, directory,
  rendezvous/DHT/bootstrap service, homeserver, mailbox, cache/seed, object
  store, relay, TURN server, SFU, push provider, or backup operator may observe
  permitted metadata, replay, delay, reorder, duplicate, corrupt, selectively
  drop, block, log, correlate, or falsely acknowledge traffic.
- A Tor exit where the selected flow uses one, an I2P peer/router, IRC network,
  ownCloud service, or optional Sia backend has its protocol-specific observer,
  blocking, retention, account, and availability powers. None substitutes its
  transport identity for a verified Wobbegong endpoint.
- A malicious storage provider may discard or outsource shards, lie about
  capacity or location, pass one kind of possession check and later withhold,
  grind challenge paths, replay old evidence, or coordinate exit with others.
- A malicious repair steward may over-read, redirect placement, exceed a
  budget, choose a correlated replacement, or attempt delete/overwrite.
- A placement witness, proof attester, auditor, or accounting quorum member may
  sign stale/conflicting state, invent evidence, censor a provider, or collude
  with a requester, provider, accuser, repair selector, or beneficiary.
- Sybil providers may present many keys, addresses, virtual machines, or
  discovery records controlled by one operator.

### Identity and recovery services

- A malicious homeserver or key-consistency/transparency service may substitute
  a device key, present a split view, suppress a revocation, or replay an old
  alias, device-list, or recovery generation.
- A recovery guardian, guardian quorum, recovery-state witness, recovery vault
  or encrypted catalog store may withhold, equivocate, roll back, enumerate,
  correlate, or release a share without satisfying the enrolled admission
  policy. `t` colluding counted guardians can recover by design.
- An attacker may steal or phish a recovery admission factor, substitute the
  fresh requester/recovery-device key, destroy the only bootstrap bundle, or
  compromise a VSS dealer/setup. Guardians, witnesses, proof roles, and payload
  roles may also collide behind one effective operator despite distinct keys.
- A recovery bootstrap factor or bundle is an authority-bearing user secret,
  not a project lookup key. Its loss may make recovery unavailable; compromise
  may authorize exactly the paths declared by the enrollment policy.

### Resource and settlement participants

- A work requester may submit hostile data, try to escape a runner, exfiltrate
  provider data, consume unpriced resources, duplicate assignments, or falsely
  dispute a result.
- A provider may fake work, reuse evidence, withhold output, leak job plaintext,
  or claim incompatible hardware. A verifier may collude, plagiarize another
  verifier's result, accept bad output, or create conflicts strategically.
- A scheduler may substitute a requester key, beneficiary, runtime, assignment,
  or verifier roster, duplicate work, or conceal a plaintext recipient.
- In legacy ticket designs, a blind ticket issuer may over-mint; an allocation
  journal or spent-state witness/service may fork, roll back, reuse a reserve,
  allocation, issuance permit, or nullifier, or revive state from backup. A
  charging server may waive required tickets for favored traffic. These are
  explicit trust-boundary failures, not properties signatures alone prevent.
- A future market participant may double-spend, restore stale state, replay a
  receipt, self-trade, wash trade, create circular demand, front-run or omit
  bids, withhold decryption shares, bias randomness, split identities, shelter
  funds in fake locks, or exhaust proving and retained-state limits.
- A capacity-federation member may default or censor; a community treasury may
  be compromised or insolvent; a reservation provider may overbook or refuse
  service after locking funds. A threshold-mint participant in retained legacy
  experiments may equivocate, leak shares, or issue competing batches.
- Future validators may equivocate, censor, collude, lose keys, withhold data or
  randomness, finalize an invalid transition, or partition into competing
  views. Token wealth, node count, and claimed capacity are not acceptable
  trust roots.
- A complete-state checkpoint anchor bucket may withhold, delete, roll back,
  equivocate about, or falsely acknowledge retained final state. Anchor
  receipts preserve evidence under a declared fault model; they do not grant
  authority to order a transition or make a local journal independently final.

### Software and operational actors

- Bots, plugins/extensions, webhooks, import archives, remote media, and
  closed-platform APIs may deliver malicious content, steal tokens, exploit
  parsers, inject AI prompts, or exceed granted scopes.
- Import parsers, registries, build systems, dependencies, signing keys, update
  infrastructure, OS vendors, app stores, notification brokers, and
  administrators may be compromised or coerced.
- A local or global network adversary may correlate timing and volume, block
  all known paths, eclipse discovery, perform denial of service, or observe
  both ends of a route. Wobbegong does not claim resistance to a global passive
  adversary or total network control.

## Trust boundaries and data flow

| Boundary | Data allowed to cross | Data that must not cross | Current status |
| --- | --- | --- | --- |
| Endpoint event model -> shared crypto core -> carrier adapter | Padded, replay-safe ciphertext frames; opaque path-scoped route tags; expiry and minimum delivery metadata | Plaintext semantics, filenames, social graph, content keys, identity/recovery private keys | **Future.** The M0 protocol models bounded opaque frames and claim/replay admission but accepts synthetic caller bytes; no endpoint crypto or adapter process exists. |
| Endpoint -> homeserver/mailbox/federation peer/object store | Encrypted events, envelopes, encrypted objects, scoped capabilities, bounded routing and retention metadata | Native conversation plaintext and usable content keys | **Future.** No homeserver, mailbox, federation transport, or storage service is implemented. |
| Inner E2EE object -> packing/erasure coding -> storage/repair providers | Padded immutable ciphertext shards, unlinkable handles, lease/audit commitments, scoped repair authority | Object plaintext, room keys, unrelated object authority, delete/overwrite authority | **Future.** M0 storage-match accounting exists; real coding, placement, challenges, retrieval, and repair do not. |
| Endpoint -> relay/TURN/SFU -> endpoint | Transport ciphertext or `ProtectedMediaFrame` plus explicitly allowed forwarding/RTP metadata | Media keys and unprotected encoded media | **Future.** M0 relay accounting is not a relay daemon, TURN integration, or media-E2EE path. |
| Recovering endpoint -> recovery witnesses/guardians -> encrypted vault/catalog | Fresh challenge, policy/generation and revocation commitments, encrypted locator/catalog state, and guardian shares sealed to the authenticated fresh recovery-device key | Room semantics, payload handles, active identity signing key, current room/call state, or a guardian's unscoped plaintext share log | **Future.** No recovery protocol, witness quorum, guardian service, VSS integration, or vault exists. |
| Sender/endpoint -> selected compute runtimes and verifiers | Only manifest-listed task plaintext, job-local keys, bounded inputs, signed runner policy, encrypted checkpoints/results | Room, identity, recovery, or unrelated-job keys and data | **Future.** M0 validates fixed-runner manifests and outcomes but provides no sandbox or external execution. |
| Native OS wrapper -> push provider | Opaque wake hint and minimum platform routing metadata | Message content, filenames, content keys, unrestricted social graph | **Future wrapper.** The current platform-policy crate only validates caller-reported wake and contribution conditions. |
| Physical resource ledger -> storage/work/relay role | One authenticated installation reservation and its exact typed limits | A second independent capacity counter or authority to mint value | **Partly implemented locally.** Cross-role production coordination and hardware-truth evidence remain missing. |
| Recovered Work/Relay outcome -> capacity-bank projection -> economics | Canonical, bounded, versioned, reverified one-use receipt and typed mapping | Raw/provisional outcome treated as final; personal storage-match entitlement | **Implemented only for legacy valueless M0 fixtures.** Complete cross-store atomicity and external finality are missing. |
| Legacy blinded issuer/accounting journal -> spent-state witnesses | Domain-scoped permits/commitments, bounded allocations, complete nullifiers, canonical epochs/checkpoints and quorum receipts | Object, room, contact, or personal storage-match linkage; authority to waive conservation checks | **Legacy valueless M0 interfaces only.** Reviewed blind issuance, replicated accounting, independent witness finality, and production privacy do not exist. |
| Future wallet/bid client -> clearing validators -> external anchors | Shielded commitments, nullifiers, contract/proof-policy commitments, encrypted bids, aggregate transitions, roots and finality evidence | Messages, rooms, contacts, plaintext bids, provider locations, task payloads, personal storage-match state | **Future and prohibited from activation.** There is no wallet, ZK circuit, BFT network, auction, or anchor service. |

Authorized endpoints necessarily combine keys with ciphertext/plaintext while
using content. The separation goal applies to non-endpoint service principals:
no one such principal should receive both content-bearing payload and usable
content-key material for the same declared scope. Different keys, IPs, ASNs,
VMs, attestations, or claimed regions are evidence categories, not proof of
physical or operator separation.

## Threats, controls, and residual failures

| Threat | Intended control | Residual risk or current limitation |
| --- | --- | --- |
| Carrier or service reads native content | Endpoint application-layer E2EE before every adapter; separate key/data custody; protected media frames; minimal role capabilities | Timing, size, rate, lane, endpoint/network identity, and route failure may remain visible. No production crypto path exists yet. |
| Plaintext or anonymity downgrade | Cryptographically bind suite, membership epoch, route policy, padding class, fragmentation, and downgrade protection; fail closed when no permitted path exists | A strict policy can make communication unavailable. Current M0 does not implement negotiation or E2EE. |
| Replay, duplicate application, nonce reuse, or capability-budget burn | Path-scoped replay state, two-phase side-effect-free claim admission, idempotent application, monotonic/fenced epochs, and durable rebuild | The protocol replay state is in-memory; restart needs complete rebuild or a new authenticated path epoch. Application event idempotence and nonce management are future work. |
| Identity/device impersonation, stale membership, or key loss | Reviewed identity/device protocol, verified contacts, signed state, device add/revoke, secure OS storage, backup and recovery ceremonies | Not implemented. Endpoint compromise and loss of all keys/recovery material remain catastrophic for affected scope. |
| Homeserver/key service substitutes a device or gives split views | Room-scoped credentials, root-signed bindings, auditable key consistency, gossip/witness/checkpoint comparison, signed device lists and revocation | A newly installed or isolated client without an honest comparison path cannot always detect a split view immediately. No key-consistency implementation exists. |
| Recovery factor theft, requester-key substitution, unauthorized guardian release, VSS compromise, stale witness, vault rollback, or `t`-guardian collusion | Enrollment-time factor/admission policy; fresh authenticated recovery-device key and challenge; HPKE-sealed indexed shares; declared `(g,t)` and witness quorums; operator-bucket limits; generation/revocation checkpoints; outgoing-quorum fencing; bundle updates; role separation and rate limits | Threshold recovery is future work. A factor accepted by `t` guardians authorizes recovery by design; `t` colluding guardians or a compromised setup can defeat the named profile. Lost factors/bootstrap paths can make recovery unavailable. |
| Homeserver, directory, mailbox, relay, or provider censorship | Replaceable/self-hosted roles, direct and multipath routes, independent discovery views, store-and-forward, explicit degraded state | All-route blocking, eclipsed bootstrap, global shutdown, and lane-specific unavailability remain possible. |
| Traffic analysis and social-graph correlation | Rotating path-scoped tags, padding classes, route separation, Tor/I2P-only modes, minimized push hints, local search | No claim of anonymity against a global observer; distinctive timing, volume, carrier APIs, or small cohorts may identify activity. |
| Malicious recipient, screenshot, forwarding, or false report | Recipient verification, room policy, consent indicators, scoped reporting evidence, appeals, and endpoint safety | Cryptography cannot make an authorized recipient forget plaintext or prevent external capture. |
| Spam, raid, phishing, malicious attachment, archive bomb, or unsolicited work amplification | Message requests/quarantine, invite and capability limits, sender/fanout quotas, bounded parsers and previews, executable warnings, local scanning, block/report/appeal, and receiver-authorized work budgets | These user-facing controls are future work. An authorized recipient may still open harmful content, and E2EE prevents infrastructure from pre-reading native files. |
| Storage provider lies, discards, withholds, corrupts, outsources, or replays evidence | Future unpredictable committed challenges, timed retrieval, threshold reconstruction, canonical transcripts, lease bounds, repair, probation, holdback, one bounded evidence-based slash, and appeal | Receipts and possession samples are not permanent durability proof. Current storage-match hooks do not perform real audits or placement. |
| Sybil storage/relay/validator identities fake diversity | Multiple discovery views; conservative buckets for operator/device/prefix/ASN/region/source/correlation; one counted shard/vote per indistinguishable bucket; measured simultaneous bottlenecks | These are heuristics and declared trust assumptions. Current code cannot prove unique disks, links, operators, people, or buildings. |
| Physical resource is reserved through multiple roles | One installation-wide overlap-aware resource ledger; admission closed until initial/restart reconciliation; atomic typed reservations | Implemented locally, but host truth and differently labeled shared bottlenecks require external measurement; local recovery can be rolled back without an authenticated tip. |
| Self-storage, advertised capacity, circular traffic, or fake work creates credit | Independent funding and assignment, service-specific proof, conflict-filtered verifiers, one-use service receipts, no offer/heartbeat reward, and service tax | M0 work/relay outcomes are provisional. A global coordinator and production verification policies do not exist. |
| Personal storage entitlement is overspent, transferred, or upgraded from weak service | Same-credential nontransferable ledger; actual provider-byte-time accounting; class compatibility; one-use assignments and tombstones; discounts, holdbacks, slashes, and physical ceilings | Current state machine depends on injected canonical hooks and authenticated time. Global evidence-use and operator/Sybil coordination remain future work. |
| Crash ambiguity, torn write, clean-prefix rollback, or stale restore duplicates state | Create-only/open-existing APIs, checksummed bounded journals, protected frame lengths, prepared intents, exact retries, externally authenticated expected tips, future quorum finality and independent complete-state anchors | Several M0 stores detect torn/corrupt tails and support exact-tip open, but local checksums do not prevent valid-prefix rollback. No complete cross-subsystem coordinator/finality exists. |
| Ticket issuer over-mints; accounting/nullifier or committee/issuer epoch forks; spent state rolls back; reserve/allocation is reused; server waives checks | Domain-separated journals, derived bounded units, one-use full nullifiers, quorum intersection/freshness, outgoing-epoch fencing, independent checkpoint roots, restore challenge, and fail-closed server admission | These controls describe legacy/domain-local designs and future coordination. A malicious accepted issuer or quorum at/above the declared bound can violate scarcity; current M0 has no deployed quorum. |
| Future token double spend, inflation, duplicate compensation, or escrow reuse | Immutable fixed supply, shielded commitments, confidential values, one-use nullifiers/source IDs, mutually exclusive payment paths, exact partition equations, BFT ordering, finality, and anchors | Target only. Legacy M0 fixtures are transparent/valueless and do not provide a shielded wallet, consensus, or external finality. |
| Future pool reclamation targets holders, leaks ages, is biased, omitted, or rerolled | No age field; uniform sampling by eligible unlocked unit; candidate/root/beneficiary binding; delayed independent randomness; without-replacement selection; atomic nullification/reissue; caps and exact retry | M0 is a coordinator-visible oracle with injected randomness. Private forced reclamation is unsolved and disabled; the first shielded profile queues when the pool is empty. |
| Future sealed bid is front-run, omitted, malleated, decrypted selectively, or withheld | Private quotes; epoch-batched threshold-encrypted bids; canonical eligibility/allocation/tie-break rules; authenticated shares; proof and transcript availability; atomic refund without reroll | Target only. Thin markets, distinctive jobs, collusion, and network/provider metadata still leak information. |
| Validator capture, fork, censorship, or rewarded waste | Mature permissioned BFT; capped independently governed roster; correlated-domain rules; token-independent weight; useful assigned duties; capped tax share; bonds, evidence and appeal; no pay for replay/redundancy | Target only. A quorum coalition is an explicit scarcity and integrity failure, and no BFT network exists today. |
| Federation member default/censorship, treasury insolvency/key theft, or reservation overbooking | Purpose-bound funded escrow, beneficiary authorization, multisignature treasury policy, exact compatible physical locks, bounded provider/validator bonds, one terminal outcome, timeout/refund/default and appeal rules | Future only. A token balance is not capacity; hard service is unsupported unless every physical/funding/bond lock is live and independently final. |
| Hostile compute escapes, exfiltrates, poisons output, or exhausts a contributor | Independent runtime policy; signed allowlisted fixed runners/parsers; CPU/GPU/RAM/disk/egress/network/device limits; application-specific independent verification; pause/drain/kill switch | Current code validates metadata but runs no workload sandbox. Arbitrary code, external jobs, private AI work, and training/fine-tuning are prohibited. |
| Relay becomes open proxy, reflection source, or DDoS amplifier | Reservation-scoped lanes, destination capability, port/destination policy, byte/rate/hop/amplification ceilings, no arbitrary dialing, abuse handling, and kill switch | No relay daemon exists, so network enforcement is untested. A relay still sees adjacent path and traffic metadata. |
| Bot, extension, webhook, importer, or media parser gains ambient access | Narrow manifest capabilities, command-only default, room/user consent, sandbox, signatures/provenance, token isolation, parser quarantine, official import paths | Extension/import systems are not implemented. Authorized scopes still reveal their declared data and supply-chain compromise remains possible. |
| E2EE is abused or deletion is overstated | User-controlled reporting, endpoint safety, community policy, bounded retention, key destruction, stop-renewal/advertising, scoped GC request, appeals, and explicit `remote unknown` state | Providers cannot inspect plaintext; adversarial hosts and recipients may retain copies. Decentralization does not remove operator legal duties. |
| Control-plane, parser, proof, or retained-state exhaustion | Pinned count/byte/work limits before expensive hooks or mutation; quotas per role/federation; bounded parsing; backpressure; tombstones retained; anchor-proven future compaction | M0 components deliberately freeze fresh growth at limits. Production compaction and process isolation remain future gates. |
| Update, dependency, signing, or platform compromise | Reviewed dependencies, SBOM/provenance, reproducible builds, signed artifacts, verified update/rollback, platform secure storage, least-privilege entitlements | The source-tree updater can stage one bounded immutable GitHub release ZIP after size/digest checks, but same-service metadata is not publisher authentication and activation is hard-disabled. Signed release verification, rollback, OS/app-store compromise, and device seizure remain outside guaranteed protection. |

## Assumptions and explicit failure cases

The intended guarantees depend on all applicable assumptions below:

- communicating endpoints and their cryptographic implementation are
  uncompromised during the protected operation;
- contact verification or the selected bootstrap path is authentic;
- at least one mutually permitted carrier supports and can reach the requested
  lane; store-and-forward does not imply live-media availability;
- reviewed cryptographic libraries, protocol parameters, randomness, secure
  storage, and entropy behave as specified;
- the room's authorized endpoint set is correct and recipients honor the
  disclosure policy outside the protocol;
- any selected key-consistency comparison path contains enough fresh honest
  witnesses to detect substitution within its documented detection window;
- a threshold-recovery profile's VSS/setup, admission factors, counted guardian
  and witness buckets, fresh challenges, encrypted catalog, and generation
  transitions satisfy its declared Byzantine/intersection/liveness bounds;
- a durability claim has a fresh retrievable reconstruction threshold under
  its exact `(k,n)`, placement, correlated-loss, and failure-domain profile;
- resource observations, authenticated monotonic time, assignments, funding,
  and verification quorums meet their declared independence and freshness
  assumptions;
- local physical-ledger reconciliation sees the resource pools that cooperating
  roles could overlap, and any external exact recovery tip is authentic;
- a future settlement system retains the declared BFT safety quorum, data
  availability, finality, anchor, key-rotation, and wallet-recovery assumptions;
  and
- native wrappers accurately report OS state and can enforce cancellation and
  resource reservations that the portable policy accepts.

Wobbegong does not prevent or promise recovery from:

- endpoint seizure, malware, copied keys, malicious authorized recipients,
  screenshots, recording, forwarding, coercion, or compelled disclosure;
- complete network shutdown, radio jamming, all-route blocking, every
  rendezvous/bootstrap path being denied, or a global traffic-correlation
  adversary;
- loss of all identity/recovery keys, all authorized complete replicas, or at
  least the reconstruction threshold of valid shards;
- a malicious quorum or accepted trust root outside the named fault bound;
- theft of a recovery factor whose declared admission policy is sufficient,
  collusion of the declared recovery threshold, or destruction of every usable
  bootstrap path;
- proof that apparently separate public keys, IPs, VMs, devices, operators, or
  regions are physically independent;
- guaranteed future service from a token balance, hard work that lacks an
  exact compatible physical reservation, or market liquidity in a rare class;
- an OS preventing reliable background execution or notification delivery; or
- removal of every adversarially retained copy after an authorized deletion.

When one of these assumptions fails, the product must show the resulting
unknown, degraded, at-risk, unavailable, frozen, or unrecoverable state rather
than relabeling it as secure or silently weakening policy.

## Implemented M0 security evidence

The current code supplies useful invariant fixtures, but each has a deliberately
narrow proof boundary:

| M0 component | Evidence it can provide | Evidence it cannot provide |
| --- | --- | --- |
| `wobbegong-protocol` | Bounded frame/expiry checks, opaque capability admission, accepted/pending replay and quota behavior in tested process state | Encryption, identity, application exactly-once behavior, durable replay across restart, or network metadata privacy |
| `wobbegong-resource-ledger` | Overlap-aware local reservations, closed-before-reconciliation recovery, torn/corrupt frame checks, optional expected-tip verification | Honest capacity, unique hardware/operator, consensus, or rollback resistance from a local file alone |
| `wobbegong-storage-match` | Tested quality/byte-time conservation, one-use records, hook-bound evidence, bounded slash/appeal transitions and limits | Real possession/retrieval, global evidence uniqueness, Sybil resistance, placement diversity, or funded repair |
| `wobbegong-relay-pool` | Tested measured-offer admission, exact-ID deduplication, reservation/outcome accounting, time/epoch fences, and local recovery | A relay network, open-proxy prevention, physical-link independence, path anonymity, or economic finality |
| `wobbegong-work-verification` | Tested fixed-runner manifest admission, funded-source hooks, conflict-filtered quorum decisions, one-assignment limit, and crash-ambiguous intent recovery | Runtime sandboxing, code execution safety, output truth beyond the injected verifier policy, or external finality |
| Clearing/economics/mint/state-store/capacity-bank crates | Valueless deterministic conservation, nullifier/purpose, one-use projection, bounds, journaling, and ambiguous-write fixtures for legacy M0 models | Target fixed-supply shielded token, mature BFT, real threshold cryptography, wallet privacy, atomic global composition, or value |
| `wobbegong-federation-recycling` | Transparent fixed-supply/class conservation oracle, tax arithmetic, one-use sources/locks, bounded uniform-unit selection, anti-reroll transition shape, and local journal replay | Private ownership, a common cross-resource token, unbiased live beacon, forced private selection, consensus, external anchors, or production deployment |
| `wobbegong-platform-policy` | Pure policy decisions from caller-reported wake capabilities and mobile constraints | Native OS observation, cancellation, secure storage, push delivery, background execution, packaging, or device support |

No current fixture has authority to reinterpret another component's provisional
outcome as production value. The Work/Relay receipt adapter exercises a legacy
projection boundary, but a coordinator spanning producer, physical, economic,
wallet, clearing, and anchor state is still missing.

## Active moratoria

Two independent fail-closed gates apply repository-wide.

### Crypto-economic moratorium

Allowed work is limited to specifications, formal models, synthetic valueless
fixtures, deterministic simulations, test vectors, and isolated experiments
with reviewed libraries. The repository must not activate a transferable or
value-bearing token, wallet, faucet/reward, validator network, auction, market,
slashing contract, bridge, cash path, exchange listing, custom production
zero-knowledge/MPC/randomness construction, or economically valuable external
service. A friends-only deployment does not remove double-spend, ordering, and
recovery requirements for banked transferable credits.

### Workload-safety moratorium

External anonymous job intake, requester-supplied or arbitrary code, private AI
work, training, and fine-tuning remain prohibited. Only synthetic local data
and narrow reviewed fixed-runner experiments that cannot accept money or
external jobs are allowed.

The gates are independent. Lifting economic restrictions does not authorize
hostile workloads, and approving one runner does not authorize a token or
market. Passing a test or spike lifts neither gate. A later ADR must name the
exact capability, threat-model changes, independent reviews, and operational
controls it authorizes.

## Verification and release gates

No production claim should be made merely because a narrower unit test passes.
At minimum, the relevant groups below must be evidenced before promotion.

### Secure communications

- Select mature reviewed identity, device, group, content, transport, media,
  and local-storage cryptography; publish protocol details, vectors, dependency
  parameters, and audit results.
- Capture every named server-side and on-wire artifact and demonstrate that it
  reveals no native plaintext, semantic label, filename, or content key while
  separately documenting timing, size, lane, address, and carrier metadata.
- Exercise malicious carriers for replay, reorder, duplication, truncation,
  corruption, delay, downgrade, route loss, capability exhaustion, nonce reuse,
  failover correlation, and exactly-once application behavior.
- Test identity creation/recovery, device add/revoke, stale membership, backup,
  loss, compromise, secure storage, and fail-closed contact/bootstrap behavior.
- Exercise malicious VSS/setup, stolen and phished admission factors,
  requester-key substitution, unauthorized share release, guardian
  equivocation/withholding/collusion, isolated stale witnesses, role/operator
  collision, bootstrap loss, and vault/generation rollback against every
  declared recovery profile and its exact quorum inequalities.
- Obtain independent protocol and implementation review before a production-
  security claim.

### Cooperative storage, bandwidth, and personal matching

- Demonstrate actual encrypted-object packing, erasure coding, independently
  observed placement, unpredictable possession challenges, timed retrieval,
  threshold reconstruction, bounded keyless repair, clean drain, and honest
  durability-state expiry.
- Pass malicious-host, withholding, outsourcing, stale-proof, audit-grinding,
  repair-conflict, Sybil/eclipse, correlated-exit, overbooking, crash/rollback,
  amplification, DDoS, and retained-state exhaustion fixtures.
- Prove that 1 GiB-day of eligible audited contribution admits at most 1
  GiB-day of actual compatible provider allocation after replication/encoding
  and overhead, while offers, self-storage, bearer value, sponsorship, and
  unrelated work admit none.
- Publish the exact workload, opt-in, reachability, overhead, failure-domain,
  supply, demand, confidence, and degraded-state assumptions behind any claim
  that participation increases useful capacity.

### Optional shielded capacity federation

- Preserve the immutable common supply across shielded spends, pool rewards,
  escrows, bids, settlements, taxes, validator/verifier compensation, bonds,
  slashes, refunds, crash recovery, restore, and scoped disclosure in formal
  models and adversarial simulations.
- Use a mature reviewed permissioned BFT system with declared safety/liveness
  thresholds, independent data availability and complete-state anchors,
  rotation/recovery, bounded validator duties and compensation, and tested
  partition/stale-restore behavior.
- Require canonical one-use nullifiers and compensation sources, two
  interoperable implementations where specified, independent circuit/protocol
  audits, wallet backup/recovery tests, and at least the master plan's
  double-spend, supply-drift, proof-mutation, validator-capture, wash-trade,
  fake-work, mass-redemption, and provider-default campaigns.
- Validate private quote/sealed-bid correctness, omission, malleation,
  decryption-share withholding, no-reroll refund, front-running, collusion,
  thin-market leakage, denial-of-service, exact compatible capacity locks, and
  one terminal settlement outcome.
- Keep uniform private reclamation disabled until its complete live-set,
  unbiased unit selection, atomic forced reissue, wallet discovery,
  anti-omission, anti-bias, anti-reroll, and scalability properties receive two
  implementations and independent cryptographic review.
- Cite a later ADR that explicitly lifts the exact economic capability before
  any pilot; otherwise it remains valueless and disconnected.

### Compute and extensions

- For each workload class, independently review the runner/parser and isolation
  boundary; enforce atomic CPU/GPU/RAM/VRAM/disk/egress/network/device limits;
  authenticate complete checkpoints; test hostile requesters, providers, data,
  verifiers, pause, cleanup, crash, and output conflict.
- Never infer arbitrary-code, confidential-compute, private-AI, or distributed-
  training safety from a fixed synthetic runner. Each expansion needs a new ADR
  and review, and the workload-safety moratorium must be lifted by name.
- Test extension scope isolation, malicious webhooks, parser/media quarantine,
  registry/signature/provenance compromise, token theft, and prompt injection
  before exposing untrusted integrations.

### Platforms and release operations

- Promote an installable, signed, device-tested Linux client first, then a
  no-Google GrapheneOS client, broader Android, and Apple under
  [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md). Cross-compilation alone is not
  runtime or support evidence.
- Run formatting, unit/integration, lint, documentation, fuzz/property, load,
  chaos, interoperability, accessibility, backup/restore, installer, update,
  rollback, and reproducible-build checks proportional to each release.
- Produce SBOM/provenance, signed artifacts, vulnerability-reporting and
  incident procedures, public limitations, privacy/legal-operations review,
  and independent security remediation before a production release.

## Review triggers

Update this threat model before changing any endpoint trust boundary, plaintext
recipient set, cryptographic suite, identity/device model, storage class,
repair authority, runtime/workload class, validator or verifier trust
assumption, shielded statement, randomness source, auction disclosure,
platform dependency, import mechanism, extension scope, or moratorium. A
support claim, production-security claim, economically valuable pilot, or new
external data source also requires a threat-model review and an ADR where the
decision is consequential.
