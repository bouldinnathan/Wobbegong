# Wobbegong implementation plan

Current execution scope: **2026-10-18**, per
[ADR 0018](adrs/0018-private-alpha-milestones-and-test-scope.md) and the
[private-alpha plan](PRIVATE_ALPHA_PLAN.md). First demonstrate accounts and
encrypted text DMs between independent disposable VMs/LXC guests (A1). A small
human group (A2) additionally needs encrypted backup/restore, simple verified
invitations and applicable artifact/admission review. Static images, GIFs,
uploaded video playback and link embeds follow in that order; communities,
calls and screen sharing remain later work.

The broader program baseline below was written **2026-09-04**, against tracked
revision `3309f6c` plus the then-existing working changes. Its P0-P9 phases and
28 detailed packages retain the full destination and review requirements;
the new A1-A9 milestones split out useful private checkpoints. A1 is not full
P3 completion, framework selection, public distribution or production promotion.

Current test targets are Debian, Ubuntu, Arch and Manjaro using available
allowlisted ephemeral guests. VM-only evidence has that scope; physical hardware
is a later validation prerequisite for the applicable device/release claims.
The roughly one-week aspiration narrows current work and changes no check,
deadline, pool, permission or accepted cryptography.

This plan sequences the [master goal](../MASTER_BUILD_PROMPT.md) and
[roadmap](ROADMAP.md) against current code. It supplements them without
changing accepted ADRs, release authority, or gate status. Implementation,
production activation, and public distribution remain separate milestones.

For the executable order, use [the detailed steps](IMPLEMENTATION_STEPS.md):
28 numbered work packages with actions, dependencies, outputs, completion
criteria, component boundaries, and an existing-command catalog. The phases
below remain the overview; the detailed steps explain how to carry them out.

## Starting position

| Area | Current evidence | Consequence for the plan |
| --- | --- | --- |
| Local communication UI | Runnable community/room/DM shell with composition, threads, reactions, search, presence, and bounded plaintext persistence | Maintain it as the numeric-IPv4-loopback prototype and reuse tested interaction requirements in the secure client |
| Private Linux installers | Portable, Debian, RPM, and Arch fixtures package the same plaintext prototype | Preserve this work; secure-client packaging needs its own evidence |
| Secure foundations | Accepted ADRs 0011–0016; canonical carrier/identity/recovery codecs; evidence for identity history, encrypted DM preparation, native repository transactions, recovery, and owned deletion | Extend the existing components and tests; avoid restarting the protocol design |
| Product security paths | Production identity/unlock, DM send/receive, recovery, carrier sending, and `LocalDurable` reporting remain closed | Evidence fixtures cannot serve as product enable switches |
| Linux shell | Selection procedure accepted; serious framework implementations and measured selection still missing | Run the same bounded comparison trace before selecting the product shell |
| Integrations and contribution | Contracts, research, and isolated models; no complete production services | Schedule after secure communication, with contribution optional and both moratoria intact |

The maintained [Phase 0 ledger](phase0-gate-matrix.v1.json) still records
**0 of 31 aggregate gate passes**. That is a promotion status, not a count of
working components. Its 2026-08-29 environment statements are historical.

The read-only readiness preflight run for this plan returned `ready=false`:
Git resolves a valid tracked commit, but the worktree is dirty; zero serious
candidates meet the dependency prerequisites; display, session bus, and
accessibility checks fail; package prerequisites are incomplete. Preserve the
user's pending changes. A future clean measurement checkout must include the
intended reviewed changes rather than discard them to obtain a clean result.

Documented four-distribution SQLCipher/Secret Service checks are container
userland evidence on one kernel. Earlier hosted successes and the later
Actions account blockage are recorded history, not freshly verified service
status. Physical devices, different kernels, and independent cryptographic
interoperability remain separate requirements. No Rust suite or hosted job was
rerun merely to write this plan.

## Decisions carried forward

- Follow [ADR 0004](adrs/0004-platform-delivery-order.md): Linux desktop,
  GrapheneOS without Google services, broader Android, Apple, then Windows
  unless a superseding ADR reschedules it. The original cross-platform goal
  remains; simultaneous native development is deferred.
- Follow [ADR 0012](adrs/0012-default-deny-authorization-and-recovery.md):
  Secure Text v1 recovery is device-to-device. Guardian/threshold recovery
  remains a later proposal with its own review; it is not an initial unlock
  fallback. Losing every recovery-capable device can make recovery unavailable.
- Keep payload services separate from usable content keys. Authorized endpoints
  necessarily handle keys and content while using it; public keys and IP
  addresses do not prove different operators, machines, or locations.
- Preserve the current strict personal-storage direction: native personal
  durable entitlement requires verified same-credential provider byte-time
  of the same or stronger class at no more than 1:1. Transferable value,
  sponsorship, and unrelated work cannot substitute for that entitlement.
  Basic/control and authorized direct/local communication retain their
  exemptions. This supersedes the early generic storage-ticket proposal.
- Keep optional capacity economics and compute outside the communication
  dependency graph. Live markets and anonymous workloads remain prohibited
  by their independent moratoria. Both the accepted future shielded-market
  direction and its unimplemented status remain visible.

## Delivery sequence and exit evidence

The secure-core and Linux comparison tracks can proceed in parallel. Their
results join at the internal Linux DM slice. Production promotion requires the
reviewed applicable gates; full Phase 0 exit still requires every mandatory
row in the existing ledger. This plan grants no early exception.

| Step | Deliverable | Depends on | Exit evidence |
| --- | --- | --- | --- |
| P0 | Current implementation/evidence baseline and measurement prerequisites | Existing checkout | Reconciled status, reproducible commands and contexts, preserved pending work, concrete decision/environment backlog |
| P1 | Complete secure identity, wire, receive, persistence, and recovery lifecycle | P0; accepted ADRs 0011–0016 | End-to-end evidence with independent interoperability, hostile inputs, crash/rollback cases, and review findings resolved for the selected scope |
| P2 | Measured Linux shell selection and stable client/core contract | P0; secure projections depend on P1 contract | Serious candidates or documented hard-gate eliminations, displayed native results, predeclared measurements, accepted selection ADR |
| P3 | Internal encrypted Linux DM client with real carrier and durable offline delivery | P1 and P2; explicit review of the test configuration | Two-machine DM/restart/recovery scenario, packet and IPC evidence, one real encrypted route and authenticated fallback |
| P4 | Useful Linux communities: small groups, files/memes, voice/video, and screen sharing | P3 and each feature's security gates | Membership/rekey, attachment integrity, moderation, media protection, device, accessibility, and usability tests |
| P5 | Supported Linux reference-client release | P4; full applicable promotion and distribution gates | Debian/Arch lifecycle, signatures and updates, native device evidence, independent review/remediation, effective license/release authority |
| P6 | Broader communication ecosystem | Stable P3/P4 seams; capabilities promoted individually | Self-hosted messaging services, resilient routes, permissioned integrations/imports, safe bots, and provider-neutral media |
| P7 | Later native platforms | P5, then each preceding platform exit | GrapheneOS, Android, Apple, Windows evidence in the accepted sequence |
| P8 | Optional cooperative storage and bandwidth | Secure communication established; resource-specific reviews | Real ciphertext storage/repair/relay, hard consent limits, strict entitlement accounting, measured net useful capacity |
| P9 | Optional economic and compute research/pilots | P8 plus separate explicit moratorium decisions | Named independent proofs/reviews and capability-specific ADRs; otherwise remain models |

P6 can extend the established Linux product without waiting for every mobile
platform. P7 and P8 are separate later tracks; contributor work must not take
over the active communication/platform milestone. Independent security and
accessibility work starts with P1/P2, not only during release preparation.

### P0 — establish the working baseline

Inventory current functions, schemas, fixtures, flags, and missing evidence by
gate ID. Reconcile stale prose: the roadmap still calls some crypto/wire
choices unselected and M2 unstarted, while accepted decisions and substantial
evidence implementations now exist. Distinguish completed foundation work from
the absent user-facing encrypted product without marking M2 complete.

Record current native/hosted evidence against the exact tested revision,
toolchain, feature set, userland, kernel, and device. Recheck the Actions
blockage when hosted verification is actually needed. Prepare a displayed
Linux test environment and the candidate prerequisites. Preserve the source
prototype and private packaging work throughout.

Prepare concrete owner decisions for license and distribution authority,
supported Debian/Arch environments, physical test hardware, and measurement
thresholds. Internal evidence work can progress while public distribution is
blocked. Do not choose a license or treat package construction as release
authorization on the owner's behalf.

### P1 — complete the secure communication lifecycle

Build on the existing Rust components. Keep unfinished paths under the
existing evidence boundary until their product promotion is reviewed.

1. Complete first-device initialization and private-role unlock with the
   encrypted repository and selected Linux Secret Service backend. Bind
   account deletion authority; make missing/locked storage and recovery loss
   explicit. Reuse authenticated identity histories and role separation.
2. Register the remaining path-wrapper and Olm-inner frame formats under
   ADR 0016. Preserve allocated schema meanings and withdrawn IDs 4/5. Add
   exact encodings, observer fields, limits, downgrade cases, and migration
   vectors before transporting these frames as an interoperable protocol.
3. Implement authenticated receive/reassembly and atomic incoming state:
   identity/contact validation, message authentication, ratchet/replay state,
   inbox commit, acknowledgement intent, deletion, and bounded duplicate
   handling. Retain exact retry behavior through restart and ambiguous commits.
4. Finish product recovery confirmation and selected-history transfer using
   registered schemas 19–22. Test fresh target roles, authenticated histories,
   one-use offers, tombstones, incomplete/mixed transfers, and current source
   authorization. Never clone ratchets, skipped keys, or replay windows.
5. Complete full crash cuts, locked/unavailable keyring, disk-full, corrupted
   state, stale backup, clone, trusted-time/expiry, and deletion campaigns.
   Account for same-user OS exposure and deletion limits in the supported
   behavior. Exercise source and target crashes independently.
6. Obtain independent wire and cryptographic interoperability using a second
   implementation, fuzz parsers, and review the combined protocol/persistence
   design. The existing Python structural oracle and the same Rust crypto core
   used from another wrapper are insufficient cryptographic independence.

The exit demonstration includes outbound and inbound behavior. A sender-only
encryption test cannot establish working encrypted messaging.

### P2 — select and build the Linux shell boundary

Follow [ADR 0013](adrs/0013-linux-desktop-client-and-ffi-strategy.md): Tauri 2,
Flutter with generated Rust bridge, Slint/Rust, and the GTK4/gtk-rs control.
Keep any omission backed by a reproducible hard-gate failure. Existing
PyGObject/Qt pre-probes do not count as the serious implementations.

Freeze the versioned `ClientCoreApiV1` command/view contract with core-side
authorization, bounded asynchronous results, cancellation, and redacted
diagnostics. Start every candidate on the same synthetic trace; add secure
projections only after the contract is fixed. The Rust core owns secrets and
state transitions; the shell receives only the view needed by the unlocked UI.

Review the collection-ready predeclaration before measurement. Run native
keyboard/Orca/AT-SPI, Wayland/portal, secure-storage, media-boundary, malicious
frontend, package-lifecycle, and cold/warm/coexistence tests on the same
declared environments. Record unsupported and environment-blocked results
explicitly. Accept a framework-selection ADR only from that evidence.

### P3 — the first internal encrypted client

Connect the selected shell, secure endpoint, encrypted repository, messaging
orchestrator, and reviewed carrier seam. Implement one pinned-credential QUIC
path first, then an authenticated file-bundle fallback to test independence
from an online service. Keep the prototype's plaintext API separate.

Use this acceptance scenario:

1. Alice and Bob create independent identities and verify their contact binding.
2. Alice sends while Bob is unavailable; her encrypted outbox survives restart.
3. Bob reconnects, verifies/decrypts, applies the message once, and returns an
   authenticated acknowledgement. Carrier progress and recipient receipt have
   distinct UI states.
4. Duplicate, reorder, corrupt, delay, and replay traffic; interrupt both
   repositories and the carrier. No duplicate application, false delivery
   state, or silent plaintext fallback occurs.
5. Move the same allowed operation through the fallback after route failure;
   reconcile ambiguous submission without creating a second logical message.
6. Recover selected history onto a fresh device; revoke an old device and
   exercise owned deletion. Restart again and verify the resulting authority,
   replay state, history, and tombstones.
7. Inspect packets, carrier IPC, logs, and diagnostics for test canaries and
   key material. Run with contributor/compute components absent.

Laboratory test configurations remain explicitly bounded. Production enable
constants change only in a separate reviewed promotion after the relevant
requirements pass; a fixture flag is never an enable mechanism.

### P4/P5 — turn secure text into the Linux reference product

Add small MLS groups and community permissions, followed by encrypted chunked
attachments with safe previews. Include GIFs, memes, stickers, code blocks,
Markdown, threads, local encrypted search, and accessible keyboard navigation.
Then integrate WebRTC/SFrame voice, push-to-talk, video, and screen sharing
with endpoint frame protection, call membership/rekey, visible capture consent,
and tested device/portal behavior. Deliver user-controlled reports, blocks,
rate limits, and moderation controls alongside community features.

Keep the first media release small and measured: call join, reconnect,
capture-to-playout latency, dropouts, loss/jitter, CPU/memory, and coexistence.
No performance target is a measured result until the declared test runs.

Before Linux support or public distribution, satisfy the complete
[Linux exit criteria](PLATFORM_SUPPORT.md), including local service lifecycle
and diagnostics, optional-contributor absence, signed Debian/Arch packages,
install/upgrade/supported rollback/remove/purge, secure updates, SBOM/provenance,
independent review, and physical device evidence. Keep contribution off by
default; a lifecycle UI cannot secretly launch resource work. GitHub metadata
or a digest from the same service cannot authorize update execution.

### P6–P9 — retain the full original goal

| Goal | Planned implementation | Required boundary |
| --- | --- | --- |
| Distributed communities and offline delivery | Replaceable self-hosted mailboxes/homeservers, identity portability, bounded synchronization, relay failure tests | No mandatory project service; room authority and content keys remain with authorized endpoints |
| Multiple encrypted routes | QUIC/UDP/IP first; authenticated TCP and file fallback; then measured Tor/I2P, ownCloud, and permitted IRC carriers | Inner E2EE on every route; route capabilities are explicit; anonymity policy never silently falls back to clearnet |
| Discord, TeamSpeak, Facebook/Messenger, X/Twitter, Instagram | Selective official exports/imports first; documented API connectors only where permitted | Import provenance, quarantine, local encryption, bounded staging/purge; an integration may remain import-only or unsupported as a carrier |
| Mastodon and YouTube | ActivityPub for deliberate public publishing; consented YouTube/PeerTube playback and encrypted watch-state coordination | Publishing is explicit; no third-party contact before consent; neither service is private-message authority |
| Programmer and gamer integrations | Stable versioned event/API/WIT/manifest contracts, typed SDKs, scoped commands/webhooks, sandboxed plugins | Bots have no ambient access; consent, revocation, rate budgets, and bad-bot/exfiltration tests |
| iOS, Android, Windows, Arch, Debian | Linux reference first, then no-Google GrapheneOS, Android, Apple/iOS, Windows under ADR 0004 | Same reviewed Rust core; native lifecycle, keystore, background, media, accessibility, and release evidence per platform |
| Sia-inspired distributed storage | Encrypt then pack/pad/erasure-code, diverse provider placement, leases, audits, complete retrieval, ciphertext-only repair, bounded cache/mailbox roles | Keep payload and recovery roles separated; guardian recovery requires a later reviewed ADR; optional Sia cold storage cannot become a messaging dependency |
| Contribution to post/fetch and growth with users | Enforce strict personal 1:1 provider-byte-time entitlement separately from other metered bandwidth/service budgets; retain control/basic/direct exemptions | Verify assigned service and one-use accounting under named assumptions; no physical-location, unique-human, or universal bandwidth-proof claims |
| Useful capacity at scale | Predeclared 1k/10k/100k model campaigns plus staged real-node churn, Sybil, correlated-loss, repair, and saturation tests | Publish useful per-class/per-lane supply minus own demand and overhead; account count alone never establishes growth |
| Optional economic/compute features | Continue isolated valueless/formal research after communication priorities; propose narrow pilots only through the named review process | No wallet, live token/market/validator network, arbitrary code, or anonymous workload activation under the existing moratoria |

## First implementation work packages

These are prospective scopes. Before each starts, inspect the current diff and
record exact file ownership in `AGENTS.md`; directory hints below do not grant
another agent concurrent write authority.

| Work package | Likely components | Concrete completion condition |
| --- | --- | --- |
| W1: reconcile current status and environment | Roadmap, gate evidence, testing notes, measurement prerequisites | Every next action maps to a gate, command, context, owner, and honest claim; stale snapshot statements are identified |
| W2: finish wire registration | Secure wire/endpoint/identity/recovery crates and secure-v1 schemas | Remaining path and DM inner bytes have reviewed immutable IDs, vectors, bounded codecs, and independent checks |
| W3: complete identity creation/unlock | Secure identity, endpoint, repository, Linux repository | Real first-device state and roles survive restart; failure paths stay closed; account deletion authority is bound |
| W4: complete incoming DM transaction | Secure endpoint/repository and foundation integration tests | Two independent evidence endpoints complete send, receive, acknowledgement, retry, deletion, and restart without state reuse |
| W5: complete crash/interoperability campaign | Existing native/foundation tests and independent test implementation | Retained exact-revision results cover both endpoints and the registered wire; remaining review gaps are explicit |
| W6: client contract and serious candidates | Client-core API/host, isolated candidate directories, measurement artifacts | One fixed trace is implemented or a hard-gate elimination is reproduced; no framework selected from headless fixtures |

W2 and W3 need primary-agent coordination where endpoint files overlap; W4
depends on their reviewed outputs. W5 begins as tests become available and
blocks promotion. W6 can start on the frozen synthetic contract in parallel,
then consume reviewed secure projections. This creates visible client progress
without making UI delivery depend on unrelated capacity research.

Use at most the available four concurrent slots: the primary agent owns
security/authorization/persistence decisions and final integration; bounded
agents handle a candidate or fixture with exclusive files, read-only evidence
inventory, or predefined verification. Keep one writer per file. Independent
cryptographic review requires qualified review and evidence beyond agent
agreement.

## Verification and handoff

For a documentation change, run documentation/link, traceability, and gate
projection checks. For wire changes, run registry/CDDL/vector validators,
codec mutation/fuzz tests, and independent interoperability. For endpoint or
repository changes, run the secure integration selection, exact native
boundary tests, crash scenarios, and production-gate tests. Before integrating
a completed implementation slice, run locked workspace tests, formatting,
strict Clippy/rustdoc, and applicable dependency/security checks from
[TESTING.md](TESTING.md).

Record each result as local synthetic, local native, hosted executed,
configured only, physical-device, or independently reviewed. Include the
tested revision and explicitly identify skipped or blocked cases. Document
what is implemented, staged, disabled, and unverified at each handoff. Runtime
tests and external actions listed here are future work, not results of this
planning turn.

The first implementation focus is **W1–W4 with W6 in parallel**: turn the
existing secure foundations into a complete DM lifecycle and a measurable
Linux client, then grow toward the full distributed multimodal product.
