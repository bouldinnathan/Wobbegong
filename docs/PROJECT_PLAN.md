# Wobbegong delivery plan after v0.1.1

Run `./watch_coverage` to follow progress. Use `./watch_coverage --list` for
the checklist or `./watch_coverage --plan` for this document.
Mark a verified result with `./watch_coverage --check REL-01`
or edit its checkbox here. Reopen it with `./watch_coverage --uncheck REL-01`.
Each checked step counts once. The percentage measures completion of this plan.
It says nothing about test coverage, effort remaining or security assurance.

**Starting point.** [Linux v0.1.1](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.1)
(`10eba92`) ships one installer, signed APT and pacman updates, suggested names,
desktop pairing, host entry with fingerprint approval on TCP 19410 and an
account-free first router for a trusted LAN or VPN. Custom ports still work.
The release is experimental. Keep the browser API on loopback and use SSH
for remote access. Preserve old installers, vaults, node identities and pins.

The [v0.1.1 checklist](https://github.com/bouldinnathan/Wobbegong/blob/v0.1.1/docs/PROJECT_PLAN.md)
records completed Alpha work, recovery decisions and publication history.
[A-06](ALPHA_TRANSITION_REVIEW.md) covers its original candidate. P-02 covers
initial publication. Neither closes independent review. The stages below are
proposed in order. They break down B-01, B-02 and P-01 on the
[progress board](PROJECT_TRACKER.md). Keep owner decisions on that board.

## REL | v0.1.2 Reliability and installation

Start with the five highest-priority review findings. Trace each against the
running code before closing it. Keep the Rust engine, encrypted endpoints
and ciphertext-only relays. Review protocol changes independently.

- [ ] REL-01 Propagate failed directory writes in service.rs. Only acknowledge durable storage after commit. Retry without duplicating a record.
- [ ] REL-02 Bound relay_dht.rs by total and per-writer bytes and counts. Expire, renew and delete records, then reconcile usage at restart.
- [ ] REL-03 Isolate browser sessions in ipc.rs so another loopback port cannot reuse authority. Preserve one-use pairing and revocation.
- [ ] REL-04 Replace fixed-epoch call keys in spaces.rs with fresh authenticated session keys. Retire old keys and obtain independent review.
- [ ] REL-05 Apply the selected contact verification policy to text, attachments and calls. Show the effective policy before sending.
- [ ] REL-06 Surface mailbox eviction, expiry and pending retries. Only a recipient receipt indicates delivery. Redeliver once after an outage.
- [ ] REL-07 Replace private template substitutions with explicit public package profiles. Match installed help and launcher defaults to each role.
- [ ] REL-08 Correct the v0.1.0 headless notes, move private build instructions out of the quick start and give OS-specific prerequisite fixes.
- [ ] REL-09 Check privileges, session readiness, locked or ambiguous vaults and shadowed launchers before setup. Give a usable pairing fallback.
- [ ] REL-10 Preserve role, keys and settings on feed migration. Simulate cancellation, invalid signatures and failed refresh without breaking unrelated updates.
- [ ] REL-11 Show effective update settings, last result and running versus installed versions. Offer safe restart choices and warn about vault locking.
- [ ] REL-12 Remove only project services, timers and feed entries on request. Preserve data by default and document separate permanent deletion.
- [ ] REL-13 Verify fresh install and upgrade on Ubuntu 24.04, including APT migration and update preferences.
- [ ] REL-14 Verify fresh install and upgrade on Debian 13, including removal, reinstall and same-account unlock.
- [ ] REL-15 Verify fresh install and upgrade on Arch Linux, including pacman migration and full-system upgrade consent.
- [ ] REL-16 Verify fresh install and upgrade on Manjaro, including timer changes, removal and preserved node identity.
- [ ] REL-17 Check Firefox and Chromium launcher pairing, a second browser, cancellation and manual recovery without leaking codes.
- [ ] REL-18 Check headless pairing on both package families with default and selected vaults. Restart locked, unlock over SSH and release the vault on stop.
- [ ] REL-19 Update PRIVACY.md and SECURITY.md. Link shipped capabilities to the exact release, including discovery limits, repair, streaming and disk use.

**Exit** — A failed write is visible, a retry is safe and supported upgrades
preserve account access. Use one focused pass per system. Include the
outstanding 0.1.0-2 to 0.1.1-1 upgrade check and use the preceding release
for subsequent upgrades. Recheck only affected failures.

## NET | v0.2 Trusted automatic networking

- [ ] NET-01 Persist offline mode and routing privacy choices. Block silent single-relay fallback in strict mode and label degraded routes otherwise.
- [ ] NET-02 Add retry, change port, invitation and offline choices. Show lock, approval, direct or relayed connections, pending messages and recovery.
- [ ] NET-03 Separate disconnect, forget, block and verified key replacement. Keep old trust and queued data if replacement fails.
- [ ] NET-04 Include a pinned address in router invitations. Refuse mismatches and unknown unattended hosts until approved.
- [ ] NET-05 Enforce connection-bound permissions. Expire and withdraw public handles and explain residual metadata visible to operators.
- [ ] NET-06 Separate discovery, key verification and admission. Bound peer selection and let optional LAN discovery fail without blocking other routes.
- [ ] NET-07 Deploy independent bootstrap relays with a signed expiring list, rotation, revocation, outage monitoring and safe offline fallback.
- [ ] NET-08 Schedule retries per peer with jitter. Suspend discovery offline, cancel it on shutdown and resume when connectivity returns.
- [ ] NET-09 Respect IP disclosure preferences in direct connections and NAT traversal. Evaluate authenticated UDP alongside TCP. Preserve ordering on relay fallback and handoff.
- [ ] NET-10 Review public exposure, metadata, abuse limits and operator shutdown before enabling internet routing. Leave firewall changes to operators.
- [ ] NET-11 Exercise two clients and one router on default and custom ports. Cancel, approve, restart, reject a changed key and deliver queued text once.
- [ ] NET-12 Connect two fresh installs via trusted discovery without typing relay credentials. Demonstrate failover when one operator disappears.

**Exit** — Two users can exchange encrypted messages after an outage without
trusting an unknown key or silently weakening their privacy settings.

## NODE | v0.3 Node ownership and verified service

- [ ] NODE-01 Separate temporary forwarding, bounded mailboxes, expiring directory records and optional contributions from personal vaults.
- [ ] NODE-02 Let desktop users opt into helping. Give an unclaimed router a suggested name, join a trusted network at boot and forward a real encrypted envelope after reconnect.
- [ ] NODE-03 Show inbound reachability, active and idle peers, uptime, last success and retry state. Count connections already open at startup.
- [ ] NODE-04 Enforce operator bandwidth, disk and retention limits. Provide pause, drain, stop and withdrawal controls.
- [ ] NODE-05 Claim a router or headless service with a short-lived code or QR invitation. Confirm both ends and reject replay or a second owner.
- [ ] NODE-06 List linked nodes with limited controls. Revoke lost devices or unlink without sharing messaging keys or replacing node identity.
- [ ] NODE-07 Track accepted, forwarded, delivered and expired traffic separately. Bound the history of eligible work before a claim.
- [ ] NODE-08 Verify independent receipts and credit eligible history once. Reject duplicates and self-generated work. Label unverifiable or expired activity.

**Exit** — A router contributes before registration, survives updates, links
later and loses remote privileges on revocation. Local counters alone earn
no credit. Keep payouts, markets and outside compute disabled.

## STORE | v0.4 Distributed storage and media reuse

- [ ] STORE-01 Show total disk use by media, vault overhead, mailboxes, directory and other files. The 256 MiB default covers encrypted media blocks only.
- [ ] STORE-02 Enforce reservations during concurrent transfers, full disks and quota changes. Clean up after restart without losing pinned copies or messages.
- [ ] STORE-03 Grant authorized recipients access to reusable encrypted objects. Preserve separate encryption when audiences cannot share access.
- [ ] STORE-04 Require seeding consent and private availability announcements. Enforce operator limits, withdrawal, expiration and deletion scope.
- [ ] STORE-05 Acquire permitted images and GIFs once with consent. Reuse saved copies, explain source loss and avoid public viewing identifiers.
- [ ] STORE-06 Prioritize local copies, then fetch verified ranges concurrently from healthy sources. Cancel duplicates, stale seeks and slow requests.
- [ ] STORE-07 Prioritize rare blocks and resume missing ranges using a sparse block map. Stage and verify individual chunks before enabling unordered uploads.
- [ ] STORE-08 Extend scheduled repair to independent hosts with bounded memory and final integrity checks. Replace lost replicas and honor deletions.
- [ ] STORE-09 Measure recovery, redundancy costs and verified storage service separately from cached availability. Apply the agreed personal storage rules.
- [ ] STORE-10 Demonstrate Alice reusing Bob’s authorized GIF without contacting the provider. Deny unauthorized retrieval and explain when the last copy disappears.

**Exit** — Authorized reuse and recovery work under bounded storage, including
when a peer leaves. Follow the [shared storage decisions](DISCORD_COMMUNITY_BETA_PLAN.md).

## MOB | v0.5 GrapheneOS and mobile

- [ ] MOB-01 Ship a signed Google-independent APK with version detection, an authenticated update path and failed-update recovery.
- [ ] MOB-02 Enroll a real GrapheneOS device by QR code. Confirm both devices, recover selected history and revoke a lost device.
- [ ] MOB-03 Separate the UI, engine and notifications. Maintain authorized background calls and messages while the UI sleeps without requiring Google services.
- [ ] MOB-04 Verify reboot, Wi-Fi and mobile handoff, notifications, battery use and an in-place update on physical hardware.
- [ ] MOB-05 Check opt-in nearby discovery, interface selection and offline exchange. Keep Bluetooth and optional push under user control.
- [ ] MOB-06 Qualify broader Android hardware and document installation, update, recovery and support limits.

**Exit** — A linked GrapheneOS phone receives messages independently and
keeps the same account through restarts, network changes and updates.

## MEDIA | v0.6 Calls, playback and expiring media

- [ ] MEDIA-01 Check encrypted file previews, voice notes and GIF search with keyboard, touch and reduced motion. Collapse long codes and copy the full value on request.
- [ ] MEDIA-02 Separate session playback from offline retention. Queue saves with per-item progress and cancellation. Recover partial saves.
- [ ] MEDIA-03 Improve adaptive playback, source switching, formats and hardware decoding. Keep YouTube in its consented official player with provider ads and availability.
- [ ] MEDIA-04 Synchronize play, pause, seek, late join and reconnect for uploads and authorized YouTube sessions.
- [ ] MEDIA-05 Replace periodic capture frames with endpoint-encrypted, congestion-controlled audio and video. Verify native capture, consent and reconnect.
- [ ] MEDIA-06 Clear screen sharing on both ends after stop, permission loss or disconnect. Check stale frames across browsers and devices.
- [ ] MEDIA-07 Distinguish duplicate-send protection from view-once access while preserving existing APIs.
- [ ] MEDIA-08 Coordinate unopened, viewed, withdrawn and expired media across devices. Retire keys and disclose capture and deletion limits.

**Exit** — Interrupted sessions recover, sharing ends visibly and recipients
can see whether content is temporary, saved or provider-hosted.

## COM | v0.7 Communities and account safety

- [ ] COM-01 Unify invitations, visual safety-code checks, blocking, reporting and removal. Explain recovery choices during signup.
- [ ] COM-02 List active sessions and devices. Contain compromise, rotate credentials, end sessions, warn trusted contacts and show revocation progress.
- [ ] COM-03 Finish encrypted channels, groups, threads, roles and search. Display effective audience, external participants and forwarding permissions.
- [ ] COM-04 Rotate membership keys and enforce current access across history, media, caches and linked devices. Block backfill after a ban.
- [ ] COM-05 Record affirmative agreement to versioned rules. Enforce export, retention, erasure, moderation, appeals and audit permissions.
- [ ] COM-06 Preview selected Discord channels, omissions and duplicate counts. Resume interrupted imports and preserve observed versions and deletions.
- [ ] COM-07 Verify a permitted ongoing source and each viewer’s eligibility. Pause on uncertainty and revoke stale access. Exclude Discord DMs and private groups.
- [ ] COM-08 Select export, Markdown, wiki, gaming and Git tools from user feedback. Check recording consent, extension isolation, API, bot and federation permissions.

**Exit** — A membership change affects new and historical access consistently.
Honor the [community and Discord decisions](DISCORD_COMMUNITY_BETA_PLAN.md)
and the [existing import formats](ROADMAP.md#discord-style-dataset-imports).

## BETA | Invited Beta

- [ ] BETA-01 Resolve selected Alpha feedback on usability, performance, accessibility and reliability. Publish known limitations for the candidate.
- [ ] BETA-02 Run a bounded cross-platform check of invitations, encrypted DMs, offline delivery, recovery and lost-device revocation.
- [ ] BETA-03 Verify operator setup, monitoring, backup, restoration and updates with an independent host. Use diagnostics that exclude private content.
- [ ] BETA-04 Record the exact build, environments, results, blockers and owner decision under B-02 before expanding invitations.

**Exit** — The owner approves the exact candidate for a wider invited group.

## PROD | Production readiness

- [ ] PROD-01 Commission independent review of cryptography, permissions, recovery, routing, metadata, storage, deletion, updates and operations for the candidate.
- [ ] PROD-02 Resolve findings and recheck affected paths. Assess capacity, abuse resistance, reliability under failures, accessibility and privacy.
- [ ] PROD-03 Reproduce signed artifacts with dependency inventories and build provenance. Review licenses, distribution rights and update trust.
- [ ] PROD-04 Demonstrate recovery after a lost device or failed update. Stop unsafe rollout, notify users and issue a compatible signed revision without losing data.
- [ ] PROD-05 Assign signing, security reporting and incident owners. Document response targets, disclosure, key rotation and user notification.

### Platform decisions

Track additional targets separately under the [platform order](PLATFORM_SUPPORT.md).
A documented deferral keeps an unsupported target out of the release matrix.

- [ ] PROD-06 Record readiness separately for signed iOS and macOS clients, each with installation, update and recovery results or explicit deferral.
- [ ] PROD-07 Qualify a signed Windows build on native hardware or record the remaining blockers before claiming support.
- [ ] PROD-08 Decide Linux ARM64 and Home Assistant add-on support separately. For selected targets verify deployment, configuration, upgrades and vault preservation.
- [ ] PROD-09 Publish the supported platform matrix and remove the experimental label only after P-01 findings, remaining risks and the owner decision are recorded.

**Exit** — Independent evidence supports each production claim. A completed
checklist cannot authorize publication or substitute for owner approval.

### Engineering references

The v0.1.1 review ranks REL-01 through REL-05 as P0. The six P1 findings
map to NET-01, STORE-03, STORE-06, REL-06, NODE-07 and NET-03. The two P2
findings map to MEDIA-05 and REL-07. Count each finding only in its own step.

| First change | Start tracing here |
| --- | --- |
| Durable writes and bounded records | [Daemon service](../crates/wbg-daemon/src/service.rs), [relay directory](../crates/wbg-vault/src/relay_dht.rs), [mailbox](../crates/wbg-overlay/src/mailbox.rs) |
| Session authority and call lifecycle | [Browser control](../crates/wbg-daemon/src/ipc.rs), [calls and groups](../crates/wbg-daemon/src/spaces.rs) |
| Linux installation | [Package layout](../packaging/wobbegong-secure-linux/native_layout.py), [installer](../packaging/wobbegong-secure-linux/install-release.sh) |
| Transfers and repair | [Range playback](../crates/wbg-daemon/src/video.rs), [scheduled repair](../crates/wbg-daemon/src/media_repair.rs) |

The review identified these Holepunch design references. Check the relevant
licenses and adapt suitable behavior in Rust. Preserve current encryption and
storage unless a reviewed change is justified. The Keet mobile package
inventory suggests lifecycle patterns but cannot establish runtime guarantees.

| Area | Upstream revisions to study |
| --- | --- |
| Recovery and fallback | Hyperswarm `ab5d9368c`, `b0f3907a`, `9c6758b70` |
| Direct handoff and LAN failure | HyperDHT `120364a7a`, `400f2cbde` |
| Private enrollment and node statistics | Blind Pairing `d3d988c3c`, Hyperswarm Stats `67bdf2c93` |
| Priority ranges and cleanup | Hypercore `03c03cd45`, `10f89f336` |
| Android network selection | Bare mDNS Discovery `6034c8e9a` (experimental) |
