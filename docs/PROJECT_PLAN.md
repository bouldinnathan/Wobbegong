# Wobbegong delivery checklist

Read top to bottom for the release path and in order within each later track.
Run `python3 task.py` for live status. The checklist expands the ten-task
baseline and the A-07 blocker on the [progress board](PROJECT_TRACKER.md).

## 1. Private Linux Alpha

1. [x] **A-01.** Integrate the encrypted client and disposable testing tools
   on `dev` and `testing`.
2. [x] **A-02.** Verify two accounts, invite and safety-code confirmation,
   encrypted DMs both ways, and offline delivery after a locked restart with
   a read receipt. The Android–Ubuntu result used an internal LAN build.
3. [x] **A-03.** Adopt fresh device-bound Alpha accounts and trusted-device
   recovery. Users verify new contacts, and Alpha retires the legacy portable
   backup format. [Recovery guide](NATIVE_DEVICE_RECOVERY.md)
4. [x] **A-03.** Finish the approved recovery flow in the native candidate.
   Clean, pinned opt-in native installs on disposable Arch and Ubuntu qualified
   account-only and selected-history recovery, lost-device revocation, and live
   receiving while the authenticated recipient held its vault. A foreign
   notice was refused without ending the recipient session; a fresh valid
   notice returned a verified receipt and the exact signed history. The
   ordinary distributable and human admission remain under A-05 and A-06.
   [Native recovery](NATIVE_DEVICE_RECOVERY.md)
5. [x] **A-04.** Review endpoint and relay path encryption, local control
   authorization, discovery metadata, and network defaults. The
   [bounded result](ALPHA_SECURITY_BOUNDARIES.md) admits ordinary loopback
   control and overlay, plus explicitly pinned private recovery traffic.
   Desktop browsers require owner pairing, public handles require opt-in, and
   bootstrap replies prove hop-key possession. Public WBG0 and shared-host
   browser control remain outside the candidate.
6. [x] **A-07.** Admit a pinned, bounded cross-host messaging path for invited
   Alpha accounts. The owner confirmed completion on December 6, 2026.
   A-06 reviews the cross-host path in the exact build selected for testers.
7. [x] **A-05.** The [exact signed Linux candidate](ALPHA_PACKAGE_CANDIDATE.md)
   passed first-run vault discovery, reinstall, compact full-code copy,
   systemd startup, and same-vault unlock after restart on disposable Arch and
   Ubuntu. The dialog flow used a deterministic Zenity shim because no active
   display session was available; the packaged launcher code was unmodified.
8. [x] **A-05.** Rebuild the Linux candidate from a pinned commit and verify
   install, lock, restart, headless account control, and removal. The signed
   x86-64 and ARM64 packages passed qualification on disposable Arch and
   Ubuntu. On December 6, 2026, the owner accepted the signed local and guest
   results to close A-05. Human distribution requires the A-06 owner
   decision.
9. [x] **A-06.** Run one bounded review of the exact Alpha build. On December
   13, 2026, the owner closed A-06 for the signed Linux x86-64 candidate
   `ce44115e1fd433f1fe2efbce31c84d665fed8969` (bounded pinned cross-host
   relays verified on Manjaro and Ubuntu; third-party notices bundled).
   External pre-handoff records (`bit-loop` contributor rights, UI GIF
   provenance, and per-tester `licensing/PRIVATE_TESTING.md` v1 acceptance)
   stay outside the repository before binary delivery.
   [Exact-build review](ALPHA_TRANSITION_REVIEW.md)

Network review and packaging can advance alongside recovery integration.
The recovery, security, and admission requirements are in the
[private Alpha plan](PRIVATE_ALPHA_PLAN.md).

## 2. Invited Beta

Use Alpha feedback to select the Beta scope. Apply the dependency order below
to the features selected for that candidate.

1. [ ] **B-01.** Fix Alpha usability, reliability, accessibility, and
   performance problems first.
2. [ ] **B-01.** Qualify encrypted file and image previews, reuse, and offline
   copies. The configurable local media quota defaults to 256 MiB of encrypted
   blocks. Verify full-quota playback, concurrent accounting, cleanup, and
   recovery. Vault overhead and other data also occupy disk.
3. [ ] **B-01.** Qualify the GIF picker across keyboard, touch, and reduced
   motion. Bundled and saved GIF search, same-DM reuse, and eligible Wikimedia
   Commons acquisition already work on the development branches. Extend
   acquisition to other providers only for material they permit users to
   retain and redistribute, with explicit consent and availability controls.
4. [ ] **B-01.** Qualify encrypted voice notes and uploaded-video playback,
   including session-only streaming and optional offline replay. Review more
   supported link formats and playback across browsers. The consent-gated
   official YouTube player follows provider ads and availability. Reusable
   encrypted media ingestion covers eligible sources such as Commons.
5. [ ] **B-01.** Qualify synchronized playback for uploaded videos and
   consented YouTube sessions, including play, pause, seek, late join, and
   reconnect. Each YouTube viewer uses their own official player.
6. [ ] **B-01.** Finish protected voice and video calls and native capture.
   Chromium already verified that stopping a share clears the preview.
   Finish cross-browser and device acceptance for consent, capture controls,
   reconnect, and stale frames.
7. [ ] **B-01.** Finish selected native channels, threads, roles, permission
   changes, encrypted group delivery, local search, and retention and deletion
   controls. Verify membership changes and access to older history.
8. [ ] **B-02.** Review the exact Beta candidate, fix blockers, and get the
   owner's decision before expanding the invited group.

See the [media roadmap](ROADMAP.md#media-reuse-and-provider-contact) and
[community decisions](DISCORD_COMMUNITY_BETA_PLAN.md).

## 3. Public release

The owner approved the first public Linux binary release on December 16, 2026,
including the `bit-loop` contributions and bundled GIFs. Wobbegong 0.1.0 ships
the application built from `a6739f7` for Ubuntu 24.04, Debian 13, Arch Linux
and Manjaro on x86-64. This repository provides desktop, headless, and router
installs and signed APT and pacman feeds. [Release](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.0)

Packaging revision `0.1.0-2` uses generic executable build paths and an
isolated Arch package environment. On December 17, 2026, the owner approved
publication of the source snapshot, including contributor code and bundled
GIFs. Existing installations must rerun their [install command](../README.md)
once to switch to the signed feeds in this repository if they still use the retired feed.

[Linux 0.1.1](https://github.com/bouldinnathan/Wobbegong/releases/tag/v0.1.1)
adds automatic desktop pairing, a relay fingerprint prompt and a first-router
option on trusted networks. The suggested port for host-only setup is TCP
19410. Existing explicit ports and saved keys stay in place. Independent
public bootstrap hosting, remote ownership and credit remain open.

1. [ ] **P-01.** Independently review cryptography, authorization, recovery,
   routing, storage and deletion, update execution, and operational safety.
   Fix findings and retest the affected paths. Exercise reliability,
   accessibility, capacity, and incident response on the supported system.
2. [ ] **P-01.** Verify the supported installation, upgrade, recovery, and
   rollback paths. Reproduce and sign release artifacts, generate dependency
   and build provenance, verify updates, and document platform support and
   limits. Close the applicable privacy, licensing, and distribution decisions
   for the exact candidate.
3. [x] **P-02.** Publish the owner-approved Linux 0.1.0 binaries and promote
   the release documentation and packaging to `main`.

## 4. Later expansion tracks

### Platforms

1. [ ] Finish the supported Linux desktop and headless profiles on the
   target distributions.
2. [ ] Test the no-Google build on GrapheneOS, including foreground operation,
   notifications, and recovery on physical devices.
3. [ ] Broaden supported Android hardware and distribution.
4. [ ] Build and test the signed iOS and macOS clients.
5. [ ] Qualify Windows on native hardware and prepare a signed distribution
   build. The internal x64 ZIP passed scoped Wine and Windows Server checks.
6. [ ] If Home Assistant deployment is selected, package the supported
   headless service as an add-on and verify installation, configuration,
   upgrades, and vault preservation.

See the [platform support and promotion order](PLATFORM_SUPPORT.md).

### Communities, imports, and integrations

1. [ ] Expand encrypted search and export, code and Markdown tools, Q&A and
   wiki workflows, and Git and CI integrations. Finish selected gaming flows
   such as push-to-talk, presence, parties, and controller navigation. Review
   recording and transcription consent before implementing these modes.
2. [ ] Qualify and extend [local dataset imports](ROADMAP.md#discord-style-dataset-imports).
   Authorized DiscordChatExporter, Discord Data Package, and Discrub inputs
   already support selective personal channel import. The encrypted vault
   can search saved channels, retain observed versions, and deduplicate
   re-imports. Add other formats as selected and verify deletion handling.
3. [ ] Verify a permitted source for ongoing channel updates and enforce
   each viewer's current eligibility, revocation, retention, and erasure
   before enabling shared live imports. Keep Discord DMs and private group
   chats excluded.
4. [ ] Add federation controls, scoped bots and webhooks, sandboxed extensions,
   stable APIs and SDKs, and approved transport and provider adapters.
   Preserve each integration's privacy and authorization boundaries.
5. [ ] Finish moderation reports, appeals, abuse controls, audit, and operator
   privacy and data-request workflows.

See the [community and Discord plan](DISCORD_COMMUNITY_BETA_PLAN.md) and the
[master product plan](../MASTER_BUILD_PROMPT.md).

### Independent hosting and shared capacity

1. [ ] Finish authorized discovery, routing, and guided self-hosting after the
   network review. Configured routes and experimental standby failover work in
   private guest tests. Qualify independent-host discovery, open ports, NAT,
   outages, privacy, and abuse controls before public operation.
   Finish deployment setup, monitoring, backup and restore, upgrades, and
   operator diagnostics for the supported hosting profile.
2. [ ] Give optional contributor nodes scoped, revocable credentials and
   enforce separate disk, bandwidth, and operating limits. Add pause, drain,
   and host withdrawal.
3. [ ] Extend experimental encrypted relay copies and mailboxes into reviewed
   peer caches and managed storage. To let Bob's available copy serve Alice's
   reuse, define who may retrieve it, which hosts may serve it, and when it
   expires. Verify replication, retrieval, repair, quota exhaustion, and
   deletion across independent hosts that can leave or fail.
4. [ ] Measure verified storage and relay service before assigning credit.
   Include redundancy and repair costs and show the difference between an
   available cache and established durable storage.
5. [ ] Evaluate any market, payouts, or external compute separately under the
   applicable moratoria and owner decisions. Live economic services and
   external workloads each require their own approval and review.

See the [cooperative capacity design](COOPERATIVE_CAPACITY.md).
