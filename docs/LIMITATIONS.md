# Public limitations

Implementation/evidence status reconciled: 2026-10-22

Wobbegong is pre-alpha work with a local plaintext prototype, secure foundation
components and experimental native Linux integration. It is not a production-secure or supported messenger,
storage network, relay, compute service, cryptocurrency, or deployment. This
document consolidates the limits that must remain visible to users, operators,
reviewers, and release processes; the detailed evidence ledger remains
[`DOCUMENTATION_STATUS.md`](DOCUMENTATION_STATUS.md).
Current task state and scoped results are in the [work graph](project-tasks.v1.json)
and [private-alpha plan](PRIVATE_ALPHA_PLAN.md). No private-alpha milestone or
production release is accepted merely because a component test passes.

## Product and platform limits

- A source-tree local-client quick start and loopback headless process exist.
  Private unsigned Linux installer fixtures package that same plaintext
  prototype, but there is no supported/public installer, completed native
  package-manager lifecycle, native service registration, account migration,
  or supported server. The optional GitHub checker stages bounded
  immutable-release ZIP bytes only; it cannot extract, activate, install, or
  roll back an update.
- Linux is the only active promotion stage, and it has not passed. Synthetic
  GTK/Qt comparison fixtures and separate native GTK integration campaigns exist;
  they do not select a framework or establish a supported product UI.
- Native guest Secret Service/custody and graphical authentication/contact
  campaigns have scoped evidence, including unresolved failures. Complete
  ordinary GUI workflows, accessibility, physical media/device behavior, signed
  release, update and rollback acceptance remain open. Headless, offscreen or
  guest results cannot substitute for those requirements.
- GrapheneOS/no-Google, broader Android, and Apple remain later stages in that
  order. No cross-target job, linked app, emulator/simulator, signing flow, or
  device test establishes support for any of them.

## Security and privacy limits

- Production identity, endpoint encryption, group key agreement, attachment
  encryption, recovery, and cryptographic providers are not integrated into a
  production client or send path. Canonical secure-v1 schemas/codecs exist as
  closed-gate foundation evidence only. Synthetic ciphertext and lock-state
  tests do not establish message confidentiality.
- The transport-neutral messaging core cannot activate remote delivery in a
  production build. Separate endpoint encryption, canonical wire, encrypted
  persistence, route/ACK and file-carrier components exist under evidence
  configurations. Their presence does not establish a complete admitted
  client-to-client path; the sealed-only orchestration API itself does not
  encrypt data or authorize plaintext fallback.
- No independent protocol or implementation security assessment and
  remediation cycle has completed. The repository is not production-secure.
- GitHub HTTPS, immutable-release metadata, and the asset digest establish
  bounded download integrity but are not independent publisher authenticity.
  Private test packages can be checked against an independently supplied
  publisher key and expected commit. A project signing root, public release
  attestations, and automatic update activation remain open.
  [Private package verification](TESTING.md#sign-and-verify-a-private-test-package)
- End-to-end encryption cannot prevent an authorized recipient or compromised
  endpoint from copying plaintext. It also does not hide all timing, size,
  address, route, provider, notification, or traffic-correlation metadata.
- Different keys, accounts, IP addresses, ASNs, VMs, attestations, or claimed
  locations do not prove unique humans, disks, operators, or failure domains.
- Remote deletion can revoke access, stop renewal, and report known cleanup
  state; it cannot prove that a hostile recipient, provider, backup, or legally
  preserved copy was erased.

## Communication, media, and integration limits

- Bounded encrypted file package/import and sealed file-carrier implementations
  exist as component evidence. Ordinary attachment sharing and production
  transport acceptance remain incomplete. The QUIC crate stages a dependency
  profile and exposes no connect/listen/submit path. No accepted homeserver,
  federation, WebRTC/Tor/I2P route, mailbox service, TURN/SFU, call/media capture,
  bot/extension or hosted-media product workflow is established.
- The YouTube/PeerTube and other provider profiles are specifications only.
  Links do not become private or E2EE embeds, and future official players would
  contact their provider only after disclosed local consent.
- Delivery and durability are separate. A carrier acknowledgement would not by
  itself prove recipient application, while a storage acknowledgement would
  not by itself prove durable retrievability.
- Availability still depends on reachable compatible paths, online capacity,
  recipient authorization, provider and operator policy, platform behavior,
  and the declared failure model. There is no “unstoppable” guarantee.

## Cooperative resource limits

- No contributor daemon performs real storage, mailbox, cache, repair, relay,
  protected-media forwarding, or external compute. Current crates are bounded
  local state machines and valueless recovery/model fixtures.
- More users do not automatically add bandwidth or useful capacity. Only
  reachable, compatible, independently verified service counts, after payload
  demand, replication, repair, audit, retry, validation, coordination, and
  safety headroom. No real-node scale-positive result exists.
- Personal matched storage is a target exact-class 1:1 provider-byte-time rule.
  Completed use plus active reservations must stay within vested verified
  contribution after slashes/debt. Advertised, empty, sparse, self-stored,
  sponsored, transferred, or other-class value contributes zero. The current
  in-memory implementation is not a durable global proof of physical storage.
- Banked federation tokens, if ever approved, would buy only a best-effort bid;
  they would not store hardware, guarantee purchasing power, or promise an
  immediate compute/storage/bandwidth burst. Hard capacity needs separately
  locked compatible physical resources, funding, and bonds for a named window.

## Economic and workload safety limits

The crypto-economic moratorium prohibits a live/value-bearing token, wallet,
reward, validator network, auction, slashing contract, bridge, cash path,
custom production economic cryptography, or public market. Fixed-supply and
recycling code is a valueless model oracle, not a cryptocurrency pilot.

The independent workload-safety moratorium prohibits external anonymous job
intake, requester-supplied or arbitrary code, private AI work, and training or
fine-tuning. Current compute code does not run workloads. Documentation,
friends-only use, tests, or lifting one moratorium cannot lift the other; each
capability needs a later explicit ADR and its named independent reviews.

## Operations, governance, and evidence limits

- There is no production backup/restore, split-brain recovery, monitoring,
  abuse desk, legal-operations team, incident response service, or published
  support SLA.
- The security contact, governance, conduct enforcement, licensing, contributor
  attestation, public-release authority, SBOM/provenance, reproducible build,
  artifact signing, and distribution policy remain incomplete or interim.
- The secure-text foundation has published canonical schemas and vectors;
  experimental client command/response schemas also exist. These do not establish
  stable supported product APIs, complete interoperability or every later media,
  community and service contract. Rust types and prose cannot replace missing
  schemas and vectors.
- Passing tests establish only the behavior and environment actually exercised.
  Some use real cryptography and native guest custody; others use models or
  synthetic fixtures. They do not collectively prove production security, privacy, durability, anonymity,
  availability, economic safety, accessibility, performance, interoperability,
  packaging, or platform support.
- Performance budgets are largely unset or unmeasured. Failed or missing
  measurements cannot be replaced with estimates, source inspection, or
  headless/offscreen success.

## Release rule

Every release candidate must update this document from pinned builds, supported
versions, retained measurements, physical-platform tests, dependency and
policy review, independent security/privacy/accessibility review, and known
defects. A capability stays unsupported when its evidence is absent, stale, or
outside the declared assumptions. See [`ROADMAP.md`](ROADMAP.md),
[`TESTING.md`](TESTING.md), and [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md) for
the promotion gates.
