# Master requirement traceability

Snapshot date: **2026-08-02**.

This is the bounded completion audit for
[`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md). The checked
[machine ledger](master-requirement-traceability.v1.json) maps all 22 numbered
sections, the four foundation sections, every delivery phase, every acceptance
test family, the release definition, and the primary-source obligation into 56
reviewable requirement groups. Its [closed JSON Schema](master-requirement-traceability.schema.v1.json)
and offline validator prevent a missing row, stale master-plan digest, broader
claim, later-platform promotion, or lifted moratorium from passing silently.
Canonical semantic digests freeze every row and the closed schema projection,
so a coordinated status/claim/blocker/evidence rewrite is also rejected.
Each cited evidence path must be normalized, nonempty, regular, and free of
symlink components. The ledger intentionally does not hash the cited files'
contents: reviewers must still confirm that current prose supports the frozen
mapping, while the repository link/category checks catch structural drift.

This is traceability, not product completion. A group is `covered` when the
repository has maintained documentation that states the requirement and its
remaining gate. It is delivered only when the master plan's implementation,
test, review, package, and release evidence passes. Current totals are:

| Measure | Current result |
| --- | ---: |
| Master requirement groups | 56 |
| Groups with explicit documentation coverage | 56 |
| Groups with complete delivery evidence | 0 |
| Open | 36 |
| Present as documentary evidence only | 10 |
| Partial synthetic evidence only | 7 |
| Environment-blocked as the sole row status | 0 |
| Moratorium-gated | 2 |
| Owner-decision | 1 |

Zero `environment-blocked` rows does not mean every required environment is
available. It means no whole-master delivery group is blocked *only* by the
environment: those groups still lack implementation or evidence and are
therefore classified `open`. The Linux Phase-0 ledger and readiness preflight
retain the narrower environment-blocked sub-gates.

The authoritative prose remains the master plan. The grouping here does not
erase any sentence or bullet inside a mapped source heading; it supplies a
stable owner/evidence/status unit for auditing that complete source text.
The Section-20 and Section-21 umbrella headings are explicitly bound to their
six phase rows and eleven acceptance-family rows, respectively; adding,
removing, renaming, or reordering a master heading invalidates the ledger.

## Claim rules

| Ledger status | Maximum claim |
| --- | --- |
| `present/documentary` | Maintained prose exists; implementation or review remains open |
| `partial/synthetic` | Only the named bounded local model, parser, state machine, or fixture has evidence |
| `open` | A decision, implementation, test, or review is absent |
| `environment-blocked` | The required external repository state, tool, runtime, device, or human-test environment is unavailable |
| `owner-decision` | An authorized owner must make a policy or release-authority choice |
| `moratorium-gated` | Specifications, formal models, valueless fixtures, and narrow reviewed experiments only |

No row may claim product support, security, a release, an installable desktop
client, or later-platform authorization merely because this validator passes.

## Section audit

| Master scope | Ledger groups | Current result | Controlling next gate |
| --- | ---: | --- | --- |
| Mission, method, principles, and competitor lessons | 4 | Documentary | Apply them to every retained implementation and revalidate unstable sources |
| 1. Product and information architecture | 1 | Documentary | Validate the model in the installable Linux slice and usability study |
| 2. Gamer experience | 1 | Open | Implement and measure Linux gamer/media capabilities |
| 3. Programmer experience | 1 | Open | Implement Phase-2 durable-knowledge workflows after the earlier gates |
| 4. Multimodal content and imports | 1 | Open | Publish contracts and pass parser, provenance, consent, and accessibility fixtures |
| 5. Overlay, P2P, and transports | 1 | Partial synthetic | Replace local boundary/state evidence with real QUIC/WebRTC/carrier and failover evidence |
| 6. Federation and Cooperative Capacity Mesh | 6 | Open, partial synthetic, and moratorium-gated | Select federation, prove storage/relay behavior, and keep live economics/workloads disabled |
| 7. Identity, authentication, and keys | 1 | Open | Select the protocol/key profiles and publish recovery/split-view evidence |
| 8. Cryptography and privacy | 1 | Open | Accept reviewed suites/lifecycles and pass interoperability, downgrade, and keystore gates |
| 9. Text, offline sync, and search | 1 | Open | Deliver the end-to-end Linux messaging slice |
| 10. Voice, video, and screen security | 1 | Open | Complete device-tested Linux encoded-frame E2EE through the selected SFU path |
| 11. Encrypted files | 1 | Open | Publish file/object contracts and pass transfer, quarantine, match, repair, and deletion tests |
| 12. Extensions, bots, and APIs | 2 | Open | Publish API/event/WIT/manifest contracts and implement sandbox/adversarial tests |
| 13. YouTube/media provider | 1 | Open | Reverify official policy and implement consent/fallback/lifecycle fixtures |
| 14. Moderation and authorization | 1 | Open | Accept the authorization model and pass report, appeal, trace, and anti-lockout tests |
| 15. Legal, policy, licensing, and governance | 2 | Documentary plus owner decision | Obtain deployment-specific review and select licenses/release authority |
| 16. Platforms and packaging | 2 | Order documented; delivery implementation open | Finish and package Linux before GrapheneOS, Android, or Apple native work |
| 17. Implementation stack | 2 | Open | Implement and measure serious Linux candidates, then accept reviewed core/dependency choices |
| 18. Operations and resilience | 3 | Open | Build deployment/contributor paths and prove recovery, privacy, limits, and outages |
| 19. Required repository artifacts | 4 | Human set present; schemas and broad evidence incomplete | Publish the 97 absent contracts, stabilize nine models, and build missing evidence families |
| 20. Phases 0–5 | 6 | Phase 0 partial; later phases open or gated | Pass all 31 Phase-0 gates together before Phase 1 |
| 21. Measurable acceptance tests | 11 | Open or partial synthetic | Convert every source bullet into an automated test or named reproducible plan and execute it |
| 22. Release definition of done | 1 | Open | Satisfy every applicable release requirement together |
| Primary standards and policy references | 1 | Documentary | Recheck time-sensitive sources at the dependent decision or release |

The detailed row for each scope records its exact maintained artifacts,
blocker class, maximum permitted claim, and next gate in the machine ledger.

## Platform and safety invariants

The active native stage is **Linux desktop**. The only valid promotion order is:

1. Linux desktop
2. GrapheneOS without mandatory Google services
3. broader Android
4. Apple platforms

Windows remains a post-Apple packaging target unless a measured superseding
ADR changes that schedule. It is not a fifth concurrent promotion stage.

No later-platform native implementation is authorized. ADR 0004's manually
invoked, one-shot, aggregate-capped, disposable, nonblocking shared-boundary
exception remains unused and is not required.

The crypto-economic and workload-safety moratoria are both active and
independent. The ledger cannot represent either as lifted. A later ADR must
name the exact reviewed gate it lifts; documentation or a passing synthetic
test is insufficient.

## Relationship to the other ledgers

- [`DOCUMENTATION_STATUS.md`](DOCUMENTATION_STATUS.md) inventories the required
  human artifacts and separates prose from implementation/release evidence.
- [`SCHEMA_CATALOG.md`](SCHEMA_CATALOG.md) and
  [`schemas/registry.v1.json`](../schemas/registry.v1.json) account for every
  required product schema/interface family.
- [`PHASE0_GATE_MATRIX.md`](PHASE0_GATE_MATRIX.md) and its checked
  [31-row machine ledger](phase0-gate-matrix.v1.json) define the Phase-0 exit;
  its aggregate pass count remains zero.
- [`TESTING.md`](TESTING.md) records the exact executable evidence and missing
  test classes.
- [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md) records the platform promotion
  boundary and current Linux blockers.

These views are intentionally separate: documentation coverage, schema
publication, Phase-0 passage, executable behavior, platform support, and
release readiness are not interchangeable.

## Current dependency boundary

All unambiguous documentation-only corrections found by this audit are now
represented. The remaining work cannot be closed by prose alone:

- **Owner authority:** choose compatible project/client/SDK licenses and public
  release authority; staff security, conduct, appeal, and release roles; and
  accept, revise, or reject the proposed protocol, authorization, desktop,
  cryptography, storage, schema, and capacity ADRs using their required
  evidence.
- **External environments and review:** provide a normal clean tracked Git
  repository, pinned/offline candidate dependencies, usable Linux display,
  session-bus and assistive-technology environments, clean Debian/Arch package
  machines, declared reference hardware and later promoted physical devices;
  revalidate live provider/legal facts and obtain the named independent
  reviews.
- **Implementation and proof:** publish 97 absent language-independent product
  contracts and stabilize nine Rust-only models; build the serious Linux
  candidates and selected installable client; then implement and test the real
  protocol, crypto, carriers, federation, media, files, cooperative resources,
  imports, extensions, operations, and release pipeline. GrapheneOS remains
  closed until the Linux exit passes.

These dependencies are also recorded at finer granularity in
[`DOCUMENTATION_STATUS.md`](DOCUMENTATION_STATUS.md),
[`PHASE0_GATE_MATRIX.md`](PHASE0_GATE_MATRIX.md), and
[`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md).

## Validation

Run the closed, offline check with bytecode writes disabled:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  scripts/validate_master_requirement_traceability.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest \
  scripts/test_master_requirement_traceability.py
```

Validator success means only that all 56 requirement groups remain mapped to
existing documentation under the exact current master-plan digest, with zero
delivery-complete rows, Linux as the active stage, later platforms closed, and
both moratoria active.
