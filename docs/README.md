# Wobbegong documentation

Wobbegong now has a functional E2E daemon and secure client candidate for
private Alpha. It remains unreviewed for human security use. Older protocol,
accounting, and Linux desktop experiments remain in this repository as
reference or targeted regression tools.

Start with [the vision](VISION.md), [current architecture](ARCHITECTURE.md),
[threat model](THREAT_MODEL.md), and [roadmap](ROADMAP.md). The
[documentation status](DOCUMENTATION_STATUS.md) records both structurally
present human-readable artifacts and genuinely missing schemas/evidence. The
[Phase 0 gate matrix](PHASE0_GATE_MATRIX.md) maps each master-plan exit gate to
current proof and its exact next requirement. The
[master requirement traceability audit](MASTER_REQUIREMENT_TRACEABILITY.md)
maps all 22 master sections, delivery phases, acceptance families, and release
requirements into a checked 56-group ledger without presenting documentation
coverage as product completion.

The [implementation plan](IMPLEMENTATION_PLAN.md) sequences the remaining work
from the current secure foundations to the Linux reference client and the
broader product, with dependencies, exit evidence, and initial work packages.

The [delivery plan](PRIVATE_ALPHA_PLAN.md) is the current execution path:
accounts and encrypted DMs first, safe recovery and admission before invited
humans, then a Beta selected from observed needs.

The [confirmed community policy](DISCORD_COMMUNITY_BETA_PLAN.md) carries the
owner's November 14 readback into native communities, later Discord imports
and related storage work. It covers total ban/history revocation, eligible
historical observations, upfront/versioned agreement, default-off archives,
de-listing, attribution removal, erasure and later limited VPS/storage authority.
First native A1/A2 alpha/beta delivery comes before Discord cloning, distributed
storage and contribution services. DBETA.POLICY records the decision only;
source feasibility and runtime acceptance remain separate. Imported Discord DMs
stay excluded without removing native encrypted DMs. The
[storage-network research](DISCORD_NETWORK_INCENTIVES_RESEARCH.md) remains
reference material; financial activation stays deferred.

Use the [progress board](PROJECT_TRACKER.md) and [project plan](PROJECT_PLAN.md)
as the work entry point. `./watch_coverage` shows the next steps and checklist
percentages. `python3 task.py watch` shows Alpha, Beta, and
production progress. The ten-task baseline has short, user-visible status
notes. New tests and tasks need a purpose and cost; substantial evidence is
collected at the three major transitions.

The [acceptance-readiness assessment](ACCEPTANCE_READINESS.md) separates routine
tooling verification from the native workflow, human-testing and independent
security reviews still required, with a concrete evaluator handoff.

The owner has accepted [private personal testing by explicit invitation](adrs/0017-private-testing-and-deferred-public-licensing.md).
The [permission form](../licensing/PRIVATE_TESTING.md) scopes each individual and
artifact after rights and test-admission review. Final public licensing and
commercial permissions remain deferred under the [license policy](../LICENSE_POLICY.md).

The [Linux-first platform test plan](PLATFORM_TEST_PLAN.md) makes multi-kernel
Linux and later Android, Windows, macOS, and iOS testing an explicit advisory
backlog. Expanded coverage does not become a new initial Linux release gate;
the required security/review evidence for shipping features remains in force.

## Product and security foundations

- [Vision](VISION.md): users, jobs, principles, non-goals, platform order, and
  honest current status.
- [Architecture](ARCHITECTURE.md): target trust/data flows and executable M0
  component boundaries.
- [Threat model](THREAT_MODEL.md): assets, actors, threats, assumptions,
  mitigations, implemented evidence, and release gates.
- [Protocol](PROTOCOL.md): current carrier admission plus planned identity,
  event, room, federation, versioning, and vector requirements.
- [Cryptography](CRYPTOGRAPHY.md): key roles, endpoint/file/media/recovery/
  settlement requirements, downgrade rules, and selection gates.
- [Authorization](AUTHORIZATION.md): future default-deny permission semantics,
  ownership, service restrictions, explanation, and test requirements.
- [Security policy](../SECURITY.md): current support boundary and private
  reporting limitations.
- [Independent-review packet](SECURITY_REVIEW_PACKET.md): local exact-source
  handoff, reproducible checks, reviewer questions and missing evidence for
  Steps 03/04; never review approval or a production-enable artifact.
- [Public limitations](LIMITATIONS.md): consolidated current product,
  platform, security, resource-sharing, operations, and evidence boundaries.
- [Phase 0 gate matrix](PHASE0_GATE_MATRIX.md): requirement-to-evidence status
  for the active Linux-first feasibility stage, with a checked
  [machine-readable companion](phase0-gate-matrix.v1.json) and
  [closed schema](phase0-gate-matrix.schema.v1.json).
- [Master requirement traceability](MASTER_REQUIREMENT_TRACEABILITY.md):
  source-digest-bound coverage for all master-plan sections, with its checked
  [machine ledger](master-requirement-traceability.v1.json) and
  [closed schema](master-requirement-traceability.schema.v1.json). It records
  56 documented groups and zero delivery-complete groups.

## Communication and integrations

- [Transports](TRANSPORTS.md): layer model, path envelopes, lane scheduling,
  routing/failover, NAT/discovery, participating relays, and metadata.
- [Media](MEDIA.md): signaling, TURN/SFU, encoded-frame E2EE, topology, codecs,
  quality, hosted-provider adapters, consent, and platform constraints.
- [Imports](IMPORTS.md): official-source authorization, local plaintext
  staging/quarantine, provenance, completeness, purge, and provider profiles.
- [Integration matrix](INTEGRATION_MATRIX.md): human projection of the twelve
  design-only machine-readable capability records.
- [Extensions](EXTENSIONS.md): bots, manifests, scopes, webhooks, sandbox,
  provenance, registries, and bad-bot controls.

## Cooperative resources and clearing

- [Cooperative capacity](COOPERATIVE_CAPACITY.md): maintained implementation
  map for storage, mailbox, cache, repair, relay, media-edge, compute, and
  accounting design.
- [Key/data separation and reciprocity](KEY_DATA_SEPARATION_AND_RECIPROCITY.md):
  custody planes, recovery, evidence labels, strict personal storage match,
  budgets, and impossibility boundaries.
- [Compute](COMPUTE.md): fixed-runner manifests, physical admission, isolation,
  privacy, checkpoints, verification, settlement, and pause/drain.
- [Federation clearing](FEDERATION_CLEARING.md): future one-supply mandatory-
  shielded market, service proofs/taxes, validators, private bids, finality,
  recovery, and active moratorium.
- [Schema catalog](SCHEMA_CATALOG.md): exact status of all required machine-
  readable artifacts, paired with the checked non-wire
  [`registry.v1.json`](../schemas/registry.v1.json) status inventory.
- [Experimental M0 projections](../experimental-schemas/m0-json-projections/):
  quarantined JSON shapes that do not change schema status or define bytes.
- [Test-vector registry](../test-vectors/registry.v1.json): quarantined exact-
  byte evidence, currently limited to one valueless legacy M0 codec.

The detailed source designs remain at repository root and are linked from their
maintained implementation companions.

## Product policy and operations

- [Privacy](PRIVACY.md): role/data inventory, metadata, retention, telemetry,
  third parties, user controls, deletion limits, and market privacy.
- [Moderation](MODERATION.md): layered authority, E2EE reports, advisories,
  appeals, transparency, and resource/network abuse.
- [Legal operations](LEGAL_OPERATIONS.md): configurable role-specific workflows
  with a no-legal-advice boundary.
- [Operations](OPERATIONS.md): deployment, secrets, backups, migrations,
  observability, incidents, capacity, and release requirements.
- [Linux license/source inventory](../licensing/linux-desktop/): bounded
  declared-or-unknown evidence for the current desktop slice; it makes no
  compatibility finding and authorizes no distribution.
- [User journeys](USER_JOURNEYS.md): end-to-end user-visible success, degraded,
  recovery, contribution, and safety paths.
- [Performance budgets](PERFORMANCE_BUDGETS.md): target hypotheses,
  measurement methodology, and regression gates.
- [Deterministic model evidence](../simulations/): narrow reproducible abuse
  models and reviewed baselines, not product or deployment simulations.

## Platforms, research, and decisions

- [Platform support](PLATFORM_SUPPORT.md) is the canonical feature/build/
  package/native/device matrix. [Platform matrix](PLATFORM_MATRIX.md) is the
  stable required-name pointer.
- [Linux desktop readiness preflight](LINUX_DESKTOP_READINESS_PREFLIGHT.md)
  documents the read-only, fail-closed JSON prerequisite probe for the
  ADR-0013 GTK control and serious-candidate environment. A pass is not a
  candidate build, measurement, framework decision, or support claim.
- [Linux candidate-slice contract](../clients/linux-desktop-candidate-contract/)
  freezes the identical six-section functional assignment, seven boundary
  invariants, candidate vocabulary, evidence classes, platform order, and both
  moratoria. It implements none of those candidates.
- [Experimental Linux `ClientCoreApi`](../crates/client-core-api/),
  [strict standard-I/O host](../crates/client-core-stdio-host/),
  [framework-neutral frozen v1 and isolated v2/v3 fixtures](../clients/linux-desktop-spike-fixture/),
  [GTK4 synthetic control](../clients/linux-gtk4-spike/),
  [native Qt/QML pre-probe](../clients/linux-qt6-qml-spike/), and
  [internal staging fixture](../packaging/linux-spike-staging/) document the
  current headless/offscreen local spike. They are not stable interfaces or
  vectors, a package/installable reference client, a framework decision,
  accepted performance evidence, or Linux support evidence.
- [Research](RESEARCH.md) indexes dated source-backed findings and refresh
  policy.
- [Roadmap](ROADMAP.md) records milestones, dependencies, risks, and exit gates.
- [ADRs](adrs/) record accepted consequential decisions. A descriptive design
  passage does not silently resolve an open ADR.

Promotable platform delivery is Linux desktop, GrapheneOS/no-Google, broader
Android, then Apple. Windows remains a post-Apple packaging target unless a
superseding ADR reschedules it. Native later-platform work waits for the
preceding exit gate; the sole early exception is a manually invoked, one-shot,
predeclared aggregate-time-boxed, disposable, and nonblocking shared-boundary
probe. It cannot become recurring CI, block the current stage, or count as
support evidence.

## Safety gates

The crypto-economic moratorium blocks a live/value-bearing token, wallet,
reward, validator network, auction, slashing contract, bridge, cash path, or
public market. The independent workload-safety moratorium blocks external
anonymous job intake, requester code, private AI work, and training/fine-
tuning. A later ADR must lift a named capability after its review; lifting one
gate never lifts the other.

## Documentation integrity

Run the offline required-file and local-link gate from the repository root:

```sh
python3 -m unittest \
  scripts/test_documentation_validators.py \
  scripts/test_vector_validation.py \
  scripts/test_experimental_projection_validation.py \
  scripts/test_adr0013_linux_predeclaration.py \
  scripts/test_linux_desktop_candidate_contract.py \
  scripts/test_linux_desktop_license_inventory.py \
  scripts/test_linux_desktop_readiness_preflight.py \
  scripts/test_phase0_gate_matrix_validation.py \
  scripts/test_master_requirement_traceability.py
python3 scripts/validate_linux_desktop_candidate_contract.py
python3 scripts/validate_linux_desktop_license_inventory.py \
  licensing/linux-desktop/inventory.v1.json
python3 scripts/validate_phase0_gate_matrix.py \
  docs/phase0-gate-matrix.v1.json
python3 scripts/validate_master_requirement_traceability.py
python3 scripts/check_docs.py
```

The checker proves only structural presence, link integrity, platform-order,
GrapheneOS/no-Google, deferred later-target CI, and moratorium wording
invariants, exact named-schema catalog/registry agreement, strict quarantined-
artifact integrity, and the ADR-index/status and strict v1 machine-readable
integration inventory invariants it encodes. It also embeds the frozen
whole-master source/row/schema/status/order/moratorium check and requires each
cited trace path to be normalized, nonempty, regular, and symlink-free; it does
not hash or semantically approve those cited contents. Reviewers must still
compare claims with current code, tests, accepted ADRs, primary sources,
platform behavior, and measured evidence.
