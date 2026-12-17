# Documentation status

Snapshot date: **2026-08-02**.

The required human-readable documentation set is now structurally present. It
describes the intended product, current M0 implementation, trust boundaries,
platform order, active moratoria, operational policies, and remaining release
gates without turning the experimental Linux boundary/comparison/staging slice
into an end-user application, platform-support claim, or production deployment.

That does not mean the protocol or product is complete. Machine-readable
schemas, interoperable vectors, many ADRs, real services, product clients, and
release evidence remain open. This file makes that distinction auditable.

## Authority and truth rules

- [`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md) defines the complete
  product destination and required gates.
- Accepted [ADRs](adrs/) record consequential decisions and supersede older
  alternatives for their exact scope.
- [`ROADMAP.md`](ROADMAP.md), [`ARCHITECTURE.md`](ARCHITECTURE.md), and crate
  entry-point documentation record what the executable repository actually
  implements.
- Dated research records remain evidence snapshots; unstable facts must be
  rechecked before implementation or release.
- Code and verified tests are authoritative evidence of current executable
  behavior. If prose conflicts with them, the claim is treated as wrong and the
  documentation must be corrected in the same change.
- Passing a local test, compiling for an ABI, publishing a schema, or completing
  prose never implies production security, platform support, economic value,
  or authorization to lift a moratorium.
- Accepted ADR 0004 gates native implementation work as well as support labels:
  Linux desktop must exit before GrapheneOS product work, GrapheneOS/no-Google
  before broader Android, and broader Android before Apple. Only ADR 0004's
  manually invoked, one-shot, aggregate-capped, disposable, and nonblocking
  shared-boundary exception, elaborated for the proposed client spike by ADR
  0013, may run ahead; any repeated or automated form is invalid. Existing
  portable policy/ABI code does not open a later platform stage.

## Required human-readable artifacts

| Required area | Maintained artifact | Current documentation status |
| --- | --- | --- |
| Project overview, current quick start, screenshots/status, platform pointer | [`README.md`](../README.md) | Present; distinguishes the headless GTK4, offscreen Qt/QML, isolated v1/v2/v3 fixtures, and internal-staging evidence from missing GUI/device screenshots, an end-user quick start, package lifecycle, and an installable client |
| Vision: users, jobs, principles, non-goals | [`VISION.md`](VISION.md) | Present |
| Sourced research and review dates | [`RESEARCH.md`](RESEARCH.md) and linked dated records | Present; facts remain snapshot-scoped |
| Components, trust/data flows, deployment modes | [`ARCHITECTURE.md`](ARCHITECTURE.md) | Present; target diagrams, current M0 boundaries, and the experimental Linux boundary/fixture/control/staging entries are separated |
| Assets, actors, threats, mitigations, assumptions, gates | [`THREAT_MODEL.md`](THREAT_MODEL.md) | Present |
| Authorization vocabulary, precedence, inheritance, service identities, and explanation | [`AUTHORIZATION.md`](AUTHORIZATION.md) | Present as a proposed target pending acceptance of proposed [ADR 0012](adrs/0012-default-deny-authorization-and-recovery.md); no evaluator or policy schema exists |
| Identity/event/federation/version/compatibility/vector protocol | [`PROTOCOL.md`](PROTOCOL.md) | Present as requirements/current boundary; stable wire formats remain absent |
| Algorithms/libraries/key lifecycle/downgrade/metadata | [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) | Present as selection/release requirements; production suites remain unselected |
| Layering, carriers, routing, relay policy, NAT/failover | [`TRANSPORTS.md`](TRANSPORTS.md) | Present; no runtime adapter exists |
| Cooperative-capacity implementation companion | [`COOPERATIVE_CAPACITY.md`](COOPERATIVE_CAPACITY.md) | Present with explicit implemented/target mapping |
| Custody and reciprocal-accounting implementation companion | [`KEY_DATA_SEPARATION_AND_RECIPROCITY.md`](KEY_DATA_SEPARATION_AND_RECIPROCITY.md) | Present with ADR-0003 override |
| Shielded common-token clearing | [`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md) | Present; economic moratorium remains active |
| Fixed-runner compute, isolation, checkpoints, validation | [`COMPUTE.md`](COMPUTE.md) | Present; workload-safety moratorium remains active |
| Import lifecycle/provenance/provider limitations | [`IMPORTS.md`](IMPORTS.md) | Present; no importer exists |
| Twelve-integration status/capability projection | [`INTEGRATION_MATRIX.md`](INTEGRATION_MATRIX.md) | Present; every runtime-support field is false |
| Signaling/SFU/TURN/E2EE/codecs/quality/platform and hosted-provider media | [`MEDIA.md`](MEDIA.md) | Present, including the provider-neutral YouTube/PeerTube contract; no media or provider-adapter stack exists |
| Extensions/bots/webhooks/sandbox/provenance/abuse | [`EXTENSIONS.md`](EXTENSIONS.md) | Present; no extension runtime exists |
| Roles/reports/E2EE evidence/advisories/appeals/transparency | [`MODERATION.md`](MODERATION.md) | Present as future workflow |
| Data inventory/retention/telemetry/remote content/controls | [`PRIVACY.md`](PRIVACY.md) | Present as design and operations policy |
| Role matrix and configurable legal/policy workflows | [`LEGAL_OPERATIONS.md`](LEGAL_OPERATIONS.md) | Present with prominent no-legal-advice boundary |
| Deployment, secrets, backup, migration, observability, incident, and release runbooks | [`OPERATIONS.md`](OPERATIONS.md) | Present as pre-deployment requirements; no production service exists |
| End-to-end success, degraded, recovery, contribution, and safety paths | [`USER_JOURNEYS.md`](USER_JOURNEYS.md) | Present as acceptance journeys; no installable end-user client exists |
| Quantified performance targets and reproducible measurement method | [`PERFORMANCE_BUDGETS.md`](PERFORMANCE_BUDGETS.md) | Present as unvalidated budgets; no benchmark result is implied |
| Executable evidence inventory and missing verification classes | [`TESTING.md`](TESTING.md) | Present; current M0 tests are distinguished from release evidence |
| Consolidated public product/security/platform limitations | [`LIMITATIONS.md`](LIMITATIONS.md) | Present for the current pre-alpha state; a release must revise it against measured behavior and independent review |
| Platform feature/build/package/device status | [`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md) via [`PLATFORM_MATRIX.md`](PLATFORM_MATRIX.md), the checked [candidate contract](../clients/linux-desktop-candidate-contract/), and the [readiness preflight](LINUX_DESKTOP_READINESS_PREFLIGHT.md) | Present; the preflight reports zero ready serious candidates and no platform support is claimed |
| Milestones, dependencies, risks, exit criteria | [`ROADMAP.md`](ROADMAP.md) | Present |
| Current private-alpha scope and acceptance | [`PRIVATE_ALPHA_PLAN.md`](PRIVATE_ALPHA_PLAN.md) and [ADR 0018](adrs/0018-private-alpha-milestones-and-test-scope.md) | Owner-approved work order and A1-A9/S0-S2 checklists; first VM workflow still unaccepted, human backup design/review pending; no gate promotion |
| Phase-0 requirement/evidence traceability | [`PHASE0_GATE_MATRIX.md`](PHASE0_GATE_MATRIX.md), checked [`phase0-gate-matrix.v1.json`](phase0-gate-matrix.v1.json), and its [closed schema](phase0-gate-matrix.schema.v1.json) | Present; all 31 machine-readable rows remain mandatory, with zero aggregate passes and zero serious candidates |
| Whole-master documentation traceability | [`MASTER_REQUIREMENT_TRACEABILITY.md`](MASTER_REQUIREMENT_TRACEABILITY.md), checked [`master-requirement-traceability.v1.json`](master-requirement-traceability.v1.json), and its [closed schema](master-requirement-traceability.schema.v1.json) | Present; all 56 grouped source scopes are mapped under the exact master digest, while delivery-complete remains zero |
| Architecture decisions | [`adrs/`](adrs/) | Present but decision backlog remains |
| Vulnerability disclosure boundary | [`SECURITY.md`](../SECURITY.md) | Present; dedicated contact/channel and SLA remain release blockers |
| Contribution expectations and submission limitations | [`CONTRIBUTING.md`](../CONTRIBUTING.md) | Present as an interim private-project process |
| Project decision authority and transition requirements | [`GOVERNANCE.md`](../GOVERNANCE.md) | Present as interim owner governance; no public multi-person body exists |
| Licensing decision status and release blockers | [`LICENSE_POLICY.md`](../LICENSE_POLICY.md), [ADR 0017](adrs/0017-private-testing-and-deferred-public-licensing.md), [private-testing form](../licensing/PRIVATE_TESTING.md), and the checked [Linux source-evidence inventory](../licensing/linux-desktop/) | Interim private-testing policy accepted on 2026-10-18; each handoff still needs individual/artifact admission. Final public license and public distribution remain unresolved; inventory authorization remains false |
| Conduct expectations, reporting, and enforcement limits | [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md) | Present as an interim owner-operated process |

The long-form source designs remain linked rather than duplicated:

- [`COOPERATIVE_CAPACITY.md`](COOPERATIVE_CAPACITY.md)
- [`KEY_DATA_SEPARATION_AND_RECIPROCITY.md`](KEY_DATA_SEPARATION_AND_RECIPROCITY.md)
- [`TRANSPORT_AND_IMPORT_MATRIX.md`](../TRANSPORT_AND_IMPORT_MATRIX.md)
- [`FEDERATION_CLEARING.md`](FEDERATION_CLEARING.md)
- [`RESEARCH_AND_DESIGN_FIXES.md`](../RESEARCH_AND_DESIGN_FIXES.md)

## Machine-readable artifacts

[`SCHEMA_CATALOG.md`](SCHEMA_CATALOG.md) and its checked, non-wire
machine-readable projection
[`registry.v1.json`](../schemas/registry.v1.json) account for all 101 explicitly
named Section-19 schemas plus six interface/integration schema families. The
registry is governance evidence, not an additional product schema.

| Status | Count |
| --- | ---: |
| Published language-independent schema | 1 |
| Exact or family-level Rust-only unstable model | 9 |
| Absent | 97 |
| **Catalog entries** | **107** |

The only published artifact is
[`integration-capabilities.v1.yaml`](../schemas/integration-capabilities.v1.yaml),
a design/status inventory whose twelve records all declare
`runtime_supported: false`. It is not a wire protocol.

Outside that product-schema inventory, a quarantined
[experimental M0 JSON projection bundle](../experimental-schemas/m0-json-projections/)
models six current public Rust values without defining wire or canonical bytes,
and a separate [test-vector registry](../test-vectors/registry.v1.json) binds one
synthetic, valueless legacy recycling-codec suite. Neither artifact changes a
catalog row or count, grants stability, implements a target schema, or lifts a
moratorium.

The separate
[ADR-0013 Linux measurement predeclaration](../measurements/adr-0013-linux-desktop/)
is also outside the product-schema catalog. Its canonical example is
explicitly `incomplete` and `not_collection_ready`; it contains no results,
thresholds, trial records, or hardware identity. Its separate committed
canonical raw-record contract freezes the validator's bounded fields, privacy
denylist, attempt coherence, and source bindings but is deliberately not
referenced by the incomplete example. Thirty regression tests exercise the
strict bounded/canonical parser, contract, and Linux-only candidate,
moratorium, scoring, accessibility, privacy, and readiness rules. The default
validator rejects collection, so this is governance tooling rather than a
benchmark, selected framework, or support claim.

Four additional checked Linux-desktop governance artifacts remain outside the
product-schema catalog: the frozen
[candidate-slice contract](../clients/linux-desktop-candidate-contract/), the
read-only [readiness preflight](LINUX_DESKTOP_READINESS_PREFLIGHT.md), the
31-row [Phase-0 machine ledger](phase0-gate-matrix.v1.json), and the
conclusion-neutral [license/source inventory](../licensing/linux-desktop/).
Together their 72 regression tests preserve identical candidate scope, exact
offline dependency identity, zero aggregate passes, zero ready serious
candidates, unresolved distribution authority, Linux-first order, and both
moratoria. They implement no candidate and authorize no measurement, package,
release, or later-platform work.

The separate checked
[master requirement traceability ledger](master-requirement-traceability.v1.json)
is also outside the product-schema inventory. It maps all 22 master sections,
foundation scopes, phases, acceptance families, release definition, and source
obligation into 56 documentation groups. Its validator binds the exact current
master-plan SHA-256, frozen row semantics, nonempty regular evidence-path
presence (not cited-file contents), Linux-first order, zero delivered groups,
and both active moratoria. It does not satisfy any of the 97 absent
product contracts or any implementation, platform, Phase-0, or release gate.

No OpenAPI, event, WIT, extension-manifest, stable protocol, capacity, custody,
recovery, compute, wallet, market, or clearing schema is published. A Rust type
or prose field list does not satisfy that requirement. Publication needs stable
IDs/versions, semantics and bounds, canonicalization, compatibility/migration,
positive/negative/cross-version vectors, and threat/ADR/test traceability.

## Missing ADR and specification decisions

The accepted ADRs cover the Rust bootstrap, M0 uniform recycling oracle,
privacy-first common-token direction, and platform order. Proposed ADRs 0005
through 0016 now make storage reciprocity, provider maturity, challenge
authority, bounded compaction, installation resource accounting, I2P-pattern
relay selection, the native protocol model, authorization/recovery, Linux
client/FFI evaluation, cryptographic profile selection, storage/deployment
topology, and schema/canonical-encoding strategy reviewable. They remain
unaccepted and provide no implementation evidence. Important open decisions
include:

- the measured client/FFI winner after proposed
  [ADR 0013](adrs/0013-linux-desktop-client-and-ffi-strategy.md)'s Linux spike;
- final native protocol choice, encoding, and relationship among Matrix reuse,
  an MLS-centered protocol, ActivityPub public publishing, and P2P/store-forward
  paths after ADR 0011's comparison gates;
- exact cryptographic profiles/providers and key lifecycle after proposed
  [ADR 0014](adrs/0014-cryptographic-suite-and-key-lifecycle.md), plus DM/group
  ordering, asynchronous mailbox construction, media E2EE, DHT/eclipse privacy,
  and post-quantum protocol integration;
- acceptance or revision of ADR 0012's authorization composition, precedence,
  last-owner, recovery, and conformance proposal;
- exact database, blob, deployment, migration, backup, and restore selections
  after proposed
  [ADR 0015](adrs/0015-storage-engine-blob-and-deployment-topology.md);
- exact schema languages, deterministic encoding profile, code generators, and
  compatibility rules after proposed
  [ADR 0016](adrs/0016-schema-language-and-canonical-encoding.md);
- measured parameters, selected mechanisms, schemas/vectors, implementation,
  and review needed to accept ADRs 0005 through 0010;
- target shielded suite/wallet, validator/BFT/anchor policy, service proofs,
  private market protocol, and scoped disclosure; and
- final license, governance, contribution attestation, trademark, release, and
  security-response policy.

An open ADR is not silently resolved by descriptive prose.

## Missing verification and release evidence

The repository has adversarial Rust unit/integration tests for current M0 state
machines, one independently reconstructed language-neutral legacy codec
fixture, three compile-checked parser fuzz entry points with a deterministic
smoke corpus, two narrow deterministic model baselines for relay accounting and
valueless legacy recycling abuse, and a bounded experimental Linux
`ClientCoreApi`/strict standard-I/O host/frozen-v1/isolated-v2/v3 fixture/GTK4/
Qt-QML/internal-staging slice. The Linux slice has deterministic core, protocol, controller,
headless/offscreen, and disposable-layout evidence only; it accepts no real
identities, messages, secrets, file bytes, jobs, destinations, or value. Its v3
surface is only a fixed preview/manual attachment-metadata lifecycle, not real
composition, sending, storage, transfer, or work. The Qt path is not
CXX-Qt or a serious candidate: its single-flight worker is asynchronous, but
whole-session cancellation is not transactional. The staging tree is not a
package. No coverage-guided fuzz engine or broad sanitizer campaign has run,
and the models and client fixtures are not product/network tests. The repository still lacks
every required target-product protocol-vector family, product interoperability
suite, broad malicious network/service simulator, storage/compute scale
workload, adapter fixture/SDK, deployment example, SBOM, artifact provenance/
signing, installer, product native app, and independent audit.

Current verified local evidence must be reported narrowly. The Rust workspace
and experimental Linux headless/offscreen checks exercise only synthetic local
state and a bounded anonymous-pipe child boundary. The managed environment had
the required GTK/PyGObject imports and Qt build tools but no usable display,
session bus, Orca, or Accerciser. The internal staging check never invokes a
package manager. Therefore there is no displayed-GUI, accessibility, package,
signing, native-service, or physical-device evidence. Local toolchain checks do
not prove the separate configured Rust 1.88 CI floor. No GrapheneOS, broader
Android, or Apple cross-target job is configured or run, and there is no linked
later-platform app, emulator, signing, or physical-device evidence.

## Active safety gates

The crypto-economic moratorium prohibits a live/value-bearing token, wallet,
reward, validator network, auction, slashing contract, bridge, cash path,
custom production economic cryptography, or public market.

The independent workload-safety moratorium prohibits external anonymous job
intake, requester-supplied or arbitrary code, private AI work, and training or
fine-tuning. Only local synthetic and narrow reviewed fixed-runner fixtures are
permitted.

A later ADR must name the exact capability and completed independent reviews it
lifts. Documentation, schemas, simulations, or friends-only deployment do not
lift either gate; lifting one does not lift the other.

## Automated integrity gate

Run:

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
python3 scripts/validate_adr0013_linux_predeclaration.py \
  --mode structural-incomplete \
  measurements/adr-0013-linux-desktop/predeclaration.incomplete.v1.json
python3 scripts/validate_linux_desktop_candidate_contract.py
python3 scripts/validate_linux_desktop_license_inventory.py \
  licensing/linux-desktop/inventory.v1.json
python3 scripts/validate_phase0_gate_matrix.py \
  docs/phase0-gate-matrix.v1.json
python3 scripts/validate_master_requirement_traceability.py
python3 scripts/check_docs.py
python3 -m unittest \
  simulations/relay/test_relay_capacity_scaling.py \
  simulations/recycling/test_recycling_abuse.py
python3 simulations/relay/relay_capacity_scaling.py --check >/dev/null
python3 simulations/recycling/recycling_abuse.py --check >/dev/null
cargo check --workspace --all-targets --locked
```

The offline standard-library checker verifies required document categories,
repository-local Markdown links, the integration inventory's exact v1
metadata, required fields, names, IDs, enums, trust records, dated snapshots,
and literal `runtime_supported: false` claims, the canonical platform delivery
order and GrapheneOS/no-Google requirement in scheduling documents, the current
absence of recurring later-platform target jobs, both independent moratoria in
security-sensitive status documents, and exact coverage/status/count agreement
between every named Section-19 schema catalog entry and the non-wire registry.
It also validates registered schema files, registry evidence/compile-probe
paths, comment-masked Rust symbol evidence, and conservative lexical candidates
that may need an `absent` row reviewed. It separately enforces the vector
registry's hashes and quarantine flags, independently reconstructs the legacy
codec bytes and negative results, and checks the experimental projection
bundle's bounded JSON/quarantine metadata. That lexical scan does not prove
public API presence or absence, and the projection check does not claim full
JSON Schema conformance. External-crate probes in `cargo test --workspace
--locked` separately make the compiler prove the nine current registered
Rust-only exports; a Rust integration test cross-checks the legacy vector set.
The checker also requires canonical ADR statuses and an index link for every
numbered ADR. CI runs the validator regression tests, integrity checker,
read-only deterministic simulation baseline checks, and workspace compile
probes on every push and pull request. Its separate Linux-desktop headless job
builds the actual experimental standard-I/O host, supplies its absolute path so
all 59 shell tests run without a skip, and then runs the GTK-free synthetic
shell self-test. The same job now runs the framework-neutral frozen v1 and
isolated v2/v3 fixtures against that actual host, including their hostile runner
cases, and the internal-only staging suite. It does not build the local-only
Qt/QML pre-probe or create a package. That job adds no displayed-GUI,
accessibility, package-manager, device, native-service, performance, or
platform-support evidence.

This gate proves presence and link/inventory integrity, not factual correctness
or specification completeness. Reviewers still compare claims against code,
tests, accepted ADRs, current primary sources, and the actual platform/runtime.

## Documentation completion rule

Human-readable documentation is structurally complete when every named area is
present, cross-linked, current-state honest, and protected by the integrity
gate. A specific protocol or release document is complete only when every
required decision, schema, vector, implementation, measurement, migration,
failure test, and independent review it names has corresponding evidence.

Therefore the current human document set is present, but the full product
documentation objective remains open alongside the missing machine-readable
contracts and evidence above. Update this status in the same change that adds
or invalidates evidence; never turn an absent artifact into an implied claim.
