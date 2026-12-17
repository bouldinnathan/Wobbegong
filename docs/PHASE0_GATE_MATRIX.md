# Phase 0 gate matrix

Snapshot date: **2026-08-29**.

This is the traceability view for Phase 0 of
[`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md). It does not replace the
master plan, accepted ADRs, or executable evidence. `Present` means the named
artifact exists at its stated evidence level; it does not mean the product gate
passes. A Phase 0 exit requires every mandatory row below to pass together.
The checked [machine-readable companion](phase0-gate-matrix.v1.json) and its
[closed JSON Schema](phase0-gate-matrix.schema.v1.json) preserve this snapshot's
IDs, blockers, owner-role state, evidence commands, required contexts, observed
results, and permitted claims. Validator success means only that this projection
matches the still-unpassed matrix:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/validate_phase0_gate_matrix.py \
  docs/phase0-gate-matrix.v1.json
```

## Status vocabulary

| Status | Meaning |
| --- | --- |
| `present/documentary` | Maintained prose exists, but implementation or review may still be open |
| `partial/synthetic` | Bounded executable evidence exists only for the explicitly named local fixture |
| `open` | A required decision, implementation, test, or independent review is missing |
| `environment-blocked` | Completion requires an unavailable tool/runtime/device or externally verifiable repository state |
| `owner-decision` | Proceeding would require a policy choice the repository cannot infer |
| `moratorium-gated` | Specifications/models are permitted, but live capability is deliberately prohibited |
| `pass` | The complete named gate has retained, reviewable evidence under its declared assumptions |

No row currently has an aggregate `pass` status.

## Product, protocol, and documentation gates

| Gate | Current status and evidence | Missing proof before exit |
| --- | --- | --- |
| Product model, journeys, research, threat and trust flows | `present/documentary`: [`VISION.md`](VISION.md), [`USER_JOURNEYS.md`](USER_JOURNEYS.md), [`RESEARCH.md`](RESEARCH.md), [`THREAT_MODEL.md`](THREAT_MODEL.md), and [`ARCHITECTURE.md`](ARCHITECTURE.md) | Re-review against selected protocol/client and retained implementation evidence |
| Human-readable repository artifact set | `present/documentary`: indexed in [`DOCUMENTATION_STATUS.md`](DOCUMENTATION_STATUS.md); integrity/link/category checks pass | Keep synchronized with decisions and evidence; prose alone cannot pass another row |
| Consequential decisions | `open`: ADRs 0001–0004 and the coherent Linux Secure Text v1 foundation in ADRs 0011–0016 are accepted; ADRs 0005–0010 remain proposed and every secure-text production/review gate remains closed | Resolve ADRs 0005–0010 and retain the implementation, interoperability, platform, and independent-review evidence required by accepted ADRs 0011–0016 |
| Native protocol and authorization model | `open`: accepted ADRs 0011/0012 and Secure Text schema package 1.2 retain IDs 4/5 only as withdrawn negatives and implement authenticated identity schemas 15–18 plus registered recovery schemas 19–22. Nondefault evidence durably models the full identity/contact histories, pending offer, exact source export, fresh target import, selected live objects/tombstones, and one-use reconciliation in generation-CAS repository transactions. It replays the source prefix and final recovery-authority enrollment, authenticates every live/tombstone author, rejects unknown/forked histories and event-ID collisions, and keeps production gates closed. The exact Rust 1.91 registered native restart suite passed locally in four official distribution userlands on one host kernel; current-revision hosted evidence remains pending | Add production identity initialization/private-role unlock and product confirmation UI; bind the account deletion authority; and add full crash cuts, receive, trusted time, physical-device, independent cryptographic interoperability, fuzzing, and independent review before promotion |
| Cryptographic suite and lifecycle | `open`: accepted ADR 0014 selects exact staged Olm, MLS, HPKE, identity, recovery, and storage profiles. Evidence exercises signed all-device DM fanout, authenticated expiring one-time prekeys, per-content AES-256-GCM-SIV, Olm state restart, transactionally unique nonces, registered recovery HPKE chunks, fresh target roles, full history replay, digest-only recovery catalogs, exact retry after expiry/deletion/later transition, and cooperative crypto-erasure tombstones. Deterministic identity/recovery/DM vectors bind the exact Ed25519 and SHA-256 projections to Rust verification, while an independent Python structural oracle reproduces the target-store commitment. The exact Rust 1.91 suite passed locally in four official distribution userlands on one host kernel; current-revision hosted evidence remains pending and every production gate stays closed | Complete official/independent interoperability, downgrade, receive/reassembly, production initialization/unlock, full crash cuts, platform-provider/physical-device, audit, broader migration, memory-handling, and independent-review evidence; do not treat the same Rust crypto core or structural Python parser as independent cryptographic implementations |
| Machine-readable contracts and vectors | `open`: Secure Text schema package 1.2 allocates 22 records (20 active/foundation and two withdrawn), two accepted carrier-envelope fixtures, 19 positive object fixtures, and 24 negative records. Strict Rust codecs cover carrier schema 1, identity schemas 15–18, and recovery schemas 19–22; recovery decoding also strictly parses the embedded canonical schema-10 DM and the endpoint verifies its published signature. Separate Python parsers independently check identity/recovery CBOR, bounds, registry/CDDL closure, withdrawn bytes, and the target-store SHA-256 fixture. All four configured official userlands passed these Rust 1.91 checks locally on one host kernel; current-revision hosted execution is pending | Add independent cryptographic identity/DM/recovery implementations and cross-language known-answer vectors; register path and Olm inner frames; expand schema-21/22 negative vectors; and publish the remaining stable OpenAPI/event/WIT/manifest/protocol/capacity/compute/clearing schemas and cross-version vectors |
| Performance method and budgets | `partial/synthetic`: [`PERFORMANCE_BUDGETS.md`](PERFORMANCE_BUDGETS.md), a strict incomplete ADR-0013 predeclaration, and a canonical result-record contract exist; they contain no measurements | Predeclare thresholds, candidates, hardware/environments, workloads, trials, scoring, and accessibility/privacy protocols, then bind the reviewed contract and every artifact at a clean tracked `HEAD` before collection |

## Linux desktop decision and integration gates

| Gate | Current status and evidence | Missing proof before exit |
| --- | --- | --- |
| Shared logical client boundary | `partial/synthetic`: bounded Rust `ClientCoreApi`, strict v1/v2/v3 standard-I/O host, frozen fixtures, and hostile parser/process tests | Versioned product API/projection/ABI manifests, ownership/async/error contract, stable schemas/vectors, fuzz/sanitizer review, and migration policy |
| Common candidate vertical slice | `partial/synthetic`: the frozen [candidate-neutral scope contract](../clients/linux-desktop-candidate-contract/contract.v1.json) has ten passing validator regressions but zero implementations; GTK/PyGObject and C++/Qt Quick cover only a small fixed subset and neither is a serious candidate | The complete ADR-0013 slice in at least three materially different serious candidates plus GTK4/gtk-rs control, or reproducible hard-gate failures for omissions |
| Candidate measurement readiness | `environment-blocked` in this managed workspace snapshot: the read-only [preflight](LINUX_DESKTOP_READINESS_PREFLIGHT.md) reports `ready=false` and zero ready serious candidates; structural validation passes, but the example is intentionally not collection-ready and the mounted `.git` placeholder supplies no externally verifiable tracked `HEAD` | Reviewed collection-ready predeclaration bound to a normal clean tracked `HEAD`, complete candidate artifacts, immutable raw contract, pinned environments, and full Cartesian trial plan |
| Native secure storage and encrypted local state | `open`: bounded canonical snapshots stage structured state in SQLCipher with external-anchor finalization and preserve exact legacy snapshot decoding. The current model atomically retains authenticated histories, pending/retired recovery claims, exact encrypted exports/imports, digest-only catalogs, per-object nonce ownership, crypto-erasure replacement, and tombstones across restart. The exact Rust 1.91 SQLCipher/Secret Service, structured-DM, registered recovery, restart, and owned-deletion commands passed locally in Ubuntu 22.04/24.04, Debian 12, and Fedora 44 official container userlands sharing one kernel. The workflow retains redacted automated compatibility issues, but current-revision hosted execution is blocked before steps by an external Actions account state | Add locked/unavailable, same-UID, disk-full/full kill-point, backup/restore, physical-media purge, different-kernel, and physical-device tests; keep unlock/local-durable/send closed pending review |
| Files, links, notifications, and OAuth | `open` | Descriptor/grant-based chooser path, bounded hostile deep links, private notifications, RFC 8252/PKCE callback tests, portal behavior, and unsupported states |
| Wayland capture, audio, media surface, and SFU E2EE | `open` | Native Wayland/portal/PipeWire permission/cancel/revoke/device tests, bounded synthetic preview, encoded-frame E2EE through the selected SFU path, codec containment, and separately labeled X11 result |
| Accessibility and localization | `environment-blocked`: the actual preflight reports display and accessibility unavailable; only headless GTK/offscreen Qt semantics tests exist | Displayed keyboard, Orca/AT-SPI, hostile same-UID enumeration, scaling, contrast, reduced-motion, magnification, IME, long-string, RTL, and disabled-user task evidence |
| Linux packaging and updates | `owner-decision` plus `open`: for the secure/reference-client path, the conclusion-neutral [license/source inventory](../licensing/linux-desktop/inventory.v1.json) records `distribution_authorized=false`, the preflight reports incomplete packaging prerequisites, and only a disposable FHS-shaped staging fixture exists. Separate private Debian/RPM/Arch/portable fixtures for the plaintext loopback prototype do not count toward this gate | Coherent license/release authority; reproducible Debian and declared Arch reference-client artifacts; install/upgrade/rollback/remove/purge; hardening, signing/freshness/revocation, SBOM, provenance, advisory, and clean-machine evidence |
| Framework selection | `open` | Complete hard gates and predeclared measurements, then accept a follow-up ADR naming the winner, pinned boundary/process model, budgets, migration, limitations, and rejected alternatives |

## Communication and integration feasibility gates

| Gate | Current status and evidence | Missing proof before exit |
| --- | --- | --- |
| Carrier envelope and direct/fallback paths | `partial/synthetic`: canonical padded envelopes, sealed-only carrier IPC types, durable intent and file handoff, and exact wrapped DM outbox restart evidence exist. The opt-in private QUIC path exchanged opaque submissions on two disposable guests with exact certificate pinning and source validation. | Register and vector the path and inner frames, integrate native endpoint dispatch and application, complete the review, and verify anti-amplification, two-path failover, restart and duplicate application, packet capture, and malicious-carrier behavior. Production sending stays closed. |
| WebRTC/SFU protected media | `open` | Selected signaling and encoded-frame protection, TURN/SFU integration, rekey/reconnect behavior, capture and metadata tests, and physical Linux evidence |
| Adapter capability, closed-platform policy, and imports | `present/documentary`: strict twelve-record capability inventory and import/provider policies; every runtime-support flag is false | Stable adapter/import schemas, SDK/fixtures, official API implementations where permitted, provenance/quarantine/purge tests, and reproducible policy review |
| Hosted media and extensions | `present/documentary`: provider-neutral YouTube/PeerTube and extension contracts exist | Stable manifest/API/WIT schemas, no-contact-before-consent and provider-policy fixtures, sandbox/runtime, bad-bot tests, and implemented disable/deletion lifecycle |

## Cooperative capacity gates

| Gate | Current status and evidence | Missing proof before exit |
| --- | --- | --- |
| Installation-wide physical accounting | `partial/synthetic`: checked local resource-ledger reservations and restart reconciliation | Native host scanner/enforcement, persistent coordinator, external rollback anchor, cross-role/device reconciliation, and dishonest-host stress evidence |
| Exact-class personal 1:1 storage | `partial/synthetic`: in-memory state machine accounts for vested, consumed, active, slashed, appeal, and deficit transitions | Durable multi-device/global one-use evidence lineage, actual placement/proof/retrieval, exact-class conformance, repair integration, rollback/partition tests, and false-accept analysis |
| Encrypted object durability | `open` | Packing/padding, erasure coding, diverse placement, leases, unpredictable audits, reconstruction, ciphertext-only repair, receiver-gated mailbox, cache/swarm, and correlated-exit tests |
| Participating bandwidth and relay pools | `partial/synthetic`: local offer/reservation/receipt state and deterministic scale model | Packet relay, return-routability and destination capabilities, observed path profiles, link/operator deduplication, enforcement, failover, abuse operations, and real-node marginal-capacity measurements |
| Useful-capacity claim | `open`: formulas and simulation method are specified; two narrow model baselines exist | Predeclared 1k/10k/100k churn/Sybil/failure-domain/reachability workloads and confidence-bounded per-lane/class supply, demand, overhead, liability, amplification, and SLO results |
| Contributor consent, pause, and drain | `partial/synthetic`: pure off-by-default controller plus a separate one-shot durable local CLI with explicit acknowledgements, resource caps, CAS transitions, bounded journal recovery, and emergency stop reserve | Resident daemon, native resource observation and hard enforcement, aggregate cross-role coordinator, local dashboard, external rollback anchor, real reservations/work cleanup, and measured atomic pause/drain deadlines |

## Federation and compute research gates

| Gate | Current status and evidence | Missing proof before research-track exit |
| --- | --- | --- |
| One mandatory-shielded fixed supply | `moratorium-gated`: accepted direction, specifications, and valueless conservation/recovery fixtures exist | Reviewed shielded suite/wallet, formal whole-state partition proof, globally one-use compensation, mature permissioned BFT integration, independent anchors, scoped disclosure, and adversarial restore/partition evidence |
| Private market and reservations | `moratorium-gated`: spot/reservation, escrow, tax, bond, physical-lock, treasury, and sealed-bid requirements are specified | Reviewed quote/bid encryption and DKG, clearing proof/statements, withholding/no-reroll refund, metadata analysis, physical-capacity integration, and market abuse simulations |
| Uniform private reclamation | `moratorium-gated`: only the separate position-visible valueless uniform-no-age oracle exists | Independently reviewed complete-live-set revocable-slot/MPC-equivalent construction, private discovery, forced atomic transition, candidate inclusion, unbiased selection, and anti-reroll proof; otherwise empty-pool work queues |
| Fixed-runner compute | `moratorium-gated`: manifest/verification requirements and a local non-executing work state machine exist | Independent runtime-policy authority, fixed parser/runner sandbox, provider ledger, two-phase/data-local scheduling, complete checkpoints, plaintext-recipient enforcement, application verifier profiles, hostile workload/device tests, and dimensional calibration |
| Live economic or anonymous workload capability | `moratorium-gated` | Prohibited in Phase 0. Only a later explicit ADR after the named independent reviews may lift a specific capability; the two moratoria remain independent |

## Promotion boundary and immediate critical path

The active native stage remains Linux desktop. No GrapheneOS, broader Android,
or Apple implementation or recurring build is authorized. The one-shot capped
later-platform boundary exception has not been used and is not required.

The shortest honest critical path is:

1. resolve owner-controlled license, public-release authority, candidate-set,
   supported-distro/environment, and measurement-threshold choices;
2. provide a normal clean tracked Git repository and pinned candidate
   dependencies/toolchains so collection-ready artifact binding is possible;
3. implement the complete identical Linux candidate slice or record each
   reproducible hard-gate elimination;
4. review and commit the collection-ready predeclaration before measuring;
5. run displayed accessibility, Wayland/portal/media, secure-storage,
   hostile-boundary, performance/coexistence, and clean-package lifecycle
   campaigns; and
6. accept the measured framework-selection ADR, then build the selected
   installable Linux reference client before considering GrapheneOS.

Until those steps pass, additional synthetic protocol revisions may improve a
narrow boundary but cannot be presented as framework selection, an installable
desktop client, or progress on a later platform.
