# Architecture decision records

ADRs record consequential choices that affect protocol compatibility, trust,
data handling, platform commitments, security gates, or difficult migrations.
They do not prove implementation or lift a moratorium unless the decision says
so explicitly and cites the completed evidence.

## Accepted records

| ADR | Decision | Scope |
| --- | --- | --- |
| [0001](0001-rust-core-and-staged-bootstrap.md) | Rust security core and staged bootstrap | Shared memory-safe core and small executable state-machine slices; client strategy remains open pending a spike |
| [0002](0002-uniform-random-credit-recycling.md) | Uniform-random fixed-supply M0 recycling oracle | Valueless coordinator-visible no-age policy fixture; not the target privacy market |
| [0003](0003-privacy-first-cryptographic-capacity-market.md) | Privacy-first cryptographic capacity market | Future one common mandatory-shielded fixed supply; live activation remains under moratorium |
| [0004](0004-platform-delivery-order.md) | Desktop-first platform delivery | Linux desktop, GrapheneOS/no-Google, broader Android, then Apple. See 0019 for early GrapheneOS work. |
| [0011](0011-native-protocol-event-and-federation-model.md) | Linux Secure Text v1 protocol model | Separate native identity/DM/recovery/deletion/repository/carrier planes; production remote sending and public release remain closed |
| [0012](0012-default-deny-authorization-and-recovery.md) | Linux Secure Text v1 authorization and recovery | Role-separated identity/recovery/device authority, pairwise contact verification, optional device-to-device recovery, and cooperative owned deletion |
| [0013](0013-linux-desktop-client-and-ffi-strategy.md) | Linux Secure Text v1 client selection | Accepted measured Tauri/Flutter/Slint/GTK comparison and `ClientCoreApiV1` boundary; framework winner and product promotion remain open |
| [0014](0014-cryptographic-suite-and-key-lifecycle.md) | Linux Secure Text v1 cryptographic profile | Vodozemac Olm DMs, OpenMLS groups, HPKE paths, role-local portable keys, content-key erasure, and fail-closed Linux custody behind review gates |
| [0015](0015-storage-engine-blob-and-deployment-topology.md) | Linux Secure Text v1 encrypted repository | SQLCipher/Secret Service single-writer generation-CAS contract; native persistence and production unlock/send evidence remain open |
| [0016](0016-schema-language-and-canonical-encoding.md) | Linux Secure Text v1 canonical wire profile | Strict bounded deterministic CBOR/CDDL, opaque native Olm/MLS bytes, registered padding classes, and versioned Rust wire seam |
| [0017](0017-private-testing-and-deferred-public-licensing.md) | Private testing and deferred public licensing | Explicit individual/artifact permissions for personal evaluation; existing rights preserved; public licensing, commercial exceptions and release remain separate decisions |
| [0018](0018-private-alpha-milestones-and-test-scope.md) | Private-alpha milestones and test scope | Accounts/encrypted text DMs in disposable guests first; backup/restore and admission before humans; media/storage progression and UI priorities; existing security/release gates retained |
| [0019](0019-early-grapheneos-trial.md) | Early GrapheneOS trial | Develop phone messaging alongside networking once private Linux text works. Keep platform promotion gates. |

## Proposed records

These records make requirements and alternatives reviewable; they are not
accepted choices or implementation evidence.

| ADR | Proposal | Acceptance boundary |
| --- | --- | --- |
| [0005](0005-storage-reciprocity-and-slash-state-machine.md) | Exact-class personal storage reciprocity and bounded slash/appeal/deficit transitions | Real storage, global one-use evidence, durable coordination, schemas/vectors, adversarial tests, and independent review |
| [0006](0006-provider-maturity-holdback-and-repair-flapping.md) | Provider probation, maturity, exposure-linked holdback, and flapping hysteresis | Measured class thresholds, real retrieval/repair evidence, Sybil/correlation tests, durable lifecycle state, and review |
| [0007](0007-storage-challenge-randomness-monotonic-time-and-auditor-conflicts.md) | Commitment-before-randomness audits, conservative time, and conflict-filtered decisions | Reviewed randomness/time/quorum design, retrieval experiments, schemas/vectors, crash tests, and review |
| [0008](0008-bounded-control-plane-and-compaction.md) | Hierarchical fixed-cost quotas and externally anchored offline epoch compaction | Complete horizon/non-reuse schemas, cross-component property/crash/scale tests, anchor design, and review |
| [0009](0009-installation-resource-accounting-and-reconciliation.md) | One installation resource root with durable child delegation and host reconciliation | Linux observation/enforcement daemon, overlapping stress/recovery/compaction evidence, schemas/vectors, and review |
| [0010](0010-i2p-pattern-relay-selection.md) | I2P-inspired local lane pools, qualified random selection, bounded exploration, and short leases | Selector schemas/algorithms, packet relay, malicious-network/Sybil tests, measured capacity/privacy, and review |

## Required format

A new record should include:

- title, status, date, owners/decision authority when governance defines them;
- context and exact problem;
- decision and normative scope;
- considered alternatives and why they were rejected or deferred;
- security, privacy, compatibility, migration, operations, and platform
  consequences;
- implementation and verification evidence required before promotion;
- relationship to each active moratorium; and
- superseded/superseding ADR links.

Use `proposed`, `accepted`, `superseded`, or `rejected` consistently. An accepted
design can remain entirely unimplemented. A superseding ADR must identify which
statements and migrations change; do not silently rewrite historical rationale.

## Open decision backlog

Every proposed record above remains unresolved until accepted after its named
evidence gates. Accepted ADRs 0011-0016 freeze a foundation while retaining
their explicit implementation, interoperability, independent-review, and
promotion gates. Additional ADRs still needed include:

- the measured Linux desktop framework/process-boundary winner after ADR
  0013's common spike;
- private room-authority and federation, Matrix/ActivityPub bridge, public
  publishing, and server-mailbox profiles beyond the accepted secure DM slice;
- exact implementation/provider manifests and independent interoperability for
  the accepted v1 cryptographic and canonical-wire profiles, plus media,
  hardware/FIPS, and post-quantum profiles;
- server, compact/scale-out database, object backend, migration, backup, and
  lifecycle decisions beyond ADR 0015's local endpoint repository;
- numeric class/holdback/audit/compaction/relay policies and the final
  mechanisms needed to accept ADRs 0005 through 0010;
- target wallet/shielded proof, validator/BFT/anchor, service verification,
  private market, and scoped disclosure;
- each workload class proposed to move beyond synthetic fixed-runner tests; and
- final public license, governance, contribution attestation, trademark, security
  response, and release policy. ADR 0017 resolves only the interim private-testing
  stage, with no automatic future public license or commercial grant.

ADR 0018 adds a required encrypted backup/restore workflow before human reliance;
its exact offline format, authority, rollback/deletion semantics and departure
from ADR 0012's device-to-device-only scope need a reviewed successor decision
before any new recovery mechanism is enabled.

Descriptive prose may narrow a safe requirement while research proceeds, but it
does not close this backlog or become an irreversible implementation choice.
