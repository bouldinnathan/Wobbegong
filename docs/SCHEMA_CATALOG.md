# Machine-readable schema catalog

This catalog tracks every machine-readable artifact explicitly required by
section 19 of [`MASTER_BUILD_PROMPT.md`](../MASTER_BUILD_PROMPT.md). It records
evidence, not intent: a prose design is not a schema, and a Rust struct is not
a stable language-independent contract.

[`registry.v1.json`](../schemas/registry.v1.json) is the checked
machine-readable projection of these 107 names and statuses. It is a
documentation inventory marked non-normative for the protocol, so the registry
itself is not a 108th required schema and does not turn an absent row into a
published contract. The master plan defines the required names; repository
artifacts provide the evidence; the checker requires the two projections to
agree.

For each Rust-only row, the registry names its implementation path, symbols,
and an external-crate compile probe. The offline documentation checker masks
comments and literals, compares the positive inventory, uses a conservative
lexical scan to flag obvious required-name declarations on `absent` rows for
review, and rejects unregistered files in `schemas/`. That scan does not expand
macros, evaluate `cfg`, or determine crate-root visibility. The full Rust
workspace test is the compiler-backed authority for registered external
visibility; free-form prose remains reviewable context rather than a generated
assertion.

## Status definitions and totals

- **Published schema:** a versioned, repository-visible machine-readable
  contract exists independently of an implementation language.
- **Rust-only unstable:** an exact required name has registered source evidence
  plus a passing external-crate public-type probe, or the generic protocol family
  has equivalent compiler-backed concrete Rust models, but no independent schema
  is published. Layout, field visibility, generic parameters, private fields,
  and ad hoc canonical encoders remain implementation details.
- **Absent:** no published schema or compiler-backed exact-public-type evidence
  is registered. The evidence column may identify design prose, a related
  differently named model, or a lexical review candidate; none changes the
  status without the required evidence and status update.

Section 19 requires 101 explicitly named capacity/custody/accounting/compute/
federation schemas. It also requires OpenAPI, event, WIT, extension-manifest,
and protocol schema families, plus machine-readable capabilities for the
twelve-integration matrix. This catalog therefore has **107 entries**:

| Scope | Published schema | Rust-only unstable | Absent | Total |
| --- | ---: | ---: | ---: | ---: |
| Interface and integration artifacts | 1 | 1 | 4 | 6 |
| 101 explicitly named schemas | 0 | 8 | 93 | 101 |
| **Total** | **1** | **9** | **97** | **107** |

The only currently published documentation schema is
[`integration-capabilities.v1.yaml`](../schemas/integration-capabilities.v1.yaml).
It is a design/status inventory and is not a Wobbegong wire protocol. No named
capacity, storage, recovery, accounting, compute, wallet, market, or federation
schema has been published.

Evidence abbreviations used below:

- **CC:** `COOPERATIVE_CAPACITY_DESIGN.md`;
- **KD:** `KEY_DATA_SEPARATION_AND_RECIPROCITY.md`;
- **TM:** `TRANSPORT_AND_IMPORT_MATRIX.md`;
- **FC:** `docs/FEDERATION_CLEARING.md`;
- **CP:** `docs/COMPUTE.md`; and
- **EXT:** `docs/EXTENSIONS.md`.

## Protocol, API, and extension artifacts

| Required artifact | Current evidence | Status |
| --- | --- | --- |
| Integration capability records | Versioned YAML with field semantics and exactly twelve design-only integration records at `schemas/integration-capabilities.v1.yaml` | **Published schema** |
| OpenAPI | EXT requires future OpenAPI 3.1; no OpenAPI document exists | **Absent** |
| Event contract | `docs/PROTOCOL.md` and EXT describe events and require a future AsyncAPI/equivalent contract; no event schema exists | **Absent** |
| WIT interfaces | `docs/TRANSPORTS.md` and EXT describe future component boundaries; no `.wit` file exists | **Absent** |
| Extension manifest | EXT specifies required fields and a future `org.wobbegong.extension/v1` identifier; no machine-readable manifest schema exists | **Absent** |
| Protocol schema | `crates/protocol/src/lib.rs` has Rust-only `CiphertextFrame`, `OpaqueEnvelope`, admission, replay, and capability types plus one canonical admission-byte function; no independent wire schema exists | **Rust-only unstable** |

## Physical capacity, storage, mailbox, swarm, and relay

| Required schema | Current evidence outside the master requirement | Status |
| --- | --- | --- |
| `ContributionOffer` | Design prose in CC | **Absent** |
| `InstallationResourceLedger` | Exact public Rust type in `crates/resource-ledger/src/ledger.rs`; design prose in CC/KD/CP | **Rust-only unstable** |
| `InstallationResourceReservation` | Design prose in CC/KD | **Absent** |
| `ProviderCapacityLedger` | Design prose in CC/KD/TM | **Absent** |
| `ProviderCapacityReservation` | Design prose in CC/KD | **Absent** |
| `StorageServiceClass` | Design prose in CC/KD | **Absent** |
| `ProviderProbationRecord` | Design prose in CC/KD | **Absent** |
| `StorageLease` | Design prose in CC/KD | **Absent** |
| `PlacementManifest` | Design prose in CC | **Absent** |
| `RepairCapability` | Design prose in CC | **Absent** |
| `MailboxCapability` | Design prose in CC | **Absent** |
| `MailboxRequestEndpoint` | Design prose in CC/KD/TM | **Absent** |
| `MailboxRequestEnvelope` | Design prose in CC/KD/TM | **Absent** |
| `MailboxDeliveryCapability` | Design prose in CC/KD/TM | **Absent** |
| `ProviderRecord` | Design prose in CC | **Absent** |
| `CacheCapability` | Design prose in CC | **Absent** |
| `SwarmOffer` | Design prose in CC/KD/TM | **Absent** |
| `RelayOffer` | Exact public Rust type in `crates/relay-pool/src/lib.rs`; design prose in CC/KD/TM | **Rust-only unstable** |
| `RelayPoolPolicy` | No exact artifact or prose outside the master requirement; relay policy exists only through differently named Rust configuration/types | **Absent** |
| `TunnelLease` | Design prose in CC/KD/TM | **Absent** |
| `RelayReservation` | Exact public Rust type in `crates/relay-pool/src/lib.rs`; design prose in CC/TM | **Rust-only unstable** |
| `PathHealth` | Design prose in CC/KD/TM | **Absent** |
| `ResourcePolicy` | Design prose in CC/KD | **Absent** |
| `DurabilityPressureState` | Design prose in CC/KD | **Absent** |
| `ControlPlaneQuotaPolicy` | Design prose in CC/KD | **Absent** |
| `RelayAssignment` | Design prose in CC/KD | **Absent** |

## Recovery and custody

| Required schema | Current evidence outside the master requirement | Status |
| --- | --- | --- |
| `CustodyPolicy` | Design prose in CC/KD and `docs/KEY_DATA_SEPARATION_AND_RECIPROCITY.md` | **Absent** |
| `SeparationManifest` | Design prose in CC/KD and the maintained separation document | **Absent** |
| `ServiceRoleProjection` | Design prose in CC/KD | **Absent** |
| `RecoveryAuthorizationPolicy` | Design prose in CC/KD and the maintained separation document | **Absent** |
| `RecoveryBootstrapBundle` | Design prose in CC/KD and the maintained separation document | **Absent** |
| `RecoveryStateCheckpoint` | Design prose in CC/KD | **Absent** |
| `RecoveryStateTransition` | Design prose in CC/KD | **Absent** |
| `GuardianResponse` | Design prose in CC/KD | **Absent** |

## Accounting, evidence, matching, and domain-local tickets

| Required schema | Current evidence outside the master requirement | Status |
| --- | --- | --- |
| `StorageEvidence` | Exact public Rust type in `crates/storage-match/src/lib.rs`; design prose in CC/KD/TM | **Rust-only unstable** |
| `ChallengeEpoch` | Design prose in CC/KD | **Absent** |
| `AuditChallengeTranscript` | Design prose in CC/KD | **Absent** |
| `StorageMatchAccount` | Exact public Rust type in `crates/storage-match/src/lib.rs`; design prose across CC/KD and maintained architecture/threat/federation documents | **Rust-only unstable** |
| `StorageMatchReservation` | Exact public Rust type in `crates/storage-match/src/lib.rs`; design prose in CC/KD/TM | **Rust-only unstable** |
| `StorageSlashRecord` | Exact public Rust type in `crates/storage-match/src/lib.rs`; design prose in CC/KD/TM | **Rust-only unstable** |
| `StorageSlashAppeal` | Design prose in CC/KD/TM; related differently named Rust appeal decisions are not this schema | **Absent** |
| `StorageDeficitNotice` | Design prose in CC/KD/TM | **Absent** |
| `CapacityBudget` | Design prose in CC/KD and the maintained separation document | **Absent** |
| `FundingAllocationRecord` | Design prose in CC/KD | **Absent** |
| `FundingAllocationCapability` | Design prose in CC/KD | **Absent** |
| `EvidenceUseCommitment` | Design prose in CC/KD | **Absent** |
| `IssuancePermit` | Design prose in CC/KD | **Absent** |
| `CapacityTicket` | Design prose in CC/KD | **Absent** |
| `SpendWitnessAuthorization` | Design prose in CC/KD | **Absent** |
| `SpendRecord` | Design prose in CC/KD | **Absent** |
| `AccountingCheckpoint` | Design prose in CC/KD | **Absent** |
| `SpentCheckpoint` | Design prose in CC/KD | **Absent** |
| `AccountingEpochTransition` | Design prose in CC/KD | **Absent** |

## Compute

| Required schema | Current evidence outside the master requirement | Status |
| --- | --- | --- |
| `ProviderComputeLedger` | Design prose in CC/KD/CP; no exact public Rust type | **Absent** |
| `ProviderComputeReservation` | Design prose in CC/KD/CP; no exact public Rust type | **Absent** |
| `ComputeRuntimePolicy` | Design prose in CC/KD/CP | **Absent** |
| `ComputeVerificationPolicy` | Design prose in CC/KD/CP; related Rust `VerificationPolicy` is differently named and not a schema | **Absent** |
| `WorkUnitManifest` | Exact public generic Rust type in `crates/work-verification/src/lib.rs`; design prose in CC/KD/CP | **Rust-only unstable** |
| `ComputeOffer` | Design prose in CC/KD/CP | **Absent** |
| `ComputeAssignment` | Design prose in CC/KD/CP | **Absent** |
| `ComputeEvidence` | Design prose in CC/KD/CP; related Rust `WorkEvidence` is differently named and not a schema | **Absent** |
| `ValidationRecord` | Design prose in CC/KD/CP; related Rust validation/outcome types are not this schema | **Absent** |

## Target mandatory-shielded capacity federation

These are target schemas under the active crypto-economic moratorium. Legacy
bearer-note, mint, recycling, or clearing Rust structs are not substitutes for
the required common-token, mandatory-shielded contracts.

| Required schema | Current evidence outside the master requirement | Status |
| --- | --- | --- |
| `CapacityFederationPolicy` | Design prose in CC/KD/FC | **Absent** |
| `FederationTokenGenesis` | Design prose in CC/FC | **Absent** |
| `ShieldedNoteCommitment` | Design prose in CC/FC | **Absent** |
| `FederationNullifier` | Design prose in CC/FC; legacy Rust `Nullifier` types do not implement the target schema | **Absent** |
| `FederationSupplyPartition` | Design prose in CC/FC | **Absent** |
| `ServiceReceipt` | Design prose in CC/KD/FC; legacy receipt adapter structs are not this target schema | **Absent** |
| `ServiceTaxSplit` | Design prose in CC/FC | **Absent** |
| `ValidatorEpochCompensation` | Design prose in CC/FC | **Absent** |
| `ServiceVerificationPolicy` | Design prose in CC/FC | **Absent** |
| `PrivateMarketOrder` | Design prose in CC/FC | **Absent** |
| `EncryptedProviderBid` | Design prose in CC/FC | **Absent** |
| `MarketClearingProof` | Design prose in CC/FC | **Absent** |
| `FederationMemberRegistration` | Design prose in CC/KD/FC | **Absent** |
| `FederationMemberStatusTransition` | Design prose in CC/KD/FC | **Absent** |
| `AssignmentBeneficiaryAuthorization` | Design prose in CC/KD/FC | **Absent** |
| `FederationWalletState` | Design prose in CC/KD/FC | **Absent** |
| `FederationWalletBackup` | Design prose in CC/KD/FC | **Absent** |
| `FederationSpendRequest` | Design prose in CC/KD/FC | **Absent** |
| `FederationSpendAuthorization` | Design prose in CC/KD/FC | **Absent** |
| `FederationJobEscrow` | Design prose in CC/KD/FC | **Absent** |
| `JobAllocation` | Design prose in CC/KD/FC | **Absent** |
| `JobSettlement` | Design prose in CC/KD/FC; legacy Rust request/receipt types are not this target schema | **Absent** |
| `CommunityCapacityTreasury` | Design prose in CC/KD/FC | **Absent** |
| `CapacityReservationFundingEscrow` | Design prose in CC/KD/FC | **Absent** |
| `CapacityReservationContract` | Design prose in CC/KD/FC | **Absent** |
| `ProviderCapacityCommitmentLock` | Design prose in CC/KD/FC | **Absent** |
| `ProviderReservationBond` | Design prose in CC/KD/FC | **Absent** |
| `ValidatorBond` | Design prose in CC/FC | **Absent** |
| `FederationCheckpointAnchorPolicy` | Design prose in CC/KD/FC | **Absent** |
| `FederationClearingCheckpoint` | Design prose in CC/KD/FC | **Absent** |
| `FederationClearingEpochTransition` | Design prose in CC/KD/FC | **Absent** |

## Retained legacy M0 model-oracle names

Section 19 permits these names only as valueless M0 model-oracle fixtures until
they are replaced or separately approved. The recycling crate has related,
differently named Rust models, but none is an exact required type or published
schema. They must not be presented as the mandatory-shielded federation.

| Required legacy schema | Current evidence outside the master requirement | Status |
| --- | --- | --- |
| `FederationClassGenesis` | Related Rust `ClassGenesis` in `crates/federation-recycling`; exact required artifact absent | **Absent** |
| `RecyclingPool` | Pool units exist inside related recycling state/snapshots; exact required artifact absent | **Absent** |
| `TrackableCreditSlot` | Related position/candidate Rust models exist; exact required artifact absent | **Absent** |
| `VerifiedRewardClaim` | Related `ContributionReward` and `RewardReceipt` Rust models exist; exact required artifact absent | **Absent** |
| `ReclamationCandidateRoot` | Related candidate-set/state-root fields exist; exact required artifact absent | **Absent** |
| `ReclamationRandomnessCommitment` | Related `RandomnessBinding`/`PublicRandomness` Rust models exist; exact required artifact absent | **Absent** |
| `ReclamationTranscript` | Related canonical command and reward-receipt data exists; exact required artifact absent | **Absent** |
| `QueuedReward` | The first target profile specifies queueing when its pool is empty, but no exact schema or durable queue model exists | **Absent** |

## Experimental evidence outside the schema inventory

Two quarantined evidence areas intentionally sit outside
[`schemas/registry.v1.json`](../schemas/registry.v1.json). Their presence has no
effect on any of the 107 rows or the `1 / 9 / 97` totals above.

The [experimental M0 JSON projection bundle](../experimental-schemas/m0-json-projections/)
contains Draft 2020-12 projection shapes for the six current public models
below. They model selected JSON values only: they are non-wire, non-canonical,
unstable, not generator inputs, and do not satisfy their Section-19 product-
schema requirements. The repository currently checks their JSON syntax and
quarantine metadata, not full Draft 2020-12 conformance.

| Projection artifact | Current evidence level | Schema status effect |
| --- | --- | --- |
| [`RelayOffer`](../experimental-schemas/m0-json-projections/relay-offer.experimental.schema.json) | Experimental M0 JSON shape mapped to the public Rust model | None; `rust_only_unstable` remains unchanged |
| [`RelayReservation`](../experimental-schemas/m0-json-projections/relay-reservation.experimental.schema.json) | Experimental M0 JSON shape mapped to the public Rust model | None; `rust_only_unstable` remains unchanged |
| [`StorageEvidence`](../experimental-schemas/m0-json-projections/storage-evidence.experimental.schema.json) | Experimental M0 JSON shape mapped to the public Rust model | None; `rust_only_unstable` remains unchanged |
| [`StorageMatchReservation`](../experimental-schemas/m0-json-projections/storage-match-reservation.experimental.schema.json) | Experimental M0 JSON shape mapped to the public Rust model | None; `rust_only_unstable` remains unchanged |
| [`StorageSlashRecord`](../experimental-schemas/m0-json-projections/storage-slash-record.experimental.schema.json) | Experimental M0 JSON shape mapped to the public Rust model | None; `rust_only_unstable` remains unchanged |
| [`WorkUnitManifest`](../experimental-schemas/m0-json-projections/work-unit-manifest.experimental.schema.json) | Experimental M0 JSON shape mapped to the public Rust model | None; `rust_only_unstable` remains unchanged |

The separate [test-vector registry](../test-vectors/registry.v1.json) currently
contains one immutable, synthetic, valueless legacy-M0 set for the
`RecyclingCommand` codec. Its four positive cases and five materialized
negative cases are checked against the public Rust codec and an independently
written Python reference model. It is `codec-only`, non-normative, cannot be
promoted, is not the mandatory-shielded federation, and has **no schema status
effect**. Both independent moratoria remain active.

## Audited next-schema blockers

A source-to-requirement audit found a few useful M0 semantic projections, but
not enough authority to invent the required target contracts. These rows stay
`absent` until the named choices are resolved:

| Required target | Reusable current evidence | Blocking decision or missing model |
| --- | --- | --- |
| `ComputeAssignment` | Public assignment transition inputs in `crates/work-verification` | The retained record is private, and the target checkpoint/result, complete physical resource vector, runtime-policy binding, privacy label, and exact decrypting-recipient set are missing. |
| `ComputeEvidence` | Public `WorkEvidence` plus authenticated submission transition | The required complete checkpoint/result schema, recipient/runtime-policy binding, and authenticated proof-byte contract are missing. |
| `ValidationRecord` | Public validation decision transition and quorum state | There is no complete public record carrying manifest/assignment/evidence binding, conflict metadata, or false-accept policy provenance. |
| `ComputeVerificationPolicy` | Public quorum/comparator `VerificationPolicy` subset | Policy authority/generation, runner/parser activation and revocation, role conflicts, plaintext recipients, and an explicit false-accept target remain unspecified. |
| `InstallationResourceReservation` | Public request and retained reservation models in `crates/resource-ledger` | The contract must choose request, record, or envelope semantics; settle visibility of owner/idempotency data; and define versions and unknown fields without exposing the private local snapshot as a network format. |

Several similarly named values must not be promoted as substitutes:

- `ProviderCapacityAuthorization` lacks the physical CPU/GPU/RAM/VRAM/scratch/
  network/power/process vector and durable provider-compute-ledger semantics
  required by `ProviderComputeReservation`.
- Relay `QualificationPolicy` lacks the tiering, randomization, exploration,
  diversity, decay, lane, and destination policy required by `RelayPoolPolicy`.
- `StorageAppealResolution` is a terminal decision, not a
  `StorageSlashAppeal` submission/evidence/repair/grace contract.
- `RandomnessBinding` is a preimage model, not an implemented
  `ReclamationRandomnessCommitment`; no candidate-root algorithm exists for
  `ReclamationCandidateRoot`.
- No durable reward queue exists for `QueuedReward`.

The remaining absent storage, mailbox, swarm, tunnel, custody, recovery,
accounting, compute, and mandatory-shielded federation rows have no faithful
current public model. Copying a nearby Rust type would select unresolved
semantics and falsely claim progress.

## Publication requirements

A missing schema is not completed by copying Rust field names into YAML. Each
future schema needs all of the following before its status changes:

1. **Identity and versioning.** Publish a stable schema ID, version, ownership,
   status (`experimental`, `stable`, or `legacy-fixture`), dependency versions,
   and a compatibility/deprecation window. State whether unknown fields and
   unknown enum values reject, preserve, ignore, or negotiate. A breaking
   semantic change receives a new major/schema version.
2. **Semantic contract.** Define field meaning, units, bounds, optional/default
   behavior, scope, visibility, observer set, secret/plaintext classification,
   authority, lifecycle, replay/idempotency rules, and cross-field invariants.
   Generated Rust/Swift/Kotlin/TypeScript types are consumers, not the source of
   truth.
3. **Canonicalization.** Specify exact bytes for every signed, hashed,
   nullified, committed, deduplicated, or consensus-ordered value: integer
   width/endian, map/list ordering, duplicate-key rejection, string/Unicode
   rules, optional/default encoding, domain-separation label, size ceilings,
   and forbidden ambiguous forms. Canonical decode/re-encode must be
   deterministic across implementations.
4. **Compatibility.** Define negotiation, downgrade rejection, old/new reader
   behavior, storage migration, recovery/checkpoint compatibility, and how an
   unsupported version fails without silently weakening privacy, accounting,
   or authorization.
5. **Test vectors.** Publish positive vectors with source values, canonical
   bytes, digests/signature inputs, and expected decoded semantics; negative
   vectors for truncation, mutation, duplicate/unknown fields, overflows,
   noncanonical encodings, version confusion, cross-domain replay, and boundary
   sizes; and compatibility vectors spanning every supported version pair.
   Cryptographic or consensus-critical schemas require at least two independent
   implementations and reviewed cross-implementation vectors before promotion.
6. **Traceability.** Link the schema to its threat-model assumptions, ADR,
   protocol section, implementation types, conformance tests, and release gate.
   The link must make target and retained-legacy schemas impossible to confuse.

The proposed schema-language and canonical-byte selection process is recorded
in [ADR 0016](adrs/0016-schema-language-and-canonical-encoding.md). It does not
promote any current row or select a stable encoding before its spikes, vectors,
independent implementations, and reviews pass.

Publishing schemas, generating code, or making every row in this catalog green
does **not** complete the protocol. Completion still requires reviewed
cryptography, authorization, durable state, networking, consensus/finality,
storage and compute isolation, native clients, migrations, adversarial and
interoperability tests, independent review, and the applicable release gates.
Schema work does not lift the crypto-economic or workload-safety moratorium.
