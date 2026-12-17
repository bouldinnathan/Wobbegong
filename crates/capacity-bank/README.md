# Capacity bank adapters

`wobbegong-capacity-bank` is the narrow trusted adapter between independently
typed state machines. It performs no network calls and owns no mutable economic
or physical-capacity state. Its receipt boundary does own a bounded local
producer-source claim journal so one recovered service cannot authorize two
economic projections.

Personal one-for-one storage matching deliberately remains outside this
adapter and cannot mint federation value. Its current state machine retains
per-account one-use assignment and object/lease commitments and requires
canonical proof hooks for contribution, reservation admission, nonzero
settlement, cancellation, time, slash, and appeal. It is still in-memory;
cross-account evidence-use, Sybil/operator quotas, and durable reconstruction
remain integrating-coordinator gates.

- Clearing-to-economics conversion accepts only `AnchorFinal` authorizations
  whose bounded quorum/checkpoint/anchor evidence verifies over the complete
  canonical authorization record,
  copies every 256-bit authorization/nullifier identity without truncation,
  preserves the clearing-derived aggregate units and homogeneous resource and
  backing horizon, and requires an injected verifier for the exact holder
  `output_commitment`. Clearing's consensus-derived `accepted_at` is copied
  from the final record and is intentionally absent from the holder's
  pre-clearing purpose object. A second mandatory verifier authenticates fresh
  current time and authority epoch against the complete record and exact
  purpose; import is end-exclusive at both the work/window end and source
  horizon, and economics durably fences both coordinates.
- Root-ledger projection accepts only an active, reconciled installation
  reservation plus a stateful injected verifier. The concrete store-backed
  verifier pins one installation namespace and durably changes the root record
  to `Delegated`; ordinary release, cross-role reuse, and changed-target replay
  then fail closed across process restarts. Its reviewed policy must
  recheck the complete record at its observed live generation, validate a
  bounded authenticated conversion from the root monotonic clock to Unix
  milliseconds, and authenticate every downstream role/target field. Work
  projections bind the complete immutable manifest, funding, parties, and
  admission time. Relay projections bind the complete immutable offer plus the
  exact anchor-final consumer-allocation commitment, end-exclusive terminal
  horizon, lane, privacy requirement, and both coordinates of admission time:
  Unix milliseconds and the relay time-authority epoch. Applying the projection
  requires a separately verified `AuthenticatedRelayTime` with that exact
  point; a mismatched epoch cannot be substituted at the adapter boundary. The
  adapter retains the exact window, resource vector, and generations while deriving
  collision-free target IDs from the pinned 48-bit installation namespace, a
  16-bit use-domain, and the complete 64-bit reservation ID.
  Bandwidth reservations are relay-only until a composite root-key projection
  journal can enforce one-use consumption across multiple downstream roles.
  The root ledger bounds restart batches and all retained records before
  cloning state, and freezes mutation before its append-only journal can exceed
  its hard byte quota. Terminal replay records cannot be silently evicted;
  production compaction requires an externally anchored epoch rollover.
- Relay delivery settlement requires bounded independent proof over the exact
  reservation, funded-allocation commitment, measured interval, bytes, and
  consensus-pinned settlement time. Its retained receipt is provisional and
  not directly mintable; its stable canonical encoding is an input to the
  separate typed receipt adapter described below.
  Relay offer admission and every observer measurement likewise require a
  bounded proof over their complete canonical records; production verification
  must authenticate operator/observer signatures and authoritative physical
  link and failure-domain assignments. Exact declared-link ID deduplication is
  not by itself proof of physical independence.
  Reservation admission has a separate mandatory verifier: it must resolve the
  exact consumer commitment to anchor-final typed bandwidth and the exact
  delegated installation root, and fail closed on unavailable or indeterminate
  durable state. Caller-populated finality enums are not proof.
  Offer renewal must advance the signed generation only after prior expiry,
  preserve operator/link/failure-domain identity, and clear all measurements so
  the new generation requalifies. Retained exact retries return their original
  result without rerunning a rotated proof hook; changed retries conflict.
  Offer and reservation/replay records are capped and never silently evicted.
  `RelayPoolStore` exclusively owns the state machine, syncs bounded complete
  successor snapshots, and rebuilds offers, measurements, reservations,
  outcomes, indexes, replay sets, capacity paths, and time fences before it
  reopens. An externally anchored tombstone-preserving rollover remains a
  production gate.
- Work/Relay receipt projection accepts only a complete recovered
  `EarnedWorkReceipt` or `RelaySettlementReceipt`, never raw outcome fields. A
  Work source envelope preserves its bounded issuance-time evidence instead of
  discarding it; Relay additionally requires an exact authoritative producer-
  store lookup because its provisional receipt intentionally carries no
  delivery proof. The v2 command binds the complete source, an explicit reviewed
  operator/resource/compatibility-to-economic-class/beneficiary mapping, and the
  exact legacy-M0 split. Exact-unit mappings reject positive overhead and earned
  units above verified source units; a nonidentity conversion needs separately
  authenticated bounded typed-conversion evidence.
- A collision-resistant source nullifier is derived only from receipt kind plus
  the complete canonical producer receipt, while the economic authorization ID
  separately commits the full request. `DurableServiceReceiptVerifier` binds
  that source nullifier to one exact command in a bounded create-only/open-
  existing journal: exact replay succeeds and a changed purpose, permit,
  beneficiary, or split conflicts across restart. Missing producer state,
  wrapper genesis, or journal state fails closed rather than becoming implicit
  genesis. The wrapper genesis pins a nonzero policy/derivation-generation
  commitment as well as journal bounds. Every retained claim recovery reruns
  producer lookup, receipt/authorization proof verification, and mapping review;
  unavailable producer state leaves any pending claim retryable instead of
  tombstoning it. A locally valid clean-prefix rollback still requires comparison
  with the externally retained complete-state checkpoint; the local store cannot
  prove freshness by itself.
- `apply_service_receipt_projection` owns the caller-supplied outer federation
  store interaction. It preflights authentication and an isolated `Economy`
  successor, syncs the outer intent, claims the producer source, syncs the outer
  applied marker, and installs the clone last. Definite transition failures
  reject; ambiguous inner persistence leaves the outer intent pending.
  `replay_service_receipt_projections` exact-replays applied and pending commands
  into an isolated full reconstruction and installs it only after complete
  success. A transient producer/policy outage cannot tombstone a retained
  pending intent; only a durable competing source claim or pinned claim-store
  capacity failure is definite. Neither journal makes a provisional producer
  receipt externally final, and no output is spendable/mintable until the
  integrating coordinator's complete state receives quorum and independent
  anchor finality.
- No production Work/Relay recovered-store policy adapter is enabled during the
  active crypto-economic and workload-safety moratoria. A safe adapter is not
  merely a byte lookup: Work needs
  externally authenticated recovery-tip/freshness evidence, Relay must require
  verified rather than local-unanchored recovery, and the composed policy must
  pin its cryptographic derivations and mapping review. Supplying that adapter
  and activating receipt-to-economics value flow are explicit post-moratorium
  gates, not permissive defaults in this crate.
- Economics-to-mint conversion requires both an explicit upstream anchor-final
  gate and injected verification of the actual finality evidence. The mint
  permit ID must be the reviewed collision-resistant derivation of the
  canonical full-width economic source; callers cannot allocate alternate IDs.
  Its proof covers that ID, exact economic lineage,
  reason, units, terminal horizon, typed resource metadata, beneficiary,
  denomination vector, cohort, batch, response, roster, and finality
  commitments. A separate policy hook authenticates a liability-retirement
  horizon strictly beyond note expiry so clock, checkpoint, key-rotation, and
  replay margins cannot be caller-shortened. The authoritative `Economy` is a
  mandatory mutable input and permanently claims one exact projection per
  output plus the reverse mint-ID mapping. Exact retry is allowed, while a
  changed denomination, batch, beneficiary, roster, horizon, or proof
  commitment conflicts. `anchor_finality_evidence` proves the pre-existing
  economic output—not this later claim—so pre-claim safety additionally
  depends on mint signers issuing at most one share per deterministic ID and
  on safe quorum intersection.

The Work/Relay receipt command has a bounded versioned decoder and adversarial
tests for malformed fields, typed mapping confusion, source reuse across two
purposes, claim-store restart, changed policy generation, complete retained
reauthentication, and ambiguous inner persistence after a durable source claim.
Other adapter commands do not yet share a general composite decoder, and this
crate does not supply the full multi-subsystem economics reconstruction driver.
Marking an economics command locally applied does **not** make its result
externally final. External effects remain blocked until an integrating state
machine has durably rebuilt and applied the transition and the resulting full
state is covered by the next anchor-final checkpoint.
