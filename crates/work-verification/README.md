# Useful-work verification

> **Workload-safety moratorium active.** This crate may currently be used only
> for local synthetic and narrow reviewed fixed-runner fixtures. External
> anonymous job intake, requester-supplied or arbitrary code, private AI work,
> training, and fine-tuning remain disabled. Any economic reward is additionally
> blocked by the independent crypto-economic moratorium; lifting either gate
> does not lift the other.

`wobbegong-work-verification` is the deterministic admission and validation
state machine that models externally funded useful work. Idle capacity, offers,
heartbeats, benchmarks, self-created demand, and an unchecked provider claim do
not earn anything.

## Enforced boundaries

- A fresh assignment must bind one immutable manifest, anchor-final funding
  allocation, installation-committed physical reservation, provider,
  scheduler, beneficiary, and authenticated admission time. A mandatory
  stateful verifier authenticates the complete canonical assignment and
  durably consumes its exact funding and capacity sources before publication.
- Every fresh provider submission, individual verifier vote, and provisional
  permit requires one bounded `AuthenticatedWorkTime`. Its mandatory verifier
  authenticates the complete domain-separated role command together with both
  the Unix-millisecond time and authority epoch; a time attestation alone is
  insufficient.
- Global and per-assignment `(time, authority epoch)` watermarks are
  component-wise nondecreasing. Funding and physical-capacity ends are
  exclusive, so no fresh value transition is accepted at or beyond either
  terminal horizon.
- Funding IDs, physical reservations, manifests, verifier votes, and permit IDs
  are one-use within retained state. An exact retained retry returns its prior
  result without rerunning a verifier whose key or policy may have rotated;
  any changed retry conflicts.
- Only an identical, conflict-filtered verifier quorum can accept measured
  units. Accepting votes cannot exceed either provider evidence or the funded
  allocation.
- The bounded M0 profile requires `max_copies == 1`. Multi-copy manifests are
  rejected before source verification; enabling replicas later requires a
  retained per-manifest copy count plus cumulative funded/accepted issuance so
  no set of copies can exceed the manifest ceiling.

Authentication evidence is opaque and hard-bounded. This crate deliberately
supplies no permissive verifier and performs no signature, consensus, funding,
or physical-capacity lookup itself; production implementations of the injected
verifiers must perform those checks and fail closed on unavailable or
indeterminate durable state.

## Durability and production limits

`WorkCoordinator` remains the deterministic in-memory state machine. A future
production integration would have to own it through `WorkCoordinatorStore`, a
lifetime-locked, versioned, checksummed canonical command journal. Format-v2
frames protect the payload
length with its bitwise complement, and a short final tail is repairable only
when every byte is a valid prefix of the next frame header. `create` is the
only genesis path; `open` never falls back to empty state and replays every
runner, assignment, retained
attestation, vote, terminal outcome, permit, one-use set, and global
time/authority watermark before returning. Corrupt frames, unknown versions,
alternate JSON encodings, broken sequence/checksum links, and semantically
invalid replay fail closed. Only an incomplete final journal frame can be
truncated, after the complete prefix and protected partial header have
validated.

Assignment admission uses a permanent prepared-intent slot created with
genesis and required by every `open`; a missing slot is never interpreted as
“no intent.” Empty means no intent. Before the mandatory stateful verifier can
consume independently funded demand or installation capacity, the exact
assignment is written into that existing slot and synced, and exact assignment
journal space is preflighted. The slot is truncated and synced only after a
definite rejection or a synced journal commit. A complete current-v2 marker
found at the historical temporary pathname is copied into the permanent slot
and recovered as the same blocking intent. Genuine v1, partial, or disagreeing
final/temporary markers are unsupported, retained, and fail closed pending an
explicit offline migration. A crash or indeterminate verifier result therefore reopens
with all fresh mutation disabled until `resolve_prepared_assignment` replays
that exact intent. A lifetime-exclusive file lock prevents two stores from
admitting against one recovery root.

Recovery first replays every command and prepared intent with owned, deduplicated
identifiers capped at 256 MiB. Only a completely valid replay atomically
promotes its identifiers into the process-global static pool. Malformed or
semantically rejected state therefore drops its staging allocations without
charging shared capacity; reopening a valid store reuses existing allocations.

Each coordinator pins configurable limits below crate-wide hard ceilings for
reviewed runners, assignments, all funding/capacity/manifest/permit one-use
records, and deterministic logical bytes retained by control records and
authenticated-time proofs. Fresh growth is rejected before a verifier or
mutation; exact retained retries remain available at a limit. Integrations
should use `try_allow_runner` to surface allowlist quota failures. Records and
one-use identifiers are never silently evicted. Long-lived deployment requires
an offline, versioned epoch rollover whose compact checkpoint and replay
tombstones are externally authenticated before the old state is replaced;
that rollover is not implemented in this crate.

The local checksum chain does not independently detect deletion of an exact
whole-frame suffix. Rollback-resistant deployment must pin an authenticated
expected journal tip or full-state anchor outside this recovery root before it
exposes provisional receipts as value.

The crate chooses a reviewed fixed runner but is not a sandbox. Runtime
isolation, input disclosure policy, output parsing, verifier independence, and
operator/failure-domain identity remain external reviewed controls.

`EarnedWorkPermit` is a provisional local handoff, not money, an externally
final receipt, or a directly mintable authorization. `EarnedWorkReceipt`
retains its issuance time, authority epoch, opaque authentication proof, output
commitment, and reconstructable canonical transition for durable adapter replay;
it does not weaken that provisional boundary. A separate durable, versioned,
one-use receipt-to-economics transition followed by a full-state external
anchor is required before accepted work may affect economic value.
