# Federation clearing core

> **Legacy, valueless M0 fixture.** This bearer-note path is retained for
> clearing, nullifier, purpose-binding, recovery, and finality tests. ADR 0003
> supersedes it as the production-market design with one mandatory-shielded
> fixed-supply token. The crypto-economic moratorium forbids live value use.

This crate models the deterministic clearing trust boundary for legacy
federation bearer notes. It accepts only complete notes, derives a nullifier
solely from each immutable canonical note message, and converts a homogeneous
note set into one
purpose-bound authorization (`JobBudget`, `ExchangeInput`,
`ReservationFunding`, or `ReservationBond`). The authorization retains the exact
signed backing-policy generation and the nonextending terminal horizon
`min(note expiry, backing horizon)`. It also requires a bounded
`AuthenticatedClearingTime` whose timestamp, authority epoch, and opaque proof
are verified over the complete semantic redemption and prior transition-chain
position. The accepted time, authority epoch, and reviewed proof commitment are
part of the canonical authorization, transition chain, state root, and retained
checkpoint snapshot; none is copied from a holder-selected timestamp. A note
can therefore never be re-bound to another site or purpose after its first
successful redemption.

The engine persists every transition with repository compare-and-swap before it
publishes the result. Exact semantic replay returns the same authorization,
including after request expiry. A sealed checkpoint blocks new transitions while
remaining replayable, and authorization finality changes only after a configured
threshold of distinct anchor receipts has been atomically recorded. Recovery
selects the highest validated package within explicit Byzantine/unavailable
bounds and freezes instead of accepting a possibly stale checkpoint.
The retained finalized snapshot must also be an exact append-only prefix of the
current state; sequence numbers alone never confer finality on substituted
records.

## Integration requirements

- Implement `VerificationHooks` with audited, domain-separated cryptography and
  epoch-key lookup. The crate intentionally supplies no permissive verifier.
- Implement `StateRepository` with an atomic, durable compare-and-swap. Its
  ambiguous-error contract must be honored; a database transaction or atomic
  file replacement plus directory synchronization are typical foundations.
- Implement `VerificationHooks::verify_authenticated_time` with a live
  federation/consensus authority. It must verify the bounded proof against the
  complete canonical timed redemption and return a nonzero reviewed-suite
  commitment. Fresh transitions durably advance component-wise timestamp and
  authority-epoch watermarks and treat request, note, and backing horizons as
  end-exclusive. A bare client timestamp cannot enter the API. Exact retained
  replays return the original provenance without re-verifying or rewriting the
  time fence; oversized evidence is still rejected before any hook call.
- Distribute and pin the exact genesis `ClearingConfig`, including federation,
  policy, clearing, mint, and anchor epochs.
- Authenticate the transport identity attached to each `AnchorObservation`.
  Honest anchors must report their highest retained final checkpoint and retain
  the complete authenticated state snapshot (or a reliably retrievable
  content-addressed equivalent), not merely its root.
- Apply recovered checkpoint chains in direct-parent order and provision an
  operational freeze/escalation path for fault-bound or fork errors.
- Configure snapshot and persisted-envelope byte ceilings conservatively and
  compact or rotate state before reaching them. The M0 hard ceilings are 8 MiB
  per checkpoint snapshot and 64 MiB per persisted JSON envelope; oversized
  input is rejected before JSON decoding or cryptographic verification.
- Pin conservative aggregate redemption processing-byte and cryptographic-work
  budgets. They are enforced before per-note canonical allocation, hashing, or
  verification on both fresh requests and exact replays. The M0 hard ceilings
  are 16 MiB and 16,384 worst-case hook calls; transport limits remain an
  additional, not substitutive, defense.
- Persisted nonempty snapshots from the earlier raw-timestamp schema are
  deliberately rejected: they lack an authenticated authority epoch and proof
  commitment that cannot be reconstructed safely. Migrate by replaying from an
  independently verified anchor-final source, never by filling placeholder
  values. An empty legacy genesis snapshot may decode through zero defaults.

The integration tests use an explicitly non-cryptographic verifier only to make
adversarial state-machine behavior deterministic.
