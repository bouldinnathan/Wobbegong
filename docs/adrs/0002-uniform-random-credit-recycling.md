# ADR 0002: Uniform-random fixed-supply credit recycling

- Status: accepted
- Scope: valueless M0 accounting prototype
- Superseded in part: production-market scope, by ADR 0003
- Date: 2026-07-27

## Context

Wobbegong needs transferable, non-cash capacity credits that participants can
earn while supplying useful storage, bandwidth, or compute and spend much
later. Unbounded issuance permits inflation and circular fake work, while
reclaiming the globally oldest credit requires age tracking that weakens bearer
privacy. Exact age also creates a predictable boundary that can be gamed by
moving or selectively spending credits just before expiry.

This mechanism is not the personal storage-match ledger. This valueless M0 ADR
did not decide the production class-compatibility rule; its prototype context
allowed the same credential to use one independently verified provider
byte-time for the same or a weaker class. The current master target and proposed
[ADR 0005](0005-storage-reciprocity-and-slash-state-machine.md) instead require
exact-class accounting and identify the prototype's stronger-to-weaker path as
non-production experimental behavior. Personal matched units remain
nontransferable and never enter this lottery.

## Decision

Maintain an independently fixed supply for every resource class. At genesis,
the complete supply belongs to that class's recycling pool. Supply can move
among the pool, unlocked bearer positions, and authenticated service locks, but
no transition may change their sum or exchange one resource class for another.

A contribution reward is admitted only from a globally one-use, independently
verified useful-service receipt. The coordinator satisfies it from the
resource class's tax/recycling pool first. If the pool is insufficient, it
reclaims the exact remaining number of eligible unlocked credit units and
reissues those units to the beneficiary in the same atomic transition. A
failed or partially durable transition releases neither old nor new value.

The in-memory kernel must finish deterministic selection, lock expiry,
conservation, and exact retained-state checks before invoking contribution,
successor-root, or randomness hooks. Contribution verification receives only
fields finalized before the beacon, never random words or selected owners. A
mandatory pure successor hook validates the caller-supplied root against the
complete staged transition. Randomness authentication is the final fallible
operation before the infallible in-memory commit, so an accepted draw cannot be
rerolled by an ordinary later error. Durable prepare/commit, ambiguous recovery,
and root anchoring remain responsibilities of the outer journal/coordinator.

Reclamation is uniform random without age information:

- every eligible unlocked unit has equal probability, independent of owner,
  position size, note boundaries, transfer history, or age;
- the beneficiary's existing units remain eligible, so rotating earning
  identities cannot shelter a balance;
- selection is without replacement over value units, not over accounts or
  notes, so splitting and merging positions do not change total probability;
- the candidate order is canonical, and the randomness transcript binds the
  resource class, verified reward source, required units, state
  version/checkpoint, finalized candidate set, and transition sequence;
- public randomness is generated only after the reward and candidate state are
  final, combined from the configured independent authorities, and mapped to
  shrinking ranges with rejection sampling rather than biased modulo
  reduction; and
- an authority cannot retry, omit, reorder, or substitute a beacon because it
  dislikes the selected positions. Beacon/source reuse and competing
  transcripts fail closed.

Pool units and credits locked by an authenticated, bounded, accepted service
obligation are ineligible. A lock is not a general savings feature: self-made,
unfunded, circular, renewable-without-service, or indefinite locks cannot
shelter credits. Lock authorization, a terminal horizon, and globally one-use
obligation identifiers are mandatory. The beneficiary is not otherwise
excluded from selection.

Coordinator-mediated transfers charge a per-resource-class tax into the same
class's recycling pool. Fractional tax is rounded upward in the smallest
protocol unit, and a transfer whose tax would leave no recipient value is
rejected. Consequently, splitting a transfer cannot reduce its total tax. The
protocol should use sufficiently fine base units and batch micropayments rather
than silently rounding tax to zero.

A direct taxed payment and a contribution reward are mutually exclusive
settlement modes for one service receipt. The one-use compensation source must
bind that choice so the provider cannot receive both a peer payment and a
system reward for the same delivery.

Reclamation is bounded per finalized epoch. If the pool plus the remaining
epoch allowance cannot satisfy a reward, the current M0 kernel rejects the
transition atomically with a deterministic capacity error. A future coordinator
must durably retain a bounded fair queue rather than drop the verified claim; it
must never exceed the fixed supply, break an active lock, or weaken the random
draw. Exact retries are resolved before fresh cap, replay, or randomness checks.

The disconnected, valueless M0 fixture uses pseudonymous, publicly trackable
revocable slots and would expose their owners to its transactional harness. It
is not a production pilot or privacy fallback under ADR 0003's crypto-economic
moratorium. Ordinary Zcash-style commitments and unlinkable nullifiers are not enough for forced
reclamation: by design they do not reveal which commitment a spent nullifier
removed, so a public selector cannot cheaply construct the current unspent set.
A future shielded profile therefore needs a separately reviewed revocable
anonymous-slot/accumulator, MPC, or equivalent construction that proves the
one-for-one random replacement without revealing owners. Fixed-denomination
slots also avoid trying to create private change from another holder's note
without that holder's authorization. Uniform selection removes the need to
collect credit age; it does not by itself hide ownership, transaction timing,
network metadata, or the selected public slot.

## Consequences

- There is no credit age, oldest-first rule, expiry clock, or age-weighted
  lottery. A newly acquired eligible unit has the same risk as every other
  eligible unit.
- A participant holding a fraction of eligible supply absorbs that fraction of
  reclamations in expectation. Large hoards therefore bear more absolute
  recycling without giving the coordinator a targeting mechanism.
- Random reclamation is allocation policy, not double-spend protection.
  Durable serialization, canonical state, nullifiers/one-use identifiers,
  consensus finality, and atomic persistence remain required.
- Tax-pool-first rewards reduce how often private positions are selected, but
  taxes only move existing units and never mint new supply.
- The fixed cap bounds aggregate claims; it does not guarantee that physical
  providers will be online when credits are spent. Admission remains
  best-effort unless compatible capacity and a provider bond are explicitly
  reserved.
- Fully private, publicly verifiable lottery execution still requires reviewed
  cryptography and an unbiased beacon. The deterministic accounting kernel can
  enforce the transcript and conservation rules without claiming to implement
  either primitive.
