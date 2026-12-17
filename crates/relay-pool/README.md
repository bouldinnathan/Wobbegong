# Participatory relay pool

This crate models the useful part of an I2P-like participation loop: a user can
add relay supply, but an advertisement, heartbeat, identity, or idle reservation
adds no capacity and earns nothing. Fresh independent lower-bound measurements
qualify an offer; reservations consume that measured physical-link budget; only
independently accepted delivery can produce a provisional receipt.

More users improve bandwidth only when the lower confidence bound of their new,
usable contributed supply exceeds their added payload demand plus discovery,
measurement, retry, standby, and relay overhead. Non-contributors and
unreachable nodes add demand but zero useful supply. Distinct labels are not
evidence of distinct uplinks.

## Implemented abuse boundaries

- Offer admission and observer measurements require bounded proofs over their
  complete canonical records. A production verifier must authenticate operator
  and observer signatures plus authoritative link and failure-domain binding.
- Every fresh offer, measurement, reservation, settlement, cancellation, or
  expiry also requires a separate bounded time attestation. Canonical operation
  proofs bind both Unix time and a durable authority/key-set epoch. The pool
  rejects component-wise rollback, skips of more than one live authority epoch,
  and deployment-configured forward jumps; it advances its watermark only
  after the complete transition succeeds. The verifier must reject retired or
  unknown epochs even if an old key can still produce a signature.
- Reservation admission has a separate mandatory verifier for the exact
  anchor-final typed consumer allocation and exact delegated installation-root
  capacity. Caller-supplied finality flags are not proof.
- Consumer allocation IDs, allocation commitments, physical reservations, and
  reservation IDs are one-use. Changed retries conflict; retained exact retries
  return the same result without rerunning rotated operation or time-proof
  hooks, but only when their retained wall-time and authority epoch also match.
- Offer renewal strictly advances the signed generation only after the prior
  generation expires, preserves operator/link/failure-domain identity, and
  clears measurements so the new generation must qualify again. Existing
  reservations retain the full offer generation they consumed.
- Allocation and offer horizons are end-exclusive. Delivery bytes are bounded
  by reserved throughput and independently measured time; cancellation and
  expiry require authenticated authority and time. Idle capacity earns zero.
- Observer rosters, proofs, offers, and reservation/replay records are bounded.
  Retained IDs are never silently evicted because that would reopen replay.

## Durable coordinator

`RelayPool` remains the deterministic state machine. Production callers must
own it through `RelayPoolStore`, whose lifetime lock prevents cooperating local
writers. Genesis creation is explicit and create-only with
`RelayPoolStore::create`; both existing-open paths reject a missing journal and
never silently initialize or reset it. The store also pins the journal length
for the life of the handle and fails state reads and mutations if an external
writer changes that length.

Each mutation is applied to a clone and exposed only after a bounded,
versioned, checksummed complete successor snapshot is appended and synced.
Opening an existing coordinator fails closed until every offer, measurement,
reservation, terminal outcome, physical-link index, consumer/allocation/
physical one-use set, aggregate overlapping capacity per offer, and
authenticated time/authority-epoch watermark has been decoded and validated.
Generation zero must be the canonical empty pool. Every later generation must
be the exact state shape of one offer, measurement, reservation, or terminal
transition: retained records and replay tombstones cannot disappear, immutable
reservation state cannot change, and time cannot roll back or skip configured
bounds. Complete corruption, non-canonical encodings, unknown versions,
generation gaps, invalid successors, policy drift, and an empty or torn
initializer are rejected. Only an incomplete final frame following a complete
snapshot is truncated as a torn write, and only after all requested recovery
authentication has succeeded.

There are two deliberately different existing-open modes:

- `open_verified` requires an exact expected `RelayRecoveryTip`, nonempty
  bounded evidence, and an injected `RelayRecoveryTipVerifier`. The verifier is
  given the generation, exact canonical snapshot, and domain-separated tip
  bytes. `recovery_tip` exposes the same bounded material for an external
  signature, quorum certificate, transparency log, or other reviewed anchor.
- `open_local_unanchored` performs all structural and successor checks but is
  explicitly not rollback-resistant. A party able to replace the complete
  journal can substitute an older or wholly rewritten internally valid
  history. Its recovered receipts must not cross a value-bearing boundary.

The frame's FNV checksum detects torn writes and ordinary corruption only. It
is not cryptographic authentication, is not used as a state commitment, and
must never be accepted by a recovery-tip verifier as one.

The append-only journal never evicts replay tombstones and freezes before its
hard byte quota. Replacing it requires an externally authenticated offline
epoch rollover/compaction protocol that is not implemented here. The stable
`RelaySettlementReceipt::canonical_bytes` encoding is consumed by the
valueless typed capacity-bank adapter, but the receipt remains provisional,
not directly mintable, and not externally final. Under the crypto-economic moratorium,
neither these receipts nor a verified recovery tip authorize live issuance,
transfer, redemption, or economic settlement; activation remains disabled and
separately governed.

## Required before network or value-bearing use

The eventual packet-forwarding layer must additionally enforce
capability-scoped destinations (never an open proxy), pre-authentication
anti-amplification, per-peer/operator/failure-domain creation and proof-work
rates, bytes/packets/connections/CPU/queue/dial-attempt budgets, fair queuing,
lane isolation, congestion shedding, bounded retries and path fanout, and
auditable relay amplification. Production capacity qualification also needs
simultaneous bottleneck/correlation tests; exact declared-link ID deduplication
alone cannot prove physical independence or Sybil resistance.
