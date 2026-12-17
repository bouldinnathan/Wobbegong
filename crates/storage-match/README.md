# Storage match

`wobbegong-storage-match` is the same-credential reciprocity state machine for
personal third-party durable storage. It accounts in physical provider
byte-milliseconds: storing 1 GiB for one day requires at least 1 GiB-day of
vested contribution after quality discounts. The current M0 enum permits a
stronger class to fund a weaker request; proposed ADR 0005 marks that path
experimental and requires exact-class production accounting. The crate is not
a transferable token and cannot authorize federation minting.

Fresh contribution is accepted only through `ReviewedStorageMatchVerifier`.
The verifier must authenticate the complete canonical evidence record,
including a one-use assignment identifier, object/lease commitment,
contributor, independent assignment owner, physical byte count, completed
interval endpoints, challenge epoch, quality class/discount, audit result, and
holdback. A changed evidence ID cannot reuse the same assignment or lease
commitment within an account. The state machine rejects self-owned or unproven
assignments even when a proof is otherwise well-formed. It supplies no
permissive verifier.

Consumer storage is also fail-closed. Reservation admission requires a bounded
proof over the exact account, third-party provider, object/lease commitment,
class, physical bytes, interval, and authenticated admission time. Settlement
requires independently verified nonzero actual storage within that lease;
cancel requires separate authority. Caller-reported zero use or an
unauthenticated cancel cannot unlock value. Exact retries return the retained
result, while changed reservation or outcome reuse conflicts.

For each modeled class, spendable units are vested units minus slashes and
minus both completed consumption and active locks. Settlement moves actual use
from locked to consumed; cancellation only removes its prior unused lock and
never adds contribution entitlement.

Holdback maturation, slashing, and appeals use credential-bound authenticated
time with a nondecreasing time/authority-epoch watermark. Slashes are bounded
to the exact vested evidence that failed and appeals have an end-exclusive
authenticated deadline. Exact retries are idempotent; changed reuse of an
evidence, reservation, or slash identifier fails closed. Configurable limits,
bounded by protocol maxima, cap physical bytes per record, storage interval,
holdback, reservation lead, appeal window, authenticated-time forward step,
retained tombstones, and verification evidence before expensive verification.

This crate is still a deterministic in-memory component. An integrating
coordinator must durably journal the entire account, one-use maps, terminal
outcomes, and time watermark before exposing service, authenticate
operator/failure-domain independence, and retain used identifiers until an
externally anchored compaction transition exists. Per-account one-use checks do
not prevent the same assignment from being replayed across accounts or Sybil
credentials: production requires a durable global evidence-use registry plus
per-operator/failure-domain creation, proof-work, byte-time, and retained-state
quotas. The verifier proves only the configured audit policy under its named
trust assumptions; it does not prove a unique human, unique disk,
non-outsourcing, or future availability.
