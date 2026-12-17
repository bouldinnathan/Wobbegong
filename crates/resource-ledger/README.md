# Installation resource ledger

This crate is the single local accounting root for storage, ingress/egress,
packet rate, CPU/GPU, memory, IOPS, power, processes, connections, and concurrent
work. All specialized contributor roles must consume a projection of this root
instead of maintaining independent physical-capacity counters.

## Abuse and failure boundaries

- Reservations use half-open windows, preserve protected host headroom, and
  compare-and-swap one monotonic generation. Idempotency keys cannot be reused
  for different work.
- A role projection durably changes its exact root reservation to `Delegated`.
  It cannot then be released and rebooked through another role.
- Initial creation and every process restart close admission until an
  authoritative host scan reconciles files, processes, devices, sockets, and
  other live allocations. `LedgerStore::create` is the only genesis path;
  `LedgerStore::open_existing` never recreates a missing, empty, or incomplete
  journal. An explicitly submitted empty observation is valid only after the
  scan found no untracked consumers. Reconciliation is durable and atomic, and
  its input count is checked before the full ledger is cloned.
- Labels, frames, retained reservation/replay records, reconciliation batches,
  and total journal bytes have hard limits. Terminal records count toward the
  retained-record limit; an exact retry still returns its retained result at the
  limit, while fresh state fails closed.
- Complete successor snapshots use `WOBRES02` frames with protected
  `[payload length, bitwise-complement length]` headers, are checksummed,
  appended, and synced. Only an exact prefix of the next protected header or a
  complete protected header followed by a physically short payload/trailer is a
  repairable final frame. An empty/truncated initialization, corrupted length,
  invalid header prefix, or corruption in a complete frame fails closed. Legacy
  `WOBRES01` journals require an explicit reviewed offline migration and are
  never silently rewritten. An ambiguous append/rollback poisons the open store.

`LedgerStore::open_existing` performs local structural recovery and is
explicitly not rollback-resistant: deletion of a complete suffix or replacement
with an older internally valid journal is not detectable from the local FNV
checksum chain. `LedgerStore::open_verified` additionally requires an exact
expected `LedgerRecoveryTip`, nonempty bounded evidence, and an injected
`LedgerRecoveryTipVerifier` over domain-separated generation plus the exact
canonical snapshot. The crate provides no permissive verifier and no
cryptography. The expected tip must be retained and authenticated outside the
ledger root, and the external checkpoint must be updated after each successful
mutation before a one-use or value-bearing result is released.

The fixed append-only journal quota stops mutation before disk exhaustion. At
that point a restart may also refuse the session-marker append. Records must not
be deleted or the journal truncated merely to regain space: production needs an
offline, versioned epoch rollover whose checkpoint and replay tombstones are
externally authenticated before the old journal is replaced. That compactor is
not implemented yet.

The root prevents accidental or concurrent local overbooking; it does not prove
that a malicious machine accurately declared its hardware, link identity, or
current foreground usage. Production admission still requires authoritative
host observation and reviewed policy.
