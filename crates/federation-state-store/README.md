# Federation state store

This crate provides a lifetime-exclusive, append-only coordination journal for
bounded opaque federation commands. It persists each command intent before
running its deterministic staged transition, then persists a local applied or
rejected marker. Restart replay rebuilds caller-owned composite state in intent
order. A local applied marker is not external finality and must never authorize
value release by itself.

## Initialization and recovery

Initialization is deliberately split into two non-overlapping APIs:

- `FederationStateStore::create` is genesis-only. It creates the journal with
  filesystem `create_new` semantics and durably writes exactly one initializer.
  It refuses an existing journal and never resets it.
- `FederationStateStore::open_existing` is recovery-only. The directory and
  journal must already exist. A missing, zero-length, or incomplete initializer
  fails closed and is never replaced with a new one.

Existing recovery validates the pinned limits, checksums, record codec,
generation sequence, command bounds, one-use keys, and terminal-marker
relationships before returning a store. Once a complete initializer exists, a
single incomplete final frame may be truncated as crash repair; complete or
semantically invalid frames are rejected. Version-two frame headers encode both
the payload length and its bitwise complement, so corrupting a final Intent's
length cannot disguise that durable one-use claim as an incomplete tail.

## Classified transition outcomes

Callers that can distinguish a definite policy rejection from unavailable or
uncertain external authority should use `apply_classified` and
`replay_all_classified`. Their callback returns
`TransitionDisposition<T, E>`:

- `Applied` appends and syncs an applied marker.
- `Rejected` appends and syncs a permanent rejection tombstone.
- `Indeterminate` appends no terminal marker. The already-durable Intent stays
  pending and `replay_required` remains true so a restart can retry the exact
  canonical command.

During restart, an error while rebuilding an already-applied command never
changes its applied marker, regardless of whether the callback classifies the
error as rejected or indeterminate. Replay completes only when every retained
applied or pending command rebuilds successfully. Integrators must use fresh
staged state for replay and discard it after either failure disposition.

The original `apply` and `replay_all` APIs remain compatibility conveniences:
their callback `Err` is a definite rejection. Code that cannot prove an error
is final must use the classified APIs instead.

Composed adapters can call `preflight_command` before expensive proof or
reconstruction work. It cheaply rejects replay-required state, conflicting or
rejected keys, and fresh-command quota overflow, or returns the exact local
receipt for an applied retry. It writes nothing and is advisory; the following
apply still rechecks every condition.

The journal checksum detects torn writes and ordinary corruption only. It does
not authenticate state, provide rollback resistance, establish consensus, or
confer external finality. Full-state quorum checkpointing and independent
anchor finality remain the responsibility of the integrating federation.

Only canonical public transition material or opaque commitments belong in this
journal. Never store wallet secrets, mint shares, plaintext task data, content
keys, or other secrets here.
