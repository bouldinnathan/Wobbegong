# ADR 0015: Linux Secure Text v1 encrypted repository

- Status: accepted
- Date: 2026-08-28
- Decision authority: interim repository owner
- Profile: Linux Secure Text v1 foundation
- Related: [ADR 0011](0011-native-protocol-event-and-federation-model.md),
  [ADR 0014](0014-cryptographic-suite-and-key-lifecycle.md), and
  [ADR 0016](0016-schema-language-and-canonical-encoding.md)

## Context

Ratchet advancement, replay claims, exact ciphertext, delivery intent,
acknowledgements, recovery, and tombstones must survive crashes as one coherent
state. A timeout after an external carrier call must not cause ciphertext or a
nonce to be regenerated, and a copied or rolled-back database must not become a
second writer.

This record accepts the local endpoint repository contract and Linux storage
selection for the secure-text foundation. It does not select a remote
homeserver database, object service, contributor store, or scale-out topology.

## Decision

### Linux endpoint storage

Use SQLCipher 4 through `rusqlite` as the single-writer endpoint database.
Linux Secret Service through `oo7` stores only high-entropy database-wrapping
material and the authenticated store anchor. Locked, missing, unavailable, or
policy-rejected secure storage prevents unlock; there is no plaintext database,
unencrypted metadata sidecar, local key file, passphrase fallback, or automatic
new-store genesis over an existing state path.

SQLCipher library version, build options, cipher settings, page and KDF
parameters, secure-delete behavior, temporary storage, WAL/journal behavior,
filesystem, `rusqlite` features, and `oo7` backend are pinned and recorded in
the implementation manifest. Merely linking a library named SQLCipher is not
native persistence evidence.

Each retained message and attachment version is additionally encrypted under a
fresh random AES-256-GCM-SIV content key. This per-object layer permits
selective cryptographic erasure within the encrypted database. The database
layer and per-object layer do not replace one another.

### One generation-CAS transaction

The repository exposes one writer and one generation compare-and-swap
transaction API. Before reporting `LocalDurable`, one atomic transaction
commits all state relevant to the operation, including as applicable:

- canonical logical event state and current authorization generation;
- Olm or MLS state advancement and the repository writer epoch;
- replay claims, prekey consumption, acknowledgement dedupe, and recovery
  import state;
- exact inner ciphertext and exact per-attempt outer bytes;
- durable operation ID, route handle, lane, expiry, nonce/sequence, and outbox
  intent;
- carrier receipt, ambiguity and reconciliation state, cancellation outcome,
  and irreversible handoff state;
- reassembly and fragment state;
- content-key references, deletion capabilities, tombstones, and backup/import
  horizon; and
- schema/profile versions, store generation, and authenticated store tip.

No accepted result is exposed before the database reaches its tested durable
boundary and the secure anchor transition is reconciled. A stable operation ID
with the same canonical input returns the retained result; reuse with different
input conflicts.

### Crash, ambiguity, and fencing

Submit intent is durable before any carrier call. An exact retry uses the same
operation ID and byte-for-byte stored request. A lost or ambiguous response
enters reconciliation; it never causes blind retry, new inner ciphertext, or a
new semantic operation. Failover may make a new HPKE outer wrapper only through
a new durably recorded attempt.

Every store has an installation identity, monotonically increasing generation,
writer epoch, and authenticated predecessor-bound tip. Concurrent writers,
copied stores, stale backups, rollback, divergent successors, corruption,
uncertain commit, and a missing or inconsistent secure anchor are fenced. A
fenced store can perform a bounded authenticated read-only export where safe,
but cannot send or mutate as the old writer.

Errors and diagnostics expose bounded codes and redacted local references.
They never contain a state path, key, session capability, message, contact,
route bundle, token, query string, raw ciphertext, or stable semantic ID.

### Deletion and recovery

Owned-content deletion atomically removes plaintext projections and content-
key material and writes a minimal encrypted authenticated tombstone. Tombstones
survive every supported backup, restore, import, and selected-history recovery
horizon. Physical compaction cannot remove them until a future authenticated
horizon proves resurrection is impossible.

Recovery imports decrypted-and-re-encrypted selected history as new endpoint
state. The import never installs source Olm sessions, skipped keys, MLS epochs,
nonces, replay windows, operation IDs, or writer epochs. Current tombstones and
owned-object deletion capabilities accompany selected content.

Backend deletion state is explicit: `local_erased`, `remote_requested`,
`backend_confirmed`, `expiry_pending`, or `irreversible`. A backend response
does not prove erasure from recipients, exports, physical bundles, snapshots,
or independent backups.

### Carrier and contributor isolation

The carrier host has no repository or state-path access. It receives only the
five-field request in ADR 0011 and returns bounded receipts or reconciliation
results. Carrier acceptance is never promoted to a recipient acknowledgement.

Contributor and shared-compute crates use separate stores, processes,
credentials, migrations, resource policy, and dependency graphs. They are off
by default and never share this database, writer epoch, outbox, keys, or Linux
messaging readiness gate.

## Alternatives considered

- **Plain SQLite or filesystem encryption alone: rejected.** Neither supplies
  the selected application database encryption and secure-anchor contract.
- **Store all state directly in Secret Service: rejected.** It is used only for
  small wrapping and anchor material, not an unbounded message database.
- **Allow a plaintext/passphrase fallback: rejected for v1.** It contradicts
  fail-closed secure storage and the selected recovery model.
- **Commit ratchets separately from the outbox: rejected.** A crash could lose
  ciphertext, repeat a nonce, or advance state without a recoverable effect.
- **Blindly retry ambiguous carrier calls: rejected.** Reconciliation and exact
  idempotency are required.
- **Share a repository with contributor compute: rejected.** It violates
  component and authority isolation.

## Consequences and promotion gates

The repository model and Linux storage choices are accepted for a fail-closed
implementation. Production unlock and send remain disabled until native Linux
evidence covers SQLCipher configuration, Secret Service lock/unavailability,
durability, disk full, process kill at every commit/anchor/carrier boundary,
concurrent writers, rollback/clone, corrupt pages, ambiguous calls, backup,
restore, recovery import, deletion, tombstone resurrection, and secure purge.

Independent storage, cryptographic, transaction-model, recovery, privacy, and
operations review is required. A future server, multi-writer database, object
backend, or scale-out deployment needs its own ADR and conformance suite.

## Platform order

Promotion follows Linux desktop, then GrapheneOS, then broader Android, then
Apple. Normal GrapheneOS identity creation, unlock, messaging, recovery,
deletion, and manual synchronization require no Google services. Endpoint
storage on each later platform receives native secure-storage, filesystem,
backup, restore, suspend, and device-loss evidence in that order.

## Moratoria

The **crypto-economic moratorium** remains active. An encrypted repository,
durable outbox, or accepted storage decision cannot activate a value-bearing
token, wallet, reward, market, validator, auction, bridge, slashing, or cash
path.

The independent **workload-safety moratorium** remains active. Storage cannot
authorize external anonymous jobs, requester-supplied or arbitrary code,
private AI work, training, or fine-tuning. Lifting either gate never lifts the
other; contributor state remains separate and later.
