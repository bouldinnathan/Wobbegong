# Wobbegong secure repository contract

## Record absence before genesis

`RepositoryContractModel::has_no_records` checks every record, claim, index,
pending recovery operation and owned account without allocating or serializing
sealed state. Its exhaustive field pattern forces new model fields to be handled
explicitly. It ignores header metadata: profile, generation, expected anchor and
native custody must still be checked separately. It provides no mutation authority.

Endpoint and native profile initialization use this check after their original
metadata checks, replacing two full snapshot encodings. Nonces, orphan indexes,
retired state and pending/recovered accounts cannot appear pristine merely because
the content map is empty. Snapshot formats and storage semantics are unchanged.

## Snapshot decode backing

`decode_snapshot_v1` now enforces a separate **256-MiB decoder backing ceiling**.
`decode_snapshot_v1_with_backing_limit` may only tighten it. All base and extension
collection counts reserve typed tree backing before entries are read or inserted.
Nested ACK sets receive their own charges. Shared payload helpers account for
sealed/carrier copies, while event vectors and their constructor scratch and the
local-account box are admitted before allocation. Production cursors always carry
a budget; the unbudgeted cursor constructor is test-only.

Tree backing includes two conservative stable-tree bounds plus insertion/root-split
fringe nodes, using each collection's actual key/value types. Empty trees allocate
nothing. Value-owned payloads are charged separately. Before building the four
derived indexes, admission counts event-content claims, every event operation,
incoming-content claims and attempt nonces. The complete existing model-validation
scratch bound is charged before running any model validator. Exact canonical
comparison still borrows its input and collects no output.

The existing native snapshot staging and load callers receive this default ceiling.
Canonical ordering, semantic rules, native fences and the 64-MiB encoded-size cap
remain unchanged. A small encoding may still exceed its typed construction bound;
exhaustion stays sticky through nested format-error mapping. Passing admission
does not authenticate or validate a snapshot. Caller input/SQL buffers, overlapping
models and custody work, legacy application and concurrent requests still require
shared admission. Stack, allocator/RSS internals and unrelated processes are outside
these requested-backing estimates. See
[verification](../../docs/TESTING.md#snapshot-decode-backing-2026-10-16).

## Transaction decode backing

`decode_transaction_v1` enforces a separate **64-MiB decoder backing ceiling**.
`decode_transaction_v1_with_backing_limit` may tighten that ceiling, never raise
it. Nested mutation payloads borrow the same monotonic budget. Allocation charges
precede vector reservation, box allocation, byte copying and constructors with
temporary collections. Exhaustion or arithmetic overflow stays sticky even when
a nested constructor maps its error to a format error; the public decoder returns
`CapacityExceeded`. The existing native legacy-replay caller uses this ordinary
decoder and therefore receives the same ceiling without a new optional path.

Charges include the transaction value, its exact mutation vector, all sealed
payloads, typed boxes and event operation vectors. Carrier decoding reserves four
whole-wire byte buffers for its payload copy/clone, canonical output and retained
exact bytes. Event/incoming/ACK constructor scratch uses the conservative collection
bound from [snapshot validation](#snapshot-working-backing), including both ACK
nonce sets. Recovery charges its five exact input vectors before reservation;
before normalization it also charges zipped record/nonce collection and sort,
unzipped records, nonce extension buffers, catalog/contact sort scratch and six
validation collections, including the later installation nonce set.

Dropped temporaries earn no credit. Sequential validation reuses the already
charged scratch allowance, with no phase claiming less than its maximum live
storage. This conservative sum can refuse a dense encoded transaction below the
unchanged 8-MiB format limit. The compact exact-format-limit case still passes.
All constructors, tip validation and exact canonical comparison remain mandatory.
No bytes, mutation semantics, caller clocks or production gate changes.

This accounts requested decoder backing under the same reviewed standard-library
assumptions as staging/snapshot bounds. Caller-owned input capacity, other retained
state, snapshot construction, SQL/custody, legacy application, stack, allocator/RSS
internals and shared concurrent admission remain separate scopes. See
[verification](../../docs/TESTING.md#transaction-decode-backing-2026-10-16).

## Canonical decoding comparison

Transaction and snapshot decoders compare their original canonical field stream
directly with borrowed input bytes. The private comparison writer collects no
output buffer. It rejects a mismatch, overrun, incomplete stream or arithmetic
overflow; a failed comparison cannot become successful after an ignored error.
Completion requires exact byte equality and length, rather than a digest match.
This removes the former second canonical byte buffer (up to 8 MiB per transaction
or 64 MiB per snapshot).

Transaction decoding retains its original committed-tip validation. Snapshot
decoding retains one full model validation; it removes the duplicate validation
previously performed by re-encoding the model. Parser construction, field order,
size limits and semantic checks remain unchanged. Canonicality does not authenticate
opaque payloads or grant permission to persist them. Parser-owned allocations,
validation scratch, legacy replay/migration, SQL/custody, retained/restored roles
and shared concurrent admission still require bounds. See
[verification](../../docs/TESTING.md#canonical-decoding-comparison-2026-10-16).

## Snapshot working backing

`snapshot_encoding_backing_bound_v1` counts the exact canonical output without
allocation and adds retained model backing plus all current model-validation
collections. `encode_snapshot_v1_with_backing_limit` rejects excess before those
collections or output bytes are allocated. The ordinary encoder keeps its prior
validation order; both paths share every validator and the original field writer.
Passing the preflight establishes neither consistency nor persistence authority.

The scratch bound sums 22 trees: two carrier-journal, three contact, one pending
offer nonce, one live nonce-consumer, five incoming, three queued-ACK, four
received-ACK, one temporary ACK credit and two attempt-validation collections.
Counts include attempted insertions even for malformed relationships, twice the
contact count for begin/terminal generations and all joined incoming/queued/event/
received rows. Live nonce consumers are counted from their owners; historical
claims remain charged as retained model storage. Oversized fixed key/value types,
two stable-tree bounds plus a construction fringe, and three temporary Vec/sort
buffers cover each collection under the same reviewed standard-library assumptions
as [staging](#staging-working-backing). Re-review when validators or std change.

The ACK context encoder now calls shared borrowed validation rather than cloning
the sealed payload solely to check its length. The constructor retains the exact
empty/oversize checks. The snapshot counting pass therefore performs no payload
allocation, including for ACK context extensions; fields and bytes stay unchanged.

Native structured commits deduct the retained original model from a separate
**256-MiB snapshot-encoding working ceiling** before admitting the candidate,
validation scratch and output. Existing staging, input, clone and encoded-size
limits remain mandatory. This is per-call accounting, not shared admission.
Decoder construction and canonical comparison, legacy replay/migration, later
SQL/custody work, restored roles and concurrency still require bounds. Stack and
allocator/RSS internals remain outside these backing estimates. See
[verification](../../docs/TESTING.md#snapshot-working-backing-2026-10-16).

## Staging working backing

`staging_backing_bound_v1` preflights one call without allocating: twice the
original clone bound, twice the retained input bound, typed tree growth and
coupling/application scratch. The first pair retains the original and candidate;
the second covers input ownership plus recovery-record and event-operation copies.
Mutations otherwise move their sealed payloads. New local-account boxes are
charged separately. Every mutation variant has an explicit growth branch.

For each possible insertion, growth charges two full internal nodes per bounded
tree level plus two extra levels. The height uses the bit length of existing
entries plus all possible new rows, which exceeds the B-tree's height. All
replacements count as insertions and deletes earn no early credit. Recovery
fanout, event indexes and nested ACK sets are included before applying anything.

Scratch charges all fourteen general coupling trees, twelve whole-effect validator
trees and eight application trees together, even though their lifetimes differ.
Each receives the largest possible row count and oversized fixed key/value types,
two stable-tree bounds plus a construction fringe, and three collection/sort
buffers. Four reference lists include old/new growth buffers. This includes the
temporary vector and stable-sort storage in [B-tree collection](https://doc.rust-lang.org/src/alloc/collections/btree/map.rs.html),
using reviewed [Vec growth](https://doc.rust-lang.org/src/alloc/raw_vec/mod.rs.html)
and [sort scratch](https://doc.rust-lang.org/src/core/slice/sort/stable/mod.rs.html)
behavior. Re-review these estimates when changing mutation code or the standard
library. They estimate requested backing with the existing allocation allowance,
not stack frames, allocator internals or RSS.

`stage_transaction_with_backing_limits` checks this working bound after CAS and
before coupling validation or cloning; existing mutation logic and the separate
source/final clone checks remain mandatory. Native structured commits now use a
fixed **256-MiB staging ceiling**, keeping the **16-MiB input** and **64-MiB clone**
ceilings. This cap rejects excessive work; it does not reserve that memory from
the client attachment pool or establish an aggregate backend budget.

Caller construction, codec/snapshot validation and encoding/decoding, legacy
replay, retained/restored roles, SQL/custody and concurrent work still need their
own bounds and shared admission. No production gate changes. See
[verification](../../docs/TESTING.md#staging-backing-2026-10-16).

## Carrier preflight

Carrier dispatch preflight uses
`RepositoryContractModel::check_carrier_transaction_v1` to check a single
`BeginCarrierCall` or `CompleteCarrierCall` without cloning the repository or
its stored ciphertext. It shares CAS ordering, coupling and next-generation
checks with staging, and fixed journal-effect validation with actual application.
Revision, capacity, exact-claim, receipt and cancellation checks remain mandatory.
Other transaction shapes are refused. The returned unit value grants no claim,
candidate, commit, carrier call or production authority; native commit still
checks canonical encoding, custody, admission and CAS independently.

This removes the two full-model copies formerly made by each endpoint carrier
preflight without imposing a smaller model limit. It does not reserve endpoint
dispatch/export work, account for caller or library memory, or establish native
workflow acceptance. See [verification](../../docs/TESTING.md#carrier-preflight-2026-10-16).

## Transaction input backing

`RepositoryTransaction::backing_bound_v1` accounts for inline storage, reserved
mutation/payload vector capacity, nested records and boxes without allocation.
All 42 mutation variants are matched explicitly; owned record fields reuse the
same exhaustive accounting as model clones. Recovery batch accounting reads the
actual vectors and payloads, independently of its cached encoded length.

Native structured commits call `check_backing_limit_v1` with a separate fixed
16-MiB input ceiling before canonical validation or model cloning. The 8-MiB
encoding cap remains mandatory; the additional allowance accommodates typed
storage overhead, and the compact exact-encoding-limit test fits both ceilings.
Large spare buffers can therefore refuse even when their encoded content fits.
Passing this check supplies no canonicality, live anchor or mutation authority.

Caller construction, temporary mutation growth, validation/decode scratch, legacy
replay, restored roles, SQL/allocator internals and concurrent work remain separate
admission scopes. See [verification](../../docs/TESTING.md#transaction-backing-2026-10-16).

## Source model clone bounds

`clone_backing_bound_v1` traverses the model without allocating. It accounts for
source vector capacities, nested records, boxes, ciphertext copies and tree
storage. Exhaustive field patterns and `Copy` checks require new owned fields to
be classified. Tree sizing follows the reviewed [Rust B-tree representation](https://doc.rust-lang.org/src/alloc/collections/btree/node.rs.html)
(11 slots, at least five keys per nonroot node, 12 edges); possible empty roots
are included. Re-review this assumption when changing the standard library.
The estimate includes a fixed 64-byte allocation allowance, not allocator internals.

`stage_transaction_with_clone_limit` preserves ordinary staging checks and refuses
excess source backing before cloning. It also rejects a completed candidate above
the same ceiling before persistence, so committing growth cannot strand the next
clone. The Linux structured backend uses a separate fixed 64-MiB ceiling,
matching the scale of its existing snapshot cap without changing
that encoding limit. Source spare capacity may conservatively refuse a clone
that would compact those buffers. Ordinary contract staging and legacy history
replay retain their existing behavior; native structured commits use the bounded path.

This ceiling covers source/candidate clone backing, not transient mutation growth.
Validation/decode scratch, legacy replay, retained models, restored endpoint roles,
SQL, allocator and concurrent
backend work still require aggregate admission. It grants no native acceptance
or production authority. See [verification](../../docs/TESTING.md#model-clone-backing-2026-10-16).

## Encoding buffer bounds

`validate_transaction_v1` checks canonical field encoding, the complete 8-MiB
limit and the exact transaction-tip transcript using the existing counting/hash
writers. It returns the complete encoded length without collecting payload bytes.
The Linux snapshot backend uses it in place of encoding and discarding a whole
transaction. Repository anchor, coupling, mutation and native custody checks
remain separate and mandatory.

Snapshot encoding validates the model, counts the complete original field stream
against its unchanged 64-MiB limit, then allocates exactly that many output bytes.
The same writer emits all fields and extensions; the completed length must match
the preflight. This prevents geometric output-buffer growth and rejects excess
before allocating the output. Existing validation scratch, model/decoder storage,
restored roles, SQL and allocator internals remain separate accounting scopes.
This is not an aggregate memory bound or production authorization.

## Native transaction staging

`RepositoryContractModel::stage_transaction` validates a transaction on one
candidate clone while leaving the original untouched. It uses the same anchor,
coupling, ordered mutation and capacity checks as `transact`; the latter installs
the candidate only after every check succeeds. Staging returns non-durable
contract evidence, never native persistence, freshness or replacement authority.

The Linux structured backend uses this candidate directly, avoiding a second
full-model clone. It discards validation-only transaction bytes before cloning
and snapshot bytes after SQL staging, before the root-write/finalization waits.
The original model remains installed until the existing native commit fences
succeed. This reduces live allocation overlap; it does not establish aggregate
backend admission, a process-memory ceiling or production acceptance. All wire
formats, capacities and commit checks remain unchanged.

## Persistent route issuance

`PublishStoredRouteV1` is a singleton mutation requiring exactly the next epoch,
atomically retaining its sealed route, fresh nonce and optional bootstrap
publication claim. Publication uses a separate domain in the existing bounded
replay set; incoming consumption remains separate so the key can still receive.
Claims remain after replacement, expiry or consumption. A failed reservation,
nonce claim, context check or epoch CAS leaves the entire model unchanged.

Additive transaction tag **41** uses the existing route record and snapshot
tail **10**, without a new snapshot format or increased runtime capacity.
Issuer/receiver scope domains differ; signatures, current pins, exact retry
content, privacy policy and custody are endpoint responsibilities. The issuer
returns exactly retained ciphertext on a valid retry without another write.
No mutation installs a carrier mapping or enables production sending.
See [verification and remaining acceptance](../../docs/TESTING.md#owned-route-issuance-2026-10-15).

## Persistent authenticated route state

`AdvanceStoredRouteV1` is a singleton mutation retaining one sealed current
bundle and its epoch/content-commitment floor. The record binds an opaque scope,
installed local account/device and existing peer pin. First installation requires
expected epoch zero; replacement requires the exact existing epoch and a strictly
higher successor. The nonce is claimed atomically with the record. Mixed writes,
stale CAS, wrong context, reused nonces and capacity overflow refuse without an
effect. Equivalent same-epoch retries are authenticated by the endpoint and cause
no repository mutation; the repository itself rejects all same-epoch writes.

At most 1,024 scopes retain 2,048 sealed bytes each, plus bounded metadata and
existing snapshot/nonce limits. No eviction, expiration deletion or reset API
exists. Replacing a bundle retains every prior nonce claim. The endpoint's scope
binds issuer root/device, recipient root/device and exact direction independently
of manifests, so enrollment cannot reset an existing device's floor. New recipient
devices have distinct scopes and require newly recipient-bound bundles.

Internal transaction tag **40** and ordered nonempty snapshot tail **10** are
additive. Existing tags and absent-tail snapshots keep their exact encoding.
Older readers reject the new state; downgrade after the first route commit is
unsupported. This is not a production migration. Snapshot validation checks
context, nonce ownership, map order and bounds, not HPKE/device signatures.

The endpoint authenticates the actual persisted pin and local roles, seals the
complete encrypted bundle with its scope/epoch/commitment and writer epoch as AAD,
and reauthenticates current membership and expiry at selection. Expired or stale
bundles retain their floor but cannot be selected. Native methods preserve key
custody, cancellation uncertainty and exact final-anchor checks. Portable model
anchors alone do not establish rollback resistance; native process acceptance,
trusted time, privacy/consent and ordinary sending remain open.
See [verification](../../docs/TESTING.md#persisted-authenticated-route-state-2026-10-15).

## Persistent contact-confirmation intent

`BeginContactConfirmation`, `ApplyContactConfirmation` and
`AbandonContactConfirmation` are singleton mutations retaining exact operation,
owner, local history, peer, predecessor, candidate and one-use ceremony-context
commitments. The sealed intent and its fresh nonce are installed together.
Application requires the exact preparation anchor and atomically records either
a successor pin with its fresh nonce (`Applied`) or the verified existing
candidate (`AlreadyApplied`). The latter commit records this reconciliation;
it is not a reconstructed historical pin-installation receipt.

Prepared work blocks other pin writes for that peer. Duplicate operation/context,
wrong owner/history/claim, stale CAS, nonce reuse, mixed transactions and exhausted
capacity refuse without changing state. Abandonment retains operation and context
permanently; no removal, reset or eviction exists. At most 1,024 records retain
1,024 sealed bytes each, with bounded record overhead and the existing 64-MiB
snapshot limit. Original nonce claims remain consumed after all terminal states.

Internal tags **37–39** and ordered nonempty snapshot tail **9** are additive.
Old transaction/snapshot bytes are unchanged when these records are absent.
Old readers reject the new state; downgrade after the first intent commit is
unsupported, and this is not a production migration. Snapshot checks retain
phase/anchor/order/nonce/context constraints. Historical anchors rely on the
authenticated store; this model does not reconstruct the entire store history.

This is structural persistence evidence, not prompt, custody or retry authority.
The fixed native endpoint must authenticate sealed intent and current histories,
bind the original once-consumed ceremony, preserve its live restrictions and
establish exclusive custody and old-work quiescence before reconciliation.
Reading a prepared record after restart does not authorize application. Native
producer/reconciliation, checked client publication and ordinary GUI acceptance
remain open. See [verification](../../docs/TESTING.md#persistent-contact-intent-2026-10-11).

## Persistent exact file-package intent

`RecordFileExportIntent(Box<FileExportIntentV1>)` is a singleton transaction
retaining one immutable single-original package, source claim, context digest,
opaque endpoint signature and installation commit. It admits only an existing
DM event or queued incoming ACK with an exact first attempt, resolved
Accepted/Stored carrier journal and no second attempt. Duplicate/replacement,
mixed transactions, missing sources and capacity overflow refuse atomically.
Limits are 4,096 records, 66,560 package bytes per record and 16 MiB total
package bytes. Fixed signature/record overhead remains bounded by record count
and the existing 64 MiB snapshot cap. There is no eviction or retirement API.

The model enforces structure, not signature authority. The native endpoint
separately signs and strictly verifies a domain-separated statement binding
profile, writer epoch, installation generation, device, operation, source,
full-route context and exact package digest before returning retained bytes.
The record contains no native key, filename or path. Later cancellation/expiry
does not replace bytes needed for local reconciliation; inspecting them is not
permission to resend or take over an old file writer. Content deletion does not
erase these retained opaque packages, like existing outbox envelopes.

Internal transaction tag **36** and ordered nonempty snapshot tail **8** are
additive, not new network schemas. Earlier bytes remain unchanged when no
intent exists. Old readers refuse the new state: downgrading after the first
intent commit is not supported, and this is not a production migration.
See [test scope](../../docs/TESTING.md#persistent-file-export-intent-2026-09-09).

## Persistent carrier-call journal representation

`BeginCarrierCall(CarrierCallBegin)` and
`CompleteCarrierCall(CarrierCallCompletion)` retain call uncertainty in the same
canonical transaction/snapshot path used by the encrypted native repository.
Each must be the **only mutation** in its transaction. A begin references an
existing exact outbox/attempt, checks its expected journal revision, and records
possible external I/O before the trusted dispatcher may call a carrier.

| Phase | Revision | Meaning |
| --- | --- | --- |
| `InFlight` | Odd | Submit/cancel/query may have begun; no new claim is admitted. |
| `Uncertain` | Even | The claim completed ambiguously; only reconciliation is allowed. |
| `Resolved` | Even | The attempt retains definitive carrier-only evidence. |

The matching claim binds operation, attempt sequence, non-reusable revision and
the exact begin commit anchor. Completion consumes that claim, increments the
revision and retains its own commit anchor. Stale/forked/wrong-attempt claims,
wrong receipt fields and mixed transactions refuse without changing state.
An unresolved call also blocks claiming another attempt of the same operation.
Once an operation is journal-enrolled, legacy `SetAttemptState` is refused for
**all its sequences**, including newly queued ones. Enrollment cannot downgrade
back to the old unfenced mutation path.

Cancellation uncertainty has a separate flag. Accepted/stored baseline evidence
is retained internally for monotonic result checks, but `attempt_state` returns
`Ambiguous` while that attempt's journal is unresolved. Acceptance, storage,
rejection, expiry, unknown and pending results cannot clear pending cancellation;
only cancellation, too-late or matching irreversible evidence can. No carrier
result adds device ACK credit or proves recipient delivery/deletion.

Internal transaction tags **34/35** and nonempty ordered snapshot tail **7** are
additive. Old tags 0–33, attempt-state encodings 0–8 and tails 1–6 retain their
bytes and meanings when journal state is absent. Older readers reject the new
state; this is not a production migration. At most 131,072 records reference the
existing bounded attempts. Snapshot validation checks references, phase/parity,
receipt kind, writer/generation bounds and unique journal-update generations;
a latest-generation journal anchor must equal the current snapshot anchor.
Earlier retained tips rely on authenticated persistence, not a reconstructed
full history or an independent signature on each record.

This is the persistent **representation**, not a native dispatcher, live-process
lease, current native acceptance or `SubmitIntentJournalV1` implementation.
Stored claims and repository writer epochs are not process-incarnation tokens.
Reading an in-flight claim does not authorize takeover: a future trusted native
owner must establish exclusive custody and quiescence of the old carrier worker
before recording an abandoned call as ambiguous. The current native commit API
is asynchronous; integrating it must not silently block the synchronous host
trait or lend a repository/key to a carrier. Native failure campaigns need fresh
binaries; older immutable artifacts do not test these new fields. Production
gates remain closed. See [verification](../../docs/TESTING.md#persistent-carrier-journal-records-2026-09-09).

## Received acknowledgement application

`RecordSentEventAckContext(SentEventAckContext)` retains a bounded, encrypted
original-event recipient/session binding in the same transaction as a new
`RecordEventCommit`. A fresh state-nonce claim is required; existing events
cannot acquire this authority retrospectively. The opaque context is limited
to 16,384 bytes. The endpoint, not the repository, authenticates its contents.

`CommitReceivedDeviceAck(Box<ReceivedDeviceAckBatch>)` atomically advances one
established ratchet, claims the ACK replay, credits exactly one original
recipient operation and retains a sealed `ReceivedDeviceAckRecord` with the
original application commit. Exactly two fresh nonce claims precede the sole
batch: ratchet successor and bounded 4,096-byte result. The outbox must belong
to the bound original event and expect one device acknowledgement. Legacy
caller-supplied credits cannot bypass this contract, including in the original
event-creation transaction. No content, outgoing ACK or carrier status is added.

Internal tags **32/33** and nonempty ordered snapshot tail **6** are additive;
older state keeps its exact bytes. Snapshot checks preserve original-event
membership, replay separation, unique operation/request/version/generation,
nonce coupling and exact credit/receipt relationships. Context and receipts
survive owned content deletion. Duplicate batches refuse; only endpoint
authentication can return a retained result without a second credit. Capacity
exhaustion fails closed. This is not a production migration or delivery proof.
See [sender ACK verification](../../docs/TESTING.md#sender-side-received-ack-2026-09-08).

## Incoming acknowledgement queue

`CommitIncomingAckQueue(Box<IncomingAckQueueBatch>)` atomically advances one
established incoming session, inserts an exact sealed outbox entry and its
first attempt, and retains a separately sealed `QueuedIncomingAck` result.
Exactly two fresh state-nonce claims precede it: successor ratchet and queue
result. The original `IncomingCommitRecord` and pending ACK remain unchanged,
including after content deletion. A duplicate queue batch refuses; the endpoint
must authenticate the retained result to return the original outbox bytes.

The queue requires the same session as its incoming receipt, current sequential
ratchet state, the exact pending nonce, a fresh operation, and zero expected
device acknowledgements. An ACK must not create an ACK-of-ACK loop. Existing
outbox/attempt bounds apply, with at most 4,096 bytes per sealed queue result.
Nonce reuse, stale CAS/session, extra mutations and late attempt collisions
roll back the complete staged copy. Queue state proves neither transmission nor
peer receipt, and never enables `LocalDurable` or production.

Internal transaction tag **31** and nonempty snapshot extension **5** store this
new state. Extension 5 follows nonempty incoming extension 4; the latter and all
prior tags retain their exact bytes when queue state is absent. The queue record
retains its own commit, distinct from the original receive commit. Snapshot
checks bind it to its receipt, unique operation/version/commit, exact first
attempt, result nonce, and current-or-later ratchet. Payload authentication is
the endpoint's responsibility. See [verification and limits](../../docs/TESTING.md#restartable-incoming-ack-queue-2026-09-08).

## Incoming application transaction

`CommitIncoming(Box<IncomingCommitBatch>)` is a receive-specific, sealed-only
atomic contract. It does not reuse the outbound `RecordEventCommit` contract
or manufacture a carrier attempt. The batch installs independently encrypted
content and its wrapped-key nonce, advances one coupled ratchet, claims replay,
and retains `IncomingCommitRecord` with the exact resulting contract commit and
`PendingIncomingAck`. Its transaction allows only the exact fresh state-nonce
claims and, optionally, one `PutRecoveryCatalogRecord` for this same content
handle with one additional fresh nonce distinct from every incoming state role.
The incoming claims precede the batch; the catalogue follows both the batch and
its own nonce claim. Missing, duplicate, unrelated or previously used nonces,
mixed operations and stale state refuse the whole staged copy. A late catalogue
failure also rolls back every staged incoming effect.

The owned endpoint always supplies the catalogue for a new receive. Its sealed
metadata binds the content handle, canonical event digest and first successful
request's caller-supplied current bucket as local retention metadata. This is
not a trusted clock or sender-signed timestamp. Exact retries preserve original
metadata and do not repair historical uncatalogued stores; fresh selected export
still refuses incomplete catalogue coverage.

Creating a receive session requires both its one-time-prekey claim and an
`IncomingPrekeyAdvance` of an already persisted local account. Later receives
advance an existing coupled session without another prekey/account replacement,
including sessions originally created for outbound communication. The repository
rejects attempts to downgrade an already nonce-coupled ratchet to legacy unbound
state, preserving the incoming receipt's snapshot invariants. The repository
does not inspect plaintext or prove that the private key was removed. Endpoint
authentication, versioned private-account consumption and receive preparation
belong to the separate evidence-only endpoint implementation, not this model.

At most 16,384 incoming receipts are retained, each with a sealed acknowledgement
obligation of at most 4,096 bytes. This is not a sent ACK, delivery proof or
outbox permit. The obligation must contain acknowledgement context only, not
message content. The separate ACK queue above does not erase this obligation;
network dispatch remains separate; sender-side ACK application uses the distinct
contract above and endpoint authentication.
Current capacity exhaustion fails closed. Receipts,
replay protection and sealed obligations survive content crypto-erasure, while
the independent content key/ciphertext are replaced by a tombstone. Exact retry
requires the endpoint to authenticate and match the retained digest, without
reapplying the batch or reviving erased content.

Transaction tag 30 and ordered snapshot extension 4 retain this contract.
Catalogue tag 25 and snapshot extension 2 are reused without changing their
bytes or adding fields to incoming receipts. Legacy no-catalogue transactions
and snapshots remain readable. Older runtimes nevertheless reject the newly
allowed combined transaction: byte compatibility is not backward execution
compatibility. Unchanged receipt records cannot structurally distinguish a
legacy uncatalogued receipt from an omitted catalogue; authenticated persistence
and endpoint export completeness remain separate boundaries.
Snapshots without incoming receipts keep their prior exact bytes. Extension 4
follows installed identity/history (1/2), optionally the mutable account (3).
Older readers refuse new state; this is not a stable production format or a
migration. Independent snapshot checks cover result anchors, reverse indices,
content/tombstone, ratchet, consumed-prekey/account revision and nonce ownership.
Model/codec test evidence is recorded in [TESTING](../../docs/TESTING.md).
No authenticated network receive, native acceptance or production promotion is
claimed by this repository-only batch.

## Existing state and isolation

This crate models one atomic generation-CAS transaction spanning encrypted
event/content state, ratchet snapshots, replay and prekey claims, exact outbox
bytes and attempts, ambiguity, receipts, reassembly, E2EE acknowledgement
dedupe, exact-digest recovery imports, retained exact recovery exports, and
anti-resurrection tombstones. It retains coupled opaque sealed identity and
authenticated-history records. A source recovery transaction advances both
records while retaining the exact sealed transfer, transfer/selection digests,
its distinct preclaimed transfer-state nonce, and successor metadata needed for
retry. A target recovery transaction consumes one writer-epoch-bound pending
offer and atomically installs identity/history,
1..96 selected live objects and tombstones, a one-to-one opaque recovery
catalog, and up to 32 pinned contact histories. The complete nested import batch
has a separate 4 MiB encoded bound inside the 8 MiB transaction ceiling.

The import batch also retains one distinct preclaimed state nonce for each live
wrapped content key and each sealed tombstone (the live content nonce remains
endpoint-owned under its independent per-object key). These opaque associations
survive snapshots. `CryptoEraseRecoveredOwned` requires the exact old wrapping
nonce and a freshly claimed tombstone nonce, then replaces the association in
the same transaction; legacy `CryptoEraseOwned` rejects associated recovered
objects. `PutRecoverableEncryptedContent` provides the same atomic association
for new post-import objects, while the legacy content insertion remains
evidence-compatible without claiming recoverability. Catalog completeness is a
read-only exact bidirectional handle check; it does not decrypt or authenticate
endpoint-owned catalog metadata.

Pending target secrets and their independently storage-wrapped per-offer key
are retained only in the pending record under distinct preclaimed nonces.
Registration is an exact two-nonce-claim-plus-offer transaction on a
semantically empty target: no content, tombstones, ratchets, replay/prekey
claims, queues, attempts, acknowledgements, reassembly, identity, contact pins,
or legacy/new recovery state may coexist. Final import similarly permits only
the pending offer, its two nonce claims, and the exact fresh nonce claims named
by the one import mutation; ratchets, MLS state, queues, nonces, and writer
epochs are never cloned.
Import or explicit retirement removes that record and retains a bounded consumed
claim; successful import additionally retains only redacted reconciliation
metadata. `RecoveryImportBatch`, catalog records, and contact histories expose
sealed/opaque values only. The endpoint remains responsible for decrypting,
cryptographically validating, selecting, and re-encrypting transferred state.

The earlier standalone recovery mutations and identity-only recovery mutations
remain decodable for evidence compatibility. They are legacy evidence-only
seams and cannot advance an identity once authenticated history is installed.

`AdvanceLocalIdentityHistory` commits both sealed records with three fresh
nonce claims. It compares the retained manifest and history digests and
requires the same local device and the next manifest generation. Transaction
tag 46 carries both predecessor digests, followed by the successor identity
and history records. The current-state snapshot uses the existing history
encoding. The endpoint checks the signed revocation before requesting the write.

`LocalOlmAccountRecord` retains one endpoint-sealed mutable account/issuance
ledger, at most 64 KiB of ciphertext, separate from immutable identity-role
bootstrap. `AdvanceLocalOlmAccount` requires an already installed matching local
identity/history, exact account revision `0 -> 1` or `n -> n+1`, and a fresh
state nonce claimed in the same global generation-CAS transaction. At most one
account advance is accepted per transaction; nonce ownership cannot alias another
consumer. There is no removal/import mutation for this device-local record.
Recovery history advancement retains it unchanged, while recovery to another
device neither clones nor replaces the source's account/OTKs.

Transaction tag 29 encodes expected revision, identity/device commitments,
successor revision, bounded ciphertext and nonce. Snapshot extension marker 3
retains that record only after identity marker 1 and history extension 2. Older
tags and snapshots without the record remain byte-identical; older readers
reject the new extension rather than discarding it. This is an evidence-format
extension, not a migration or stable production storage-compatibility promise.

The v1 structured transaction codec is fixed-width, deterministic, strictly
decoded, and bounded to 8 MiB per transaction. Its derived store tip commits to
the profile, expected generation/writer/tip, ordered mutation set, and every
sealed byte. The Linux evidence backend can replay these transactions, but the
codec itself makes no durability claim.

The separate canonical current-state snapshot codec is bounded to 64 MiB and
strictly reconstructs all derived ownership indexes. Snapshots with no new
history/recovery extension retain their prior exact markerless or marker-1
encoding. Extension marker 2 appends coupled identity history, pending/retired
offer state, catalog and contact pins, and exact recovery results; it may appear
directly when a fresh target has a pending offer but no identity. A
crypto-erasure mutation
removes the retained content ciphertext and wrapped per-object key before the
next snapshot is encoded, while a minimal encrypted tombstone prevents later
content import. Initial tombstones are always `LocalErased`; later cooperative
states must follow the explicit monotonic state machine. This is logical
encrypted-state evidence, not a claim about screenshots, exports, filesystem
snapshots, independent backups, or an uncooperative recipient.

The repository validates identity generation/predecessor shape, exact-next
advances, identity/history coupling, nonce ownership and separation, offer
writer binding, recovery batch completeness, contact-history compare-and-swap,
replay, and transaction coupling. It cannot decrypt or cryptographically
validate endpoint-owned manifests, histories, selections, catalogs, or private
role-key bundles; the nondefault endpoint evidence layer performs those checks
before constructing a transaction and after restoration. The current
source-account initialization and target private-key unlock paths are evidence
fixtures, not production account lifecycle APIs.

`RepositoryContractModel` is a deterministic non-durable reference model. It
never reports `LocalDurable` and is not a plaintext fallback. The platform
`SecureRepository::open` entry point remains closed; native SQLCipher 4/Linux
Secret Service work lives behind a separate evidence crate and still lacks the
review, full crash campaign, platform policy, and packaging authority needed
for promotion. Production send remains disabled.

### Automatic carrier retry reservations

`ReserveCarrierRetryV1` (transaction tag 45) consumes an automatic scheduling
reservation for one already retained original or later attempt. The optional,
ordered snapshot extension 14 stores its operation/sequence, reservation count,
last observed carrier-call revision, trusted observation time and next due time.
Absent retry state adds no bytes to older snapshots. Older readers reject the
new tag; this is not a downgrade-compatible migration promise.

The request compares the exact previous count and current call revision under
the transaction's anchor. It is a singleton transaction and never creates a
carrier claim, receipt, ciphertext, attempt or dispatch capability. The native
scheduler must authenticate source and custody first, persist the reservation,
then acquire a fresh ordinary carrier-call claim before I/O. A cancelled or
crashed preparation consumes budget; reading a stored reservation cannot resume
that invocation or take over an abandoned in-flight claim.

Each attempt permits at most 32 automatic reservations, including its initial
submission. The delay after each reservation starts at 1,000 ms, doubles, and
caps at 60,000 ms. Reservations and deadlines survive restart; there is no
budget-reset or time-based eviction operation. Checked addition rejects clock
overflow, and an observation before the persisted next-due time refuses. The
caller supplies trusted time; these records are not clock attestations.

Only an initial, unexpired, unclaimed intent can select Submit. An uncertain
attempt can select Reconcile, including after expiry; neither an error code nor
time passage proves nonacceptance. In-flight, superseded and terminal attempts
refuse a new automatic reservation. Existing explicit manual reconciliation and
cancellation use their original journal rules and are not disabled by automatic
budget exhaustion. No carrier acceptance becomes a verified device ACK.

There is at most one retry record per bounded retained attempt. Decoder tree
allocation, source cloning, staging growth and pristine-store checks include
this map. Model/codec checks do not establish native scheduling, background
wakeups, power-loss durability or the offline-delivery acceptance journey.
