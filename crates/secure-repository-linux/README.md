# Wobbegong Linux secure repository evidence backend

This crate stages the Linux-native SQLCipher 4 and Secret Service boundary for
testing. It accepts only already-sealed values or canonical opaque repository
transactions, uses an encrypted Secret Service session, keeps a file writer
lock and a cooperative per-handle session-bus reservation, authenticates the
database anchor, and reconciles interrupted
anchor updates before permitting another write. Anchored structured histories
use a bounded authenticated canonical current-state snapshot. A pending
two-phase commit may retain the prior and candidate snapshots; finalization
securely deletes the superseded row. Rollback deletes the candidate only when
the external write is not unresolved.
Schema-v1/v2 structured transaction histories are strictly replayed once and
atomically compacted to current snapshot state. Opaque and structured
histories cannot be mixed.

Internal database schema 5 retains one exact root-write uncertainty record before
dispatching a Secret Service replacement, including Creating-to-Ready promotion.
Caller disappearance, cancellation, a generic service error, and observing the
old root alone cannot authorize rollback. Reopening preserves the candidate unless
the exact expected effect is observed or the qualified terminal-recovery path
below succeeds. A record may also be cleared when
the original local call proves dispatch never began. No timeout or override clears
uncertainty; an effect that never becomes observable can leave recovery unresolved
indefinitely. Legacy schema 1–3 pending state with only the old root visible is
refused before migration. Clean or already anchored legacy state can migrate.
Schema 4 migrates transactionally while preserving its pending roots and leaving
new attempt/witness fields NULL. Schema 5 reserves bounded witness fields for the
recovery integration. The reader authenticates non-NULL witnesses with a separate
key derived from repository anchor custody, path binding and profile, and checks
exact roots, attempt and reviewed backend identity before next-root cleanup.
On the reviewed backend, the producer obtains a process handle from the broker
on its retained owner-bound connection, verifies process and file/mapping identity,
and persists a sealed attempt before dispatch. It revalidates admission before
polling the mutating call. Unsupported admission retains NULL evidence and the
original conservative uncertainty behavior. Authentication alone does not prove
writer termination. Terminal recovery additionally requires a whole-process
terminal/absence/incarnation observation in the original boot and PID namespace,
then a fresh admitted replacement owner on the same bus and a new root read.
The key, custody, path and lifecycle material must remain unchanged. The final
transaction rechecks the complete pending row and metadata, and commits journal
removal together with candidate rollback or finalization. Live or unobservable
writers, changed contexts, unsupported replacements and legacy NULL witnesses
remain unresolved. This implementation still requires fresh native qualification.
Migration refuses unexpected objects attached to the uncertainty table and does
not remove or repair them. Migration never invents terminal authority.
Encrypted Secret Service sessions now address a broker-resolved unique owner,
including child collections, items, sessions and prompts. Owner replacement during
session setup refuses access; stale proxies cannot silently dispatch to a new owner.
The vendored oo7 source, MIT license, patch and file hashes are retained under
`third_party/oo7-0.5.0` at the repository root. Backend admission is restricted to the reviewed file/mapping identities; it is
not memory attestation.
This does not establish malicious-service, same-UID rollback, physical durability,
installed-keyring, or production recovery guarantees.

Evidence tests cover exact restart reconstruction, legacy compaction,
crypto-erasure canary removal from retained snapshot bytes, and both sides of
an interrupted deletion anchor update. These are logical SQLCipher-state
checks. They do not prove physical-media purge, filesystem-snapshot deletion,
backup deletion, full kill-point coverage, or resistance to a hostile same-UID
process.

This is not a production enable path. `PRODUCTION_UNLOCK_ENABLED`,
`LOCAL_DURABILITY_REPORTING_ENABLED`, and `PRODUCTION_REMOTE_SEND_ENABLED`
remain `false`; successful evidence commits must not be presented as
`LocalDurable` to a client. Non-Linux targets compile the same public seam and
fail closed with a bounded `WB-LNX-001` diagnostic.

Diagnostics contain only a stable code, operation stage, and retry guidance.
They never contain a database path, Secret Service item, SQL text, key,
credential, or backend error string.

Confirmed SQLite `SQLITE_FULL` during opaque or structured SQL staging, before
the external anchor is advanced, is `StorageCapacityExceeded` / `WB-LNX-025`
at stage `Commit`. It is not reported as confirmed database corruption.
Other SQL failures keep their existing diagnostics; backend messages are never
used to infer this classification. This code is deliberately not a retry permit:
restore capacity, use a fresh handle to authenticate/reconcile retained state,
and only then explicitly continue a still-pristine initialization or retry the
verified unapplied transaction. A failed endpoint session remains fenced.
After SQL staging or external-anchor uncertainty, `WB-LNX-016` and existing
fencing/reconciliation rules still take precedence. No database or custody key
is deleted or regenerated merely because storage was full.

## Shared native model admission

Native repository create/resume/open and opaque/structured commit now acquire
fixed process-wide reservations before their reconstruction or mutation work.
Four retained-model slots each charge 64 MiB, using the existing source/candidate
clone ceiling. One working reservation charges 512 MiB. That bound covers the
existing 256-MiB original/candidate/validation/encoding phase overlapping the
256-MiB snapshot decoder in SQL staging; reconstruction and transaction staging
fit within it. Concurrent native calls refuse immediately when work is occupied.
This does not wait, evict another handle, grow a pool or renew any deadline.

Reservations are private, non-clonable and bound to the process. Atomic checked
accounting cannot oversubscribe or wrap. Failed acquisition releases only its
own partial reservation. A process change or impossible release underflow fences
the pool without resetting its counters. Capacity keeps `WB-LNX-025`; process/
accounting loss uses the existing fence diagnostic. Its external-change retry
hint never permits reuse of the poisoned pool or an uncertain operation.

Reconstructed models must fit 64 MiB before retention, even if their encoded
snapshot fits the separate format ceiling. This also makes open capable of
refusing an older large read-only store; it does not delete, truncate or recreate
that store. The initial reconstructed candidate is checked before root-write
reconciliation. The model and its reservation travel together through backend
moves, explicit close and cancellation; declaration order drops owned model
storage first. Work reservations remain through awaits and cleanup. The commit
input moves after its guard so cancellation retires the input first. Existing
canonicality, custody, MAC/anchor, SQL transaction and uncertain-commit rules remain.

This bounds the accounted repository models and their bounded Rust working
allocations across participating native backends. It does not account for caller
inputs before polling, escaped sealed-read results, endpoint restored/private
roles, Secret Service/SQLCipher library allocations, stack/allocator internals or
process RSS. It neither changes the separate core attachment pool nor establishes
complete native admission. Joining those scopes and actual native/desktop
acceptance remain required. See the
[verification scope](../../docs/TESTING.md#shared-native-model-admission-2026-10-16).

## Native SQL input bounds

Every keyed connection installs a `SQLITE_LIMIT_LENGTH` ceiling of 64 MiB plus
1 KiB before key/schema queries. A preexisting lower ceiling is never raised.
The extra framing space accommodates the maximum 64-MiB snapshot, 32-byte MAC,
generation and SQLite record header; it does not raise any payload limit.
SQLite applies this limit to strings, blobs and table rows, including reads of
previously stored values. This is not a bound on SQLite's total heap, cache,
query execution, allocator overhead or concurrent connections.

Snapshot and legacy transaction inputs are borrowed from their live SQL row and
checked against their exact nonempty 64/8-MiB payload limits before decoding.
Opaque replay hashes a borrowed, size-checked value; sealed reads make only the
final bounded `SealedState` copy. Metadata uses fixed 16/32-byte arrays, and
version/journal/integrity queries compare borrowed text without collecting it.
Snapshot MAC verification still precedes decoding and the restored anchor must
still match. Wrong SQL types, field sizes and malformed data continue to refuse.

Repository `CapacityExceeded` during decode, commit preparation, or legacy replay/
compaction now reports `StorageCapacityExceeded` (`WB-LNX-025`) at the original
operation stage. Other repository failures keep their malformed-input diagnostic;
SQL classifications are unchanged. Legacy replay applies the same 16-MiB retained
transaction, 64-MiB clone and 256-MiB staging ceilings as new commits. Compaction
uses the existing 256-MiB snapshot working bound before SQL mutation. All original
generation, canonical-tip, semantic and anchor checks remain mandatory.

None of these refusals authorizes retry, anchor replacement, store recreation or
production enablement. Retained/restored models, other SQL/custody buffers and
concurrent work still need shared admission. See the
[local boundary verification](../../docs/TESTING.md#native-sql-input-bounds-2026-10-16).

## Opt-in native profile registry

Linux-only `profile-registry-evidence` adds `NativeProfileRegistryV1` and
`NativeProfileAttachmentV1`, an internal configuration owner and selection lease,
not an admitted GUI API or native operation dispatcher. Default builds omit
these types; `PROFILE_REGISTRY_RUNTIME_ENABLED` remains false. The only added
dependency is an optional edge to already-locked `rustix` 1.1.4.

The trusted Rust caller supplies up to four fixed slots, each containing a
`NativeRepositoryConfig` and an explicit `ProfileSlotIntentV1`: `CreateNew`,
`ResumeInitialization`, or `OpenExisting`. Registration consumes and privately
retains the exact configuration; it returns only configured ordinals and minimal
selection descriptions, never paths, handles, keys or configs. A missing target
never implies creation or restore. The same repository schema/wire profile may
be used by distinct slots; duplicate custody handles, database aliases and
reserved `.lock`, `-wal`, `-shm`, `-journal` sidecar collisions refuse.

One process-local registry admits at most four thread-bound attachments. A slot
has at most one selected attachment and an attachment at most one selected slot.
Switching releases its old lease before checking the new selection; `Busy` or
`InvalidSlot` does not restore it. Capacity refuses without eviction or ID reuse.
Registry loss revokes every selection and drops retained configuration state;
stale attachment objects keep the singleton reserved until dropped. This is not
global multi-process repository serialization or a native cleanup acknowledgment.

Paths have a 4,096-byte and 64-component bound, with no lexical normalization,
symlink traversal or content reads. Every ancestor, the private parent and any
existing target are descriptor-pinned and rechecked against a fresh complete
walk. Ancestors must be root/current-user owned and not group/other writable,
except root-owned sticky directories; the final directory is current-user 0700
and the existing file is current-user 0600, regular and single-link. Unmapped
overflow owners are not assumed to be root. Process/real-effective credentials,
trusted procfs mount/user namespace identities and root continuity are checked.
The registry holds its owning thread's procfs namespace directory and resolves
the current mount/user entries afresh on every check. An explicit thread fence
prevents consulting that directory from another thread; namespace identity
results are never cached as evidence of continued validity.
No set-ID context is admitted. Observed loss fences all attachments.

Descriptor and traversal counts are bounded, not filesystem syscall latency.
Each slot holds at most 64 ancestor descriptors plus parent/file descriptors.
The shared scope also holds root, mount/user namespace and namespace-directory
descriptors. Revalidation checks held descriptors and freshly resolves named
edges without rebuilding a temporary descriptor walk. Network/FUSE filesystems,
hostile same-UID/root/procfs, in-place content changes, authenticity and physical
key/data separation are not proven safe by these metadata checks. The trusted
launcher/provenance admission still needs review.

With this feature alone the originally observed present/absent state is fixed:
creation, disappearance or restore/replacement after registration revokes it.
No database is opened through SQLCipher, keyring unlocked, file created,
configuration exported or native operation performed by the registry/selection
API. The separate owned creation feature below is the only new absence-to-file
transition; it is not a restore rebind. Human-auth providers, issued client profile
references, lifecycle ownership/cleanup and operation joins remain separate work.
See the [admission contract](../../docs/SECURE_CLIENT_ADMISSION_CONTRACT.md#trusted-profile-selection)
and [executed tests and limits](../../docs/TESTING.md#native-profile-registry-2026-09-10).

### Selected existing storage

The separate, default-off `profile-open-evidence` feature adds
`NativeProfileAttachmentV1::open_selected_repository(deadline)` for trusted Rust
endpoint code. It takes no replacement configuration, filename, custody handle,
password result or caller permit. The existing selected slot must explicitly be
`OpenExisting`; legacy stores without endpoint wrapping keys refuse. Opening
does not create, initialize or repair missing custody and does not authenticate
the stored endpoint identity or a person.

Invocation reserves the exact registry/attachment/selection and caps the original
opening deadline at 30 seconds. Only one repository/opening may retain that lease.
Unpolled cancellation releases the reservation without native effects; failure or
cancellation after starting native work fences the registry. Successful opening
ends that opening clock but retains ownership checks at native custody/read/write
boundaries. The endpoint must separately enforce fresh-auth, session/source, idle,
private-output and cancellation deadlines.

Closing the registry/attachment, or deselecting/switching while its repository
is retained, fences access. Other configured slots retain their own leases and
all pins remain checked. Drop the repository before changing selection. Its native
resource fields retire before the lease, but Drop is not an acknowledged D-Bus
cleanup result; subsequent attempts still face the existing nonqueued writer and
custody reservations. Already returned values and cached anchor/recovery metadata
cannot be revoked. These are cooperative in-process checks, not protection from
a compromised OS or trusted Rust caller.

The normal launcher, selected lifecycle facade and core Unlock completion are
unchanged. This API is a storage building block, not an application unlock path,
GUI operation, authentication receipt or production enablement. See the
[selected-open evidence](../../docs/TESTING.md#selected-profile-custody-opening-2026-09-17).

### Weak attachment observation

`NativeProfileAttachmentV1::observe_lifetime` returns a
`NativeProfileAttachmentWatchV1` containing only weak registry ownership and
the exact nonreused internal attachment identity. `observe` returns bounded
configured ordinals and selection metadata; `observes_owner` checks the actual
owner, not a caller identifier. Neither exposes configuration or establishes
native, display or human authorization. A watch does not keep the singleton or
selection lease alive. Expected stale-owner absence refuses that watch without
revoking unrelated attachments; actual registry/scope/topology loss still fences
the registry. Diagnostics remain redacted.
[Integration evidence](../../docs/TESTING.md#endpoint-owned-profile-selection-2026-09-11).

### Owned empty-repository creation (2026-09-16)

The separate `profile-creation-evidence = ["profile-registry-evidence"]` feature
adds consuming `NativeProfileAttachmentV1::create_repository(slot, deadline)`.
An unselected owner may reserve one explicitly configured `CreateNew` slot and
drive the fixed custodied SQLCipher/Secret Service creation path. This is a
low-level Rust prerequisite for a future authenticated core, not a GUI command,
fresh-human approval, installed endpoint identity or production permission.
Existing profile-lifecycle and normal launcher features do not enable it; only
the separately selected initialization feature below adds that composition.

Only the backend's still-held exclusively created file can replace the absence
pin, once. Its identity, private mode, single link, original parent/ancestors,
process/namespace scope and every other configured slot must still match. No
public callback, path-only refresh, configuration, raw repository or key is
exported. Competing owners cannot select a creation in progress; unrelated
unchanged slots can continue. Unexpected ordinary file appearance still revokes
the registry and cannot be repaired by a later creation witness.

Success waits for SQL connection close, writer-lock retirement and checked
cooperative bus-name release before returning the same unselected attachment.
The slot becomes `ResumeInitialization`, not `OpenExisting`: an empty custodied
repository is not first-device identity initialization. Observations remain
minimal and content-free. Started cancellation, stale pins, registry loss,
expired deadline or uncertain release closes the registry and retains uncertain
database/custody state for explicit reconciliation; it never deletes or retries.
Dropping an unpolled future performs no native operation.

The original caller deadline is capped at 30 seconds from method invocation.
Checks occur at cooperative native boundaries and before root creation/promotion
writes, after their asynchronous setup. Already-sent service requests cannot be
recalled; filesystem/library work is not hard-real-time preempted. The caller
must drive or cancel the owned future. No namespace atomicity, hostile same-UID
protection, keyring unlocking or physical erasure guarantee follows.
See [tests and limitations](../../docs/TESTING.md#owned-profile-repository-creation-2026-09-16).

### Explicit owned pending-creation recovery (2026-09-16)

The creation evidence feature also provides
`NativeProfileAttachmentV1::resume_repository_creation(slot, deadline)`. It
consumes an unselected `ResumeInitialization` owner and requires its original
pending, path-bound generation-one custody root, including existing wrapping
keys. Only pinned absence or the exact pinned fully initialized empty database
can resume. It never replaces missing custody, reinitializes a partial file,
refreshes an existing inode pin or accepts a ready root as a fallback.

The same owner, original deadline, slot lease and native cleanup checks cover
the operation. Success returns unselected `ResumeInitialization` intent; it
does not itself install an identity or authorize private output. The endpoint's
fixed `resume_native_profile_creation_v1` then performs first-device genesis and
authenticated restoration under the same deadline. Its configuration owner's
explicit `ResumeCreation` operation publishes `open-existing` only after that
whole flow and native retirement succeed. Ready-empty initialization and
installed-identity reconciliation remain separate explicit choices.

No new feature/default, production gate, GUI command or human-authentication
provider is enabled. Errors retain uncertain state and fence ownership; there
is no automatic retry. A refused promotion can already have stored a ready root;
it must not publish endpoint success, and a subsequent pending resume refuses
that root. Exact pre/post reads detect observed inconsistency, not transactional
rollback or a malicious custody service. See the [recovery evidence](../../docs/TESTING.md#owned-pending-creation-recovery-2026-09-16).

### Owned first-device initialization (2026-09-16)

The separately opt-in `profile-initialization-evidence = ["profile-creation-evidence"]`
feature adds `NativeProfileAttachmentV1::open_initialization(slot, deadline)` and
the opaque `NativeProfileInitializationStoreV1`. It consumes an unselected owner
and reserves only an explicitly configured `ResumeInitialization` slot whose
exact pinned file is already present. The opened repository must be pristine
schema/wire profile 1:1 at generation one; installed identity, pending/foreign
state, absence, substituted topology or uncertain custody cannot become genesis.
Normal authenticated backend reconciliation still applies when opening retained
state; this API is not a generic creation-resume or restore/rebind operation.

The owner keeps the actual native backend, original path/scope checks, exclusive
slot and original deadline together. It exposes no raw configuration, repository
or key getter. Its synchronous `with_endpoint_wrapping_keys` callback is for
trusted endpoint Rust code, just like the existing low-level repository seam;
Rust callers can copy borrowed keys, so this is **not** a plugin sandbox or an
authentication-provider API. Callback effects must stay staged until the whole
call succeeds. Cancellation and reentrant revocation discard the result and
fence the registry even when the caller retains the store object.

`commit_initialization` accepts only one canonical, current-anchor transaction
with four nonce claims followed by an identity-with-history installation. The
shape classifier is not cryptographic validation. `finish` requires a completed
generation-two installation, current custody and checked SQL/writer/bus-name
retirement before returning the same unselected owner with `OpenExisting`
**storage intent**, not an unlocked session or verified human identity.

The endpoint's separate `native-linux-profile-initialization-evidence` feature
composes fixed `create_native_profile_v1` and `initialize_native_profile_v1`
operations. They use existing OS entropy/first-device cryptography, commit under
the actual owner, authenticate restored roles using actual custodied keys, and
check the generated identity/device before dropping private roles and returning
ownership. No caller provider, supplied keys, success flag or receipt substitutes
for that work. The independent native test reopen checks persisted identity.

The original total deadline remains capped at 30 seconds from invocation, across
both creation and initialization. Checks remain cooperative; already-sent native
requests cannot be recalled and blocking filesystem/library work is not forcibly
preempted. Failure retains uncertain state without retry, deletion, regeneration
or pin refresh. A possibly committed identity requires explicit authenticated
reopen rather than repeated initialization.

The intent change is in memory: no installed configuration is rewritten, GUI or
native-lifecycle command is enabled, or fresh-human/private-output permission is
issued. Normal launcher features and all production gates remain unchanged.
See [executed checks and remaining limits](../../docs/TESTING.md#owned-profile-identity-initialization-2026-09-16).

### Owned identity reconciliation (2026-09-16)

The same opt-in feature now adds
`NativeProfileAttachmentV1::open_identity_reconciliation(slot, deadline)` and
`NativeProfileReconciliationStoreV1`. This is the explicit existing-identity
counterpart of pristine initialization: only an unselected, ready, pinned
`ResumeInitialization` slot is admitted, and the storage owner has no transaction
or creation API. Missing or empty state refuses instead of retrying genesis.
Existing native journal recovery may resolve its original pending transaction;
this is not a guarantee of byte-for-byte read-only filesystem access.

The owner retains the original scope/topology checks, exclusive slot, native
custody and invocation-capped deadline. Borrowed key access has the same trusted
Rust and cancellation/reentrant-revocation contract as initialization. Its
storage-only finish requires an existing identity/history and native retirement;
neither structural presence nor native storage authentication validates endpoint
ciphertext. The endpoint's fixed `reconcile_native_profile_v1` additionally restores
the actual roles and authenticated history using custodied keys, retires private
roles, and only then finishes. No external success receipt or new keys are used.

Success returns the same unselected owner with in-memory `OpenExisting` intent.
The original initialization finish still requires its own single generation-two
genesis; reconciliation can preserve a later existing store generation without
advancing it. Neither route rewrites installed configuration, performs a human
ceremony, grants private output or enables a normal-client command. An incomplete
empty creation still needs its distinct explicit continuation. See the
[interruption and refusal evidence](../../docs/TESTING.md#owned-initialization-reconciliation-2026-09-16).

## Explicit creation reconciliation (2026-09-06)

Creation is an evidence protocol with explicit intent, not a distributed atomic
transaction and not first-device identity creation:

| Operation | Required retained state | Result |
| --- | --- | --- |
| `create` | Missing root and absent database | Write pending root, exclusively reserve database, initialize/validate, then confirm ready root |
| `create_custodied` | Missing root and absent database | The same explicit protocol, with three independent endpoint wrapping keys in a versioned root |
| `resume_creation` | Pending root and absent database | Explicitly finish the interrupted creation |
| `resume_creation` | Pending root and authenticated, exactly initialized empty database | Validate and confirm ready root without reinitialization |
| `open` | Ready or legacy root and valid database | Existing anchor/history reconciliation; pending roots are refused |

Ordinary `create` roots use the internal, exact 161-byte format `WBGSLX02`: the existing
database key (32), anchor key (32), keyed path binding (32), big-endian generation
(8), writer epoch (16), and tip (32), preceded by the eight-byte magic and
followed by one lifecycle byte (`0` pending, `1` ready). Pending roots require
generation one; their initial tip binds the requested profile and writer epoch.
The independently generated database and anchor keys must be nonzero and
different. No endpoint wrapping material or user content is added to this item.
The existing fixed Secret Service lookup attributes remain unchanged; neither
the path nor the lifecycle is added to observable lookup metadata.

Exact 160-byte `WBGSLX01` records keep their original encoding and ordinary-open
behavior. They are not migrated or treated as creation permits. An orphaned
legacy root is deliberately **not** resumable: its former generation-one state
does not establish a recorded pending-creation intent. Old binaries cannot read
new roots; this internal format is not a secure-v1 interoperability schema.

The new database path is reserved with `create_new`, mode `0600`, and no-follow;
SQLite opens without `OPEN_CREATE` and with `SQLITE_OPEN_NOFOLLOW`. Resume never
truncates, chmods, removes, or initializes an existing file. Zero-length,
partially initialized, foreign, corrupt, nonempty, or mismatched stores are
refused and retained for an explicitly reviewed recovery decision. Read-only
validation checks the exact four creation-table definitions, absence of other
objects, profile, authenticated initial anchor, empty histories, and absence of
a pending commit. The file and parent directory are synced before root promotion.
This ordering alone does not prove physical durability.

Root creation is read back through unique-item lookup. Promotion checks exact
pending bytes before writing, allows only the pending-to-ready marker change,
and confirms exact ready bytes afterward. `WB-LNX-022` denotes conflicting
intent; `WB-LNX-023` denotes incomplete/uncertain creation. Neither authorizes a
blind retry, new identity, deletion, or replacement. If an uncertain promotion
actually installed the ready root, ordinary `open` can validate it; explicit
resume rejects a ready root. A returned backend proves neither an initialized
endpoint identity nor `LocalDurable`.

The subsequent custody implementation adds same-handle exclusion across paths
for cooperating clients on one session bus, pins the observed service owner,
and revalidates the complete root before protected work. Secret Service still
has no CAS: late nonparticipating duplicate-item races, hostile same-UID path
replacement and service interposition are not ruled out. Pending markers are
not a monotonic counter outside Secret Service. The backend adds no automatic
orphan cleanup, collection unlock prompt, local key file, passphrase fallback,
or production enable path.

The creation tests include synthetic root/database cuts, temporary-file
SQLCipher restart checks, strict formats, schema mutation, wrong keys/profiles,
file/link/permission refusal, and exact root-transition checks. The explicitly
opted-in `live_explicit_creation_resume_when_requested` test exercises encrypted
Secret Service pending/ready lookup under the existing isolated native CI
harness. A default local test run returns before that test's keyring operations;
configured coverage is not evidence that those operations ran.

## Endpoint custody and first-device sessions (2026-09-06)

`create_custodied` writes an exact 257-byte `WBGSLX03` root, retaining the v2
fields and adding distinct pickle, private-state, and content-wrapping keys.
All five key roles are independently generated, nonzero, and pairwise distinct.
Legacy v1/v2 encodings remain unchanged and are not silently migrated.
`with_endpoint_wrapping_keys` validates the exact root, lends keys to a trusted
synchronous callback, drops its owned root, and revalidates before returning
the staged result. Missing endpoint custody is bounded `WB-LNX-024`.

Anchor commits preserve custody and fence the live backend immediately after
SQL staging, before awaiting Secret Service. Cancellation or ambiguous writes
require fresh authenticated reconciliation. The evidence-only
`NativeFirstDeviceSessionV1` connects this boundary to explicit fresh creation,
existing-identity unlock, ready/pristine initialization continuation, lock, and
freshly checked public manifests. It does not expose private signing or sending.

See [native custody evidence](../../docs/NATIVE_CUSTODY_EVIDENCE.md) for exact
formats, APIs, same-bus and same-UID limits, isolated test commands, and remaining
gates. The new native/fault-service/SIGKILL tests are compiled and configured,
but could not run in this socket-restricted environment. Local OS custody is
not physical key/data separation; idle OS lock/suspend integration and the
complete crash/refusal/restore campaign remain open.
