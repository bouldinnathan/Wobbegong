# Wobbegong carrier host

This crate provides a versioned request dispatcher requiring a durable journal
in front of submit, cancel and reconciliation calls. The backend is not owned
by this crate: its standalone tests use in-memory models. The separate native
endpoint now has an evidence-only encrypted-repository dispatch bridge; see the
[native bridge evidence](../../docs/TESTING.md#native-owned-async-carrier-bridge-2026-09-09).

`SubmitIntentJournalV1` first retains the exact five-field sealed submission.
Before external I/O, `begin_external_call` atomically checks an opaque
store/operation/revision/writer snapshot and records uncertainty. Completion
uses the matching one-call token; stale or foreign completions cannot overwrite
later work. These methods are required, with no unfenced compatibility default.
An uncertain claim permits no adapter call. An uncertain completion never
restores ready state or authorizes blind retry.

An uncertain cancellation has its own fence: subsequent submission acceptance,
storage, expiry or rejection does not establish that cancellation completed.
Only cancellation, too-late or matching irreversible evidence resolves it.
Malformed receipts are rejected, and returned query/cancel errors complete only
ambiguity; neither action clears the durable fence. Abandoned live claims need
exclusive, quiescent recovery; CAS or a timeout alone does not authorize
overlapping I/O.

Snapshots and completion tokens belong to the trusted core/proxy journal seam,
never the isolated carrier adapter or its wire fields. This abstraction grants
no repository, path or key access to a carrier. Receipts remain carrier-only
evidence, never recipient acknowledgement or deletion guarantees.

The crate opens no socket and enables no production remote transport. QUIC and
all production remote-send gates remain disabled. Worker code and its optional
dependencies are absent unless `worker-evidence` is explicitly enabled.

Run `cargo test --locked --offline -p wobbegong-carrier-host` for the dispatcher
and independent bounded model regressions. They cover failed/uncertain writes,
stale/foreign claims, simulated owner loss, cancellation and receipt validation.
These are not OS crash, durable restart or real-network acceptance. The Linux
evidence supervisor below is implemented, but production supervision and exclusive
abandoned-call recovery remain unfinished. The lifecycle queue can now attach
and revoke one managed worker and dispatch fixed retained DM/ACK intents.
The separate secure-endpoint feature supplies the direct native-session proxy.

## Retained cleanup and lifecycle attachment

The default-absent `native-linux-supervised-carrier-evidence` endpoint feature
also provides `ManagedCarrierProxyV1::spawn_in`, returning a non-clone request
handle and a cloneable `ManagedCarrierCleanupV1` observer. A separate local task
owns the admitted worker. Dropped polled startup/call futures poison the handle;
handle/controller Drop signals cleanup without dropping that separate owner.
The task retains repeated cleanup observations even if every observer is dropped.
There is one bounded queue slot, no raw-worker getter and no public task-abort handle.

Keep the same Tokio `LocalSet` and runtime alive **and driven** through cleanup.
`CleanupPending` is not permission to replace a worker or retry a journal claim.
`DirectChildReaped` records only direct-child reaping, not descendant quiescence.
Task/LocalSet loss without that record gives `OwnerLost`; merely ceasing to drive
the runtime can leave stale running/pending status instead. The observer is not
a runtime-liveness detector. Dropping an observation wait never cancels cleanup.

Both lifecycle facades expose `attach_supervised_carrier_v1`. It makes one
authenticated attachment attempt per controller lifetime, with fresh native
custody checks before and after readiness. Lock, idle/operation expiry, caller
cancellation, source loss and controller Drop/shutdown revoke the handle.
Attachment does not unlock, renew idle time, dispatch a message or automatically
replace a revoked worker. Keep the cleanup observer outside controller ownership.
Login1's existing custody acknowledgement still does not acknowledge worker
cessation. Fixed dispatch commands below are wired; combined native custody/
worker acceptance remains open. See [executed cleanup evidence and limits](../../docs/TESTING.md#retained-carrier-cleanup-and-one-use-attachment-2026-09-09).

## Fixed lifecycle retained dispatch

With `native-linux-supervised-carrier-evidence`, both lifecycle facades provide:

- `dispatch_retained_dm_v1(request, operation, kind, now_ms)` selects an original
  operation from an authenticated retained DM. Its bounded queue copy owns the
  text in a zeroizing string; the caller's original copy is not erased.
- `dispatch_retained_incoming_ack_v1(request, kind, now_ms)` selects the original
  queued ACK for an authenticated incoming receipt. Only fixed-size opaque
  receipt/peer/route context is copied into the queue.

`kind` is the fixed submit/cancel/reconcile enum; `now_ms` is trusted coarse time.
Neither method accepts raw carrier bytes, a caller proxy, keys, a repository or
a journal claim. Both use the previously attached managed worker and the existing
first/recovered native `dispatch_retained_v1` boundary. Source authorization,
exclusive custody, original-attempt checks, claim/call/completion transactions
and final fresh custody stay in that boundary. The same bounded lifecycle queue,
revision/epoch/deadline checks and final publication fence apply. Dispatch never
implicitly unlocks, renews idle time, creates an ACK or ratchets a new message.

`InFlight` remains an unresolved retained state, not a failed send to retry.
A terminal worker is released to its separate cleanup owner after preserving
the native result. No automatic replacement occurs. A rejected/lost publication
may follow a durable update; inspect retained state rather than assuming no
effect. Receipts remain carrier-only observations, never recipient delivery.
This is implemented evidence-only wiring, not completed combined native
custody/repository/worker acceptance or a production transport. See
[dispatch evidence and remaining acceptance](../../docs/TESTING.md#fixed-lifecycle-retained-dispatch-2026-09-09).

## Supervised native-session proxy evidence

The secure-endpoint feature `native-linux-supervised-carrier-evidence` adds
`SupervisedCarrierProxyV1`, implementing the native `TrustedCarrierProxyV1`
with the fixed worker supervisor. It is absent from default and ordinary native
endpoint builds. The native session retains custody and the durable journal;
the proxy receives only opaque carrier submit/cancel/reconcile arguments.

`TrustedCarrierCallV1::Completed` means the trusted local invocation returned,
not that remote effects stopped. An authenticated correlated worker error is a
completed, possible-effect result. IPC/startup/deadline/terminal-state failures
return `Unresolved`, even after direct-child reaping. Native dispatch verifies
the original live claim and leaves it exactly `InFlight`, without a completion
transaction. Reopen, a replacement proxy or another cleanup observation cannot
make that operation eligible for submit, cancel or reconciliation.

This is a source-level change to the evidence-only proxy trait, not a stored
format change: existing trusted implementations must explicitly distinguish
completed errors from unresolved invocation lifetime. Never blindly wrap a
timeout or uncertain process failure as `Completed`.

For the direct proxy, keep it outside polled startup/dispatch/shutdown futures.
Retain it on `CleanupPending` and keep driving its runtime; whole-owner Drop is
still only best effort. The managed wrapper above supplies separately retained
cleanup for lifecycle attachment. Login1 custody acknowledgement is not worker
quiescence evidence. Fixed lifecycle dispatch is wired; combined native custody/
worker acceptance and independent endpoint delivery remain open. See
[native proxy results and limits](../../docs/TESTING.md#supervised-native-proxy-and-unresolved-calls-2026-09-09).

## Evidence-only Linux worker supervision

The separate, default-absent `worker-supervisor-evidence` feature adds
`WorkerRuntimeV1`, `WorkerSupervisorV1`, `WorkerDeadlinesV1` and
`WorkerStopObservationV1` on Linux. It includes the encrypted worker interface,
not a production transport or native-owner proxy implementation.

The caller first independently authorizes the exact own-build worker and existing
Bubblewrap digests. `WorkerRuntimeV1::stage_authorized_local_build` consumes their
open files, verifies regular-file/ELF-magic/64-byte-to-64-MiB bounds and digest
equality, and retains read-only descriptors backed by write/grow/shrink/seal-locked
memfds. This is not a full ELF parser or release-signature policy. Matching a
download's own hash is not execution authorization. Staging is synchronous local
I/O: perform it before acquiring native custody or on a caller-owned blocking task.

Within a Tokio runtime with I/O and time enabled, the lifecycle is:

1. `spawn(runtime, deadlines)` returns the live owner synchronously, before any
   startup await. Its startup deadline begins at spawn, not at the first poll.
2. `start(&mut owner)` delivers the private bootstrap and authenticates readiness.
   Keep the owner outside this future so failure/cancellation cannot lose its
   cleanup handle. Duplicate or late startup is terminal.
3. `request(&mut owner, request)` performs one bounded, correlated encrypted call.
   Partial I/O, malformed input, deadlines and dropped polled operations poison
   the session; there is no frame retry. Typed carrier errors remain possible-
   effect outcomes. Close/session-budget exhaustion also requires successful
   direct-child exit and output EOF before publishing the final reply.
4. `shutdown(&mut owner)` requests termination and awaits direct-child reaping
   within the cleanup budget. `CleanupPending` retains a terminal owner for a
   later cleanup observation. `DirectChildReaped` is not descendant quiescence.

Budgets are nonzero and at most 60 seconds each; defaults are startup 5 seconds,
request 10 seconds and cleanup 2 seconds. Error cleanup can add its own budget.
Timers depend on a responsive runtime/OS; synchronous process creation is not
hard-real-time bounded. `abort()` requests direct-child termination without
waiting. Before any wait attempt it also consumes a one-use, fresh process-group
target and requests group termination, covering launcher setup children. This
requires exclusive child-reaping ownership: no foreign `waitpid(-1)`, ignored
`SIGCHLD` or auto-reap policy. The target excludes PID 0/1 and overflow and is
discarded before every wait; no stored/reopened PID can supply it. Group signaling
is not proof of descendant termination. Dropping the whole owner provides only Tokio's best-effort cleanup,
dependent on a live runtime; integrations must retain the owner and await cleanup.
IPC cancellation is not semantic carrier cancellation or journal recovery.

The fixed launch profile executes sealed snapshots, clears the environment and
uses private IPC pipes. A dedicated single-thread branch admits the launcher's
sealed descriptor on fd 2, requires pipe stdin/stdout and refuses any other
inherited descriptor before reading bootstrap or launching Bubblewrap. It then
duplicates executable descriptors above stdio and
restores stderr to `/dev/null` before replacing itself with Bubblewrap. Only
public executable bytes get an explicitly inheritable descriptor, in that child,
for copying into a private read-only `/worker` mount. It never reads the bootstrap.
The multithreaded parent does not create a new inheritable artifact descriptor.

Bubblewrap requests fresh namespaces, disabled nested user namespaces, dropped
capabilities, read-only `/usr`, private `/proc`/`/dev`/memory-only `/tmp`, no host
network and no writable host mounts. The `/lib` and `/lib64` layout is currently
Arch/Manjaro-specific. OS/runtime libraries and the authorization caller remain
trusted. Real worker stderr is discarded, not parsed or logged; only direct
test fixtures use a bounded diagnostic-fault pipe.

`worker-supervisor-test-fixture` separately enables the synthetic fault and
sandbox-canary binaries; neither is part of ordinary supervisor builds.
The bypass launcher exists only in test-compiled source, not the normal library.
Run the fault suite explicitly:

```sh
cargo test --locked --offline -p wobbegong-carrier-host --features worker-supervisor-test-fixture
cargo clippy --locked --offline -p wobbegong-carrier-host --all-targets --features worker-supervisor-test-fixture -- -D warnings
```

See [current confinement evidence](../../docs/TESTING.md#carrier-worker-confinement-canaries-2026-09-09)
and the [earlier supervisor batch](../../docs/TESTING.md#carrier-worker-supervision-2026-09-09).
The current native canary campaign passed inherited-descriptor refusal, normal
close, abort, dropped request/startup and whole-owner drop. Four ready-worker
cases observed a detached, stdout-holding grandchild before the action and no
matching live fixture process before parent exit. Observations also cover the
cleared environment (with Bubblewrap's reconstructed `PWD=/`), private filesystem
view, zero capabilities, `NoNewPrivs`, loopback-only interfaces and empty IPv4
routes. Nested user-namespace creation fails inside and succeeds in a separate
host control. These are fixed own-build tests, not arbitrary hostile-child proof,
IPv6/connectivity acceptance or native endpoint/GUI integration.
General descendant quiescence, resource confinement,
native lifecycle/publication binding and qualified security review remain open.
No exit, timeout or supervisor state can clear a durable `InFlight` journal claim.
Neither fixture nor native experiment supplies production or quiescence authority.

## Evidence-only encrypted worker interface

`WorkerClientV1`, `WorkerServerV1`, `WorkerRequestV1` and `WorkerReplyV1` provide
a bounded, single-flight carrier IPC protocol. The fixed
`wobbegong-carrier-worker-evidence --worker-v1` binary runs the existing
`FileBundleAdapter` on private stdin/stdout pipes. This adapter stages sealed
envelopes in volatile memory; the experiment does not perform durable file
handoff or communicate with another endpoint.

The trusted launcher generates fresh independent directional IPC keys using
OS randomness. Its 88-byte bootstrap is `WBGCIB01`, a 16-byte session identifier
and two 32-byte keys. Deliver it only over a fresh private inherited descriptor,
never argv, environment, logs or a network connection. Bootstrap confidentiality
and the identity of the executable are OS/launcher trust assumptions, not a
remote key exchange. The returned bootstrap must be dropped after delivery.
Endpoint/content keys and repository/journal capabilities never enter this API.
The worker holds its own IPC keys; adapter method arguments do not contain them.
This is not address-space isolation between the adapter and its worker engine,
physical key/data separation or protection from a compromised operating system.

Every subsequent frame uses AES-256-GCM-SIV. Its authenticated header contains
a four-byte big-endian remaining length, `WBGCIF01`, one direction byte, the
16-byte session identifier and an eight-byte big-endian sequence. The nonce is
the direction encoded in four bytes followed by that sequence; directions use
independent keys. Sequence zero is the unique worker-ready response, followed
by exactly correlated request/reply sequences 1–1,024. A session must be replaced
with a fresh bootstrap after that budget. The complete 37-byte header is AAD;
the encrypted payload and 16-byte tag follow it. Header fields remain visible,
and this framing does not hide message sizes, timing or the IPC session link.

Requests support submit, cancel, reconcile, receive, probe, carrier deletion,
health and close; open occurs before the ready response. Payloads use exact
bounded fields and closed numeric tags, reject trailing/noncanonical data, and
carry only the opaque sealed carrier contract. Maximum receive count is eight,
each whole envelope is at most 65,536 bytes, and the complete maximum frame is
524,968 bytes (including the file-import prefix). The stream reader rejects
oversized lengths before allocating a body. Submit checks declared
operation/lane/size support and expiry before the
adapter call. Replies must match the pending kind, operation and receipt evidence,
and may not exceed the requested receive count.

### Explicit file-worker handoff

The nondefault evidence build also supports private request tags 9 (`FileExport`),
10 (`FileImport`) and 11 (`FileReceive`). Existing tags/encodings 1–10 retain
their meanings when adding tag 11; an older worker
rejects unknown tags. Pair matched own-build artifacts, not an assumed network
protocol negotiation. The generic `handle`/`serve_worker_v1` paths explicitly
refuse all three operations. Only `handle_file`/`serve_file_worker_v1` with the concrete
`FileBundleAdapter` enable them; the fixed evidence binary uses that file pump.

Export takes one to eight explicitly selected, strictly ordered operation IDs.
It returns exactly that many matching, unexpired sealed candidates, without
marking Stored/Irreversible or changing cancellation. A trusted endpoint must
compare every returned submission with its authoritative outbox before encoding.
Import takes one to eight strictly ordered **untrusted** sealed submissions and
current time, staging that batch atomically or refusing it without additions.
Its per-item Imported/ExactDuplicate dispositions are volatile carrier evidence,
never endpoint receipt, ACK credit, authenticity or durability.
`FileReceive` takes one to eight strictly ordered unique inbound operation IDs
and returns exactly those unexpired entries without consuming them. Missing
members refuse the whole selection. It is not the generic non-consuming prefix
receive; later staged messages remain explicitly selectable. Reply kind, count,
order, IDs and expiry are correlated, and the native endpoint additionally
compares the whole returned submission with its authenticated input.
Time checks use the caller-supplied value, not an authenticated clock. Staging
and deduplication disappear with the worker; endpoint replay protection must
remain authoritative across worker replacement and repeated imports.

The endpoint can use the separate `WBGF` codec to authenticate exported/imported
bundles. Its authentication key never crosses worker IPC, and no new safe-code
constructor fabricates the codec's authenticated-entry permit. IPC conveys only
sealed submissions, opaque operation IDs, bounded time and closed dispositions.
There is no filename/path or filesystem API. Physical-write/handoff confirmation,
registered schema-14 framing, larger-bundle atomic import, encrypted bootstrap,
actual two-machine delivery and product integration remain
separate work. The worker engine has IPC keys but no endpoint/content/bundle keys;
this is not physical key/data separation.

The separately gated Linux evidence lifecycle can import a single signed DM or
ACK through its attached managed worker. Scoped endpoint authentication comes
before staging; exact readback and a fresh custody check precede atomic native
receive, followed by custody/publication checks. Worker staging and endpoint
commit are not a cross-process atomic transaction. Refused work may leave a
volatile staged candidate; a late refusal may follow a native commit. Reopening
and retrying exact original input reconciles against endpoint replay protection,
not worker dispositions. No production gate or implicit unlock is added.

Authentication, framing, correlation and state errors are terminal. Duplicate,
reflected, foreign-session and replayed frames cannot resume the session. Explicit
key storage is zeroizing, and diagnostics are redacted; this is not a complete
compiler, memory-dump or swap-erasure audit. A malformed adapter result can follow
an actual adapter effect. Neither a typed carrier error nor EOF proves no handoff,
and neither clears a journal fence. Partial I/O must abort the session, never
retry the same frame. `abort()` drops IPC keys but does not stop a worker.

The stream pump is blocking and has no deadline. It belongs in a worker process,
not on the trusted asynchronous executor. The separate Linux evidence supervisor
above adds admitted artifacts and bounded asynchronous I/O/cancellation around
it. Production still needs the outstanding confinement/descendant evidence and
native owner lifecycle/publication binding. A codec state, timeout, PID,
direct-child wait or reopened store is not a worker-quiescence permit.

```sh
cargo test --locked --offline -p wobbegong-carrier-host --features worker-evidence
cargo clippy --locked --offline -p wobbegong-carrier-host --all-targets --features worker-evidence -- -D warnings
```

The process tests run this fixed own-build binary with private pipes and bounded
test deadlines. The additional Linux Bubblewrap experiment requires an explicit
opt-in; ordinary Cargo runs return without executing that one live body. See
[current worker evidence and limits](../../docs/TESTING.md#encrypted-carrier-worker-interface-2026-09-09).
No production worker launcher, network carrier,
platform promotion or independent security-review approval is introduced here.
