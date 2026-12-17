# Owned secure-client protocol evidence

Status: explicitly opt-in implementation, not native GUI admission or production.
Defaults expose only the false session, resource, artifact and child runtime gates.
The `linux-protocol-owner-evidence` feature composes existing encrypted TLS pipes
and canonical command/response/control/hello syntax. No listener, broker, keyring,
native operation, renderer, fresh-authentication or resource authority is added.

Existing command-v1, response-v1, TLS profile and synthetic stdio bytes remain
unchanged. The local plaintext prototype is not connected to this crate.

## Explicit encrypted renderer-startup suite

The separate `linux-renderer-startup-evidence` feature adds explicit
`LinuxProtocolOwnerV1::core_with_renderer_startup` and
`gui_with_renderer_startup` constructors. Both TLS lanes must exchange the new
fixed-suite hello before public renderer setup can begin. The GUI queues one
attachment-bound Report; the core observes it and explicitly queues Accepted.
Ordinary application APIs remain unavailable until local startup completion.
The original five-second protocol deadline includes this exchange. Legacy
constructors/bytes are unchanged and never fall back to or from the new suite.

This is an authenticated peer's setup claim, not GTK inspection, native-source
authorization, private-pixel protection or human authentication. Core completion
means acceptance output drained locally, not that the GUI consumed it. The GUI
completes on checked receipt. Explicit session attachment/GUI adapters now retain
their original outer deadlines through that exchange. Separately selected GTK
and native-driver adapters now compose these methods; installed launcher,
fresh-human and private-output integration remain unfinished.
Production remains disabled. See the
[wire/API contract](../../docs/SECURE_CLIENT_RENDERER_STARTUP_V1.md) and
[scoped verification](../../docs/TESTING.md#encrypted-renderer-startup-protocol-2026-09-13).

### Supervised child and GUI entry adapters

Combine `linux-renderer-startup-evidence` with the existing attachment or GUI
feature to expose explicit adapter methods. No default or legacy constructor
changes its protocol. The attachment selects `require_peer_renderer_startup()`
before any bootstrap progress; it observes `peer_renderer_setup_received()` and
queues `accept_peer_renderer_setup()` only inside its caller's ownership checks.
`Queued` is not completion: ordinary polling stays `Starting` until acceptance
output drains and the owned core is constructed. The original attachment clock
is not renewed by TLS or renderer phases. Child cleanup stays in this owner.

The dedicated GUI uses `from_inherited_bootstrap_with_renderer_startup` or the
separately named trusted-desktop counterpart before toolkit initialization.
`renderer_transport_ready()` permits public setup only. A surface adopting the
peer must require `require_renderer_startup_mode()` before reporting; that check
rejects a legacy, already-reported or application-ready peer. It cannot convert
or reuse an earlier surface's report. `report_renderer_setup()` queues once;
commands remain unavailable until ordinary `poll_once()` returns `Encrypted`.
NotReady/Backpressure retain the same attempt. Current parent, storage and outer
clock checks surround GUI operations; failure/unwind closes the GUI owner.

The own-build `wobbegong-renderer-peer-fixture` requires both explicit renderer
and GUI-test features. It uses no GTK or native service: its report is synthetic
public setup followed by actual encrypted diagnostics and terminal receipts.
Its fixed one-second pre-entry delay is test-only and separates the parent's
earlier deadline from the GUI/protocol clock. No normal launcher delay is added.
See [adapter evidence](../../docs/TESTING.md#supervised-renderer-session-adapters-2026-09-13).

## Encrypted profile lifecycle streams

The optional `LinuxGuiPeerV1` now exposes `consume_observation`,
`with_observation` and `stop_observation` through the same parent/lifetime checks
as its existing view methods. References stay inside the request client; a
borrowed snapshot remains a peer claim, not native authority. Callback failure
or lost ownership closes the entire peer. Installation ACK and stream Stop have
separate correlations; Stop is completed by its exact End, not merely queueing.

An actual own-build child now exercises installation, ACK, passive owner polling,
Stop and Detach against an independent private source. A real selected-source
Lock instead revokes and reaps that child under the existing supervisor policy.
The supervisor requires the original Active observation revision and epoch;
observation plumbing does not authorize it to survive lock. Later update
consumption is covered by real TLS with fixed test records, not native-source
updates through a surviving supervised child. See
[supervised evidence](../../docs/TESTING.md#supervised-lifecycle-observations-2026-09-12).

The optional profile-handoff core now implements the existing `ObserveLifecycle`
install/consume/update/stop grammar. At most two separately owned observations
survive successful installation and its terminal ACK. ACK, release or expiry of
an unconsumed installation retires it without publishing an unknown stream token.
Updates use the shared eight-view limit and three-control budget, coalesce,
and preserve the original pre-native-read five-second capture bound. A same-state
notification still invalidates old snapshots. Stop and profile replacement retire
the exact old sink before an end notice; they cannot retarget a later selection.
Each retained sink and borrowed capture pins the actual attachment selection
revision. Release/reselection of the same ordinal refuses even when neither the
core nor sink observed the intervening empty state; no-op selection remains valid.

`CoreLifecycleObservationV1` and its borrowed capture are bookkeeping APIs for
trusted endpoint orchestration, not native authorization. The endpoint retains the actual
source-bound subscription and checks native ownership around each read and
protocol step. The existing coordinator exposes only nonterminal Locked state;
source loss/fencing closes rather than bypassing its current policy to send a
terminal projection. The supervised driver retains its independent child checks.

The client exposes content-free `PeerObservationEventV1` claims and separate
`consume_observation`, `with_observation` and `stop_observation` methods keyed by
the installation request number. Callbacks do not confer authority. Fixed-size
late-data/end correlation handles the independent encrypted lanes; a new valid
installation delivery can retire known-end tombstones only behind a causally
later consume. Missing-target receipts are not invented end sequences. Original
control deadlines and the global outstanding-control limit remain in force.

This is opt-in implementation, not formal verification, GUI admission or
production enablement. See [current scoped evidence](../../docs/TESTING.md#encrypted-profile-lifecycle-streams-2026-09-12).

## Terminal detach output retirement

In the optional profile-handoff core, completed native-detach bookkeeping and
the exact successful Detach terminal ACK are separate milestones. After that
ACK, every retained request must be retired and every bounded core response
(including the Applied receipt) must be queued before the transport is sealed.
The core then drives only pre-existing output; further commands and controls
remain unread. Checked getters return no new work. All registry/storage checks
and the original completion-derived five-second epilogue remain in force.

This permits the GUI to close after reading its final receipt without the core
mistaking that expected EOF for an immediate live-protocol failure. Pending
write failure, expiry and registry loss still close. Full writes are only local
drainage; they do not prove GUI consumption, child exit or Quiesced. Ordinary
diagnostic attachment driving still returns `SourceLost` at child exit.
[Execution scope](../../docs/TESTING.md#detach-output-retirement-2026-09-12).

## Checked profile child exit

With both existing attachment and profile features enabled on Linux,
`ClientProfileExitV1` represents one local completed Detach/exact terminal ACK,
sealed output fully written and exact owned-child exit zero reaped before the
original deadline. It has no public constructor or duplication/default traits.
`is_profile_retiring` performs no I/O and still requires the live child;
`poll_profile_retirement` drives only sealed output and keeps the original core
and clocks owned through exit. The enclosing native supervisor must recheck its
source before `finish_profile_retirement` rechecks and closes local ownership,
issuing the result once. Premature, repeated, nonzero or expired completion
refuses and retains checked child cleanup.

The native profile driver retires new bootstrap membership queries only after
sealed intake. It drains an outstanding query before final output, retaining
the source/lifecycle fences throughout. This local result is not peer consumption,
descendant cleanup, bootstrap-controller/worker joins, Quiesced, display/human
admission or production enablement. Ordinary diagnostic APIs remain nonterminating.
[Current evidence](../../docs/TESTING.md#checked-profile-child-exit-2026-09-12).

## Opt-in candidate display transcript checks

`linux-display-transcript-v2-evidence` adds allocation-free, stateless
`hash_display_offer_v2`, `hash_display_transcript_v2`,
`verify_display_ready_bytes_v2` and content-free `DisplayTranscriptErrorV2`.
They implement the [candidate v2 exact-byte bindings](../../docs/SECURE_CLIENT_DISPLAY_HANDOFF_V2.md#implemented-byte-binding-checks)
using the existing pinned SHA-256 dependency and bounded contract codec. This
feature does not activate protocol, child, GUI, storage, TLS or OS operations.
It is Linux-gated because its existing dependencies are Linux-targeted; the
implementation itself uses `core`, borrowed byte slices and fixed-size hash state.

The offer hash covers the complete validated Offer. The transcript hash checks
the Reply's kind, exact attachment/grant and computed offer hash, then includes
the exact domain and big-endian-length-prefixed Offer/Reply bytes. Ready checking
additionally compares its attachment, grant and computed transcript digest.
No reencoding, certificate authentication or caller-supplied hash trust occurs.

These functions accept caller-supplied records, not an authorized live handoff.
Consistent forgeries and repeated identical input can pass. Success is not
replay protection, display/provider authorization, descriptor ownership, proof
of mapping, fresh-human admission or acceptance within the original deadline.
These pure functions do not consume runtime Ready records. The separately gated
exchange component below now observes encrypted claims; supervised native
readiness acceptance remains unimplemented. v1 bootstrap/control grammars and
all production gates remain unchanged.

## Opt-in display exchange claim owner

`linux-display-exchange-v2-evidence` adds `LinuxDisplayExchangeV2`, fixed
`DisplayExchangeErrorV2` and `DisplayExchangeProgressV2`. This feature explicitly
activates the transcript helpers, existing protocol clock, local TLS identity
issuer and display-v2 pipe owner; it is not included in other session features
or defaults. It creates no listener, child, display or authority issuer.

`core()`/`gui()` capture one five-second BOOTTIME budget before generating local
keys. `public_identity()` copies only the local root and leaf certificates.
`bind_exchange()` consumes four FIFO endpoints, validates exact Offer/Reply
bindings, matches both local certificates to the correct role's record, pins
the peer certificates from the opposite record and computes the TLS transcript.
Exact record copies are retained in zeroizing owners until close/drop.

`poll_once()` and `wait_once()` retain and check that same clock around active
work; a wait wakes on the original timer and checks it before progressing TLS.
After pairing, only the GUI can queue one exact Ready claim. The core checks it
on encrypted control; malformed, mismatched, duplicate, wrong-direction or
data-lane input closes the exchange. `ClaimQueued` is only local enqueue;
`ClaimObserved` is retained progress, never an admission permit or new receipt
on every poll. A claim does not clear the deadline. Error/unwind/close/drop
retires the owned keys, records, pipes and timer, not an external child/provider.

This component does not send the public records, transfer a fifth display right,
generate an authorized grant, adopt GTK or prove mapping. A caller can supply
consistent unsent records. Its clock starts before **its own** key generation,
not necessarily before earlier parent/child work. No finish, clock/pipe extraction
or command-dispatch API exists pending the concrete supervised join. Keep driving
or close/drop; expiration is checked cooperatively, not by a background thread.
[Executed test scope](../../docs/TESTING.md#display-exchange-claim-owner-2026-09-12).

## Opt-in renderer-side encrypted peer

`linux-gui-peer-evidence` adds `LinuxGuiPeerV1`, `GuiPeerErrorV1`,
`GuiPeerProgressV1` and `GuiCommandQueuedV1`. It supplies the other side of the
owned encrypted attachment, not a GUI toolkit, installed-parent authorization
or native-command permit. It is absent by default; the separate
`linux-gui-peer-tests` feature builds `wobbegong-gui-peer-fixture`.

That fixed test fixture now stops twice under its exact test parent's control:
after encrypted protocol assertions with IPC still open, and after local close
and closed-API assertions. Its driver consumes only pidfd-bound stop events, not
exit/reaping events, and keeps the original test deadline. The positive case
resumes to actual exit zero; a separate control drives the unchanged attachment
against the closed-but-live peer and requires SIGKILL/reaping. Parent-death
SIGKILL is armed and read back before either stop. These rendezvous exist only
in the required-feature fixture, not in the peer library or a normal launcher;
they are neither runtime shutdown nor native admission. See the
[ordering evidence](../../docs/TESTING.md#diagnostic-peer-closeexit-ordering-2026-09-17).

Call `from_inherited_bootstrap(storage)` once in the independently authorized
single-thread peer entrypoint, after exec and before toolkit/thread/other-fd
initialization. It accepts no path, caller PID, certificate, private key or
permission flag. The fixed launch has no arguments, empty environment, cwd `/`,
null outputs and only the credential-bearing nonblocking Unix sequenced-packet
stdin. Bounded descriptor inspection refuses surplus handles before key work.
The validated socket is duplicated into CLOEXEC ownership and stdin replaced
with read-only `/dev/null`, eliminating that bootstrap alias. Post-exec checks
do not attest the loader or close aliases in a hostile parent/other process.

Socket-creation credentials and each public offer must name the actual current
parent and this user's IDs. A retained pidfd, creator credentials and ongoing
parentage are rechecked; no parent process is signaled or reaped. These mechanics
do not independently authorize a same-user launcher, installed binary, display,
session, user ceremony or native operation. A failed entry attempt is terminal
for the process; the caller must exit, not retry through another transport.
Non-root real/effective-ID checks do not attest ambient capabilities or
supplementary groups; the launcher still owes its privilege policy.

The exact existing candidate public offer supplies four distinct validated
pipes and bounded certificates. The peer generates its own private transport
identity after validating that offer, returns public certificates with no fds,
retires bootstrap and completes pinned mutual TLS/suite exchange. Its original
five-second BOOTTIME allowance cannot be reset by creating the TLS/request owner.
Every application command, view and control uses encrypted lanes; there is no
plaintext stdio fallback. Public framing is not cryptographic authentication.

`poll_once` drives progress; `queue_command` assigns attachment/sequence itself.
The other methods forward bounded event, view, retirement and count operations
through the retained request owner. No mutable client/protocol or private-key
export escapes. Parent/clock checks bracket operations; errors and callback
unwind close bootstrap, protocol, views, storage and parent observation.
Callbacks remain cooperative: caller-created copies/effects cannot be erased.
Queued numbers and peer statements do not prove authorization or native effects;
Debug output is redacted. All native commands remain unavailable.

`release_resource(&reference)` also forwards through those same pre/post parent,
clock and client checks. The client owns control numbering, bounded receipt
capacity, original receipt deadlines and replay/kind correlation. Backpressure
consumes no new control number; request references still require terminal ACK.
A resource receipt is not native deletion, deselection, display admission or a
permission grant. GTK's opt-in profile refresh uses it to retire old list names.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-gui-peer-tests --test gui_peer -- --test-threads=1
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-gui-peer-evidence gui_peer::tests -- --test-threads=1
```

[Execution and remaining limits](../../docs/TESTING.md#renderer-side-encrypted-peer-2026-09-10).
Actual renderer/toolkit binding, reviewed display handoff (not ambient selectors),
installed parent/peer/loader provenance, native profile/fresh-human integration
and production admission remain open. Existing Python GTK and C++ Qt synthetic
clients are intentionally unchanged; no framework has been selected.

## Opt-in owned client attachment

`linux-client-attachment-evidence` adds `LinuxClientAttachmentV1`,
`ClientAttachmentProgressV1` and `ClientAttachmentErrorV1`. It composes the
existing core, child, local TLS issuer and pipe components, but does not enable
either helper binary, the endpoint or any production gate. `linux-process-tests`
additionally selects the existing independent peer and confinement helper.

`start(child, storage)` consumes one already-authorized child and attachment
storage, returning cleanup ownership even if initial clock setup refuses.
`poll_once()` drives public bootstrap, pinned mutual TLS/suite exchange and the
existing diagnostic core. Neither the child nor core can be replaced or detached.
`Starting`/`Encrypted` are current transport observations, not native permits.
All profile, unlock and messaging commands remain `Unavailable`.

The parent generates its private TLS identity locally and creates four fresh
nonblocking CLOEXEC pipes. Its private sequenced-packet bootstrap sends public
certificate metadata plus the four peer ends exactly once; `EAGAIN` permits a
later attempt, but a partial/uncertain send refuses. The reply must carry exact
kernel credentials from this live owned child and **no descriptors**. Truncated,
extra-rights, wrong-credential and malformed messages refuse with bounded cleanup.
Only the matched reply can supply public peer pins to the new core protocol.
The public socket is retired before TLS progress; no application data or private
key crosses it. This is core-side candidate implementation; an admitted real GUI
entrypoint and reviewed parent-side trust remain open.

The bounded candidate encoding is the literal domain
`org.wobbegong.client.public-bootstrap.v1`, role byte (1 core offer / 2 peer
reply), nonzero 16-byte attachment, then two big-endian u16 length-prefixed DER
fields (root, leaf), each 1–4096 bytes, with no trailing bytes. The reply echoes
the exact attachment. This replaces the fixture-only domain in the test peer;
it is not a registered application frame or a backwards-compatible production
bootstrap. TLS still verifies possession and the existing certificate policy;
syntax alone proves neither. All application and control records remain encrypted.

One BOOTTIME deadline spans the first validated clock capture through public
exchange, TLS/suite completion and core creation; later TLS clocks cannot restart
its five-second allowance. Initial namespace/timer setup precedes that capture.
Clock/process/time-namespace and child lifetime checks continue after startup.
Polling is cooperative, not preemption or a suspend/erasure guarantee.
`request_stop()` closes local protocol/views/storage before requesting child stop;
`shutdown()` distinguishes checked direct-child reaping from pending cleanup.
Retain a pending owner. Drop is bounded best effort, not a cleanup receipt.

Before any bootstrap progress, `defer_renderer_startup()` can retain the SAME
original deadline through renderer setup. Once the core is encrypted, the trusted
caller may invoke `complete_renderer_startup()` exactly once before expiry.
Completion polls the real core to detect revoked storage/transport, not merely
the outer clock/child handle. Missing deferral, premature/duplicate/late completion,
progressed/duplicate deferral and observed loss fence the owner without discarding
its child. Ordinary nondeferred behavior remains unchanged. This is caller-observed
timing only: no peer message or diagnostic automatically completes it, and it
is not authenticated display readiness or a native/production permit. An
independent supervisor must continue polling while native GTK is blocked.
The endpoint's `drive_owned_attachment_with_renderer_startup` joins a fresh
`NativeRendererStartupRequestV1::channel()` to the SAME continuous driver. Use a
pristine attachment: the joined method defers internally, before membership.
The trusted embedding receives a one-use notification only after membership and
encrypted-core checks, independently observes that same renderer, and calls
`report_complete()`. Success means queued, not accepted: current lifecycle,
core/storage and original-clock checks still precede clock completion. Dropped
requesters/notifications refuse before further protocol work when observed.
No arbitrary caller future/closure runs in the driver. Dropping and restarting
the driver is not a bypass: cancellation stops the attachment. This remains
in-process timing evidence, never display/native authority.
[Joined startup evidence](../../docs/TESTING.md#renderer-startup-lifecycle-join-2026-09-10).

The caller still owes independent artifact/loader authorization, the exclusive
reaper and privilege contract, endpoint-alias discipline, graphical-session and
display admission, and a matching child implementation that independently checks
its parent and creates keys after exec. No promise against compromised root,
kernel, authorized peer or same-user tracing is made. The endpoint's separate
`native-linux-client-attachment-evidence` feature now joins this owner to its
logind guard with `drive_owned_attachment`. `require_unstarted` rejects a
progressed attachment; `process_observation` exposes only rechecked kernel
credentials and a duplicated lifetime-observation pidfd, never a replaceable
child/core or native permit. The driver checks membership before bootstrap and
keeps driving encrypted protocol while later queries are pending. Error or even
unpolled cancellation closes the attachment and retains checked cleanup.
Initial membership now also has independent five-millisecond scheduled checks
of the untouched attachment, original deadline and pinned lifecycle while its
query is pending. These checks do not drive bootstrap; only validated membership
can start protocol work. A three-second individual D-Bus call or nine-second
aggregate query allowance cannot extend the attachment's remaining startup time.
Polling remains cooperative; a blocked `LocalSet` is not preempted.
No real GUI/profile/fresh-auth/native dispatch is enabled.
[Joined execution and limits](../../docs/TESTING.md#attachment-lifecycle-join-2026-09-10).

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-client-attachment-evidence
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-process-tests --test process_diagnostics -- --test-threads=1
```

## Opt-in pinned executable bytes

`linux-client-artifact-evidence` independently exposes `LinuxClientExecutableV1`,
`ClientArtifactErrorV1` and `MAX_CLIENT_EXECUTABLE_BYTES_V1`; it does not enable
the protocol, issuer or process-test feature. `stage_authorized_local_build`
consumes an already-open regular file and an independently authorized SHA-256.
It copies 64 bytes–64 MiB in a fixed 16-KiB buffer using positioned reads,
accepts short reads without disturbing a shared seek offset, and checks ELF
magic, exact observed length and the digest of the actual copied bytes.
No mutable source pathname is reopened. The source reference is retired before
the staged owner is returned.

The copy is a mode-0500 anonymous memfd with verified WRITE/GROW/SHRINK/SEAL
content seals, reopened read-only with matching device/inode and retained above
stdio with CLOEXEC. `executable_fd()` returns a lifetime-bound borrow, not a
detached command or source path. The caller must keep the owner alive through
kernel exec; converting the borrow to a raw descriptor/path loses that Rust
lifetime constraint. There is no runtime launcher or fallback execution here.
[Linux memfd semantics](https://man7.org/linux/man-pages/man2/memfd_create.2.html),
[file seals](https://man7.org/linux/man-pages/man2/F_ADD_SEALS.2const.html),
[positioned Rust reads](https://doc.rust-lang.org/std/os/unix/fs/trait.FileExt.html).

Integrity relative to an authorized digest is not execution authorization.
An untrusted download's own hash or HTTPS is insufficient. Source provenance,
release policy, process/session admission and native permissions are outside this
component. ELF magic is not full executable validation; the kernel checks that
at exec. The OS, procfs, interpreter and dynamic libraries remain trusted.
Content seals do not freeze permissions or defend a compromised same-UID caller,
root or kernel. Executable-memfd policy can still refuse exec; never relax policy
or fall back to the source. I/O is byte-bounded, not latency-bounded: stage before
active custody/deadlines or on a caller-owned blocking task. No keys or user data
are staged. `SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED` remains false.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-client-artifact-evidence
```

See [the staging and source-substitution evidence](../../docs/TESTING.md#pinned-client-executable-2026-09-10).

## Opt-in separate-process diagnostics

`linux-process-tests` adds an integration-test selection and a required-feature
`wobbegong-client-launcher-peer-fixture` binary under `tests/support`, not a
production launcher or native command. The [test](tests/process_diagnostics.rs)
stages that freshly built helper and uses `LinuxClientChildV1` to execute the
retained copy with no arguments. The owner holds it through direct-child reaping.
The core and child independently generate
their own private TLS identity; only public CA/leaf metadata, attachment and four
pipe descriptions cross a private inherited bootstrap socket. No private key,
password, profile or application record is serialized there. That public test
bootstrap is unencrypted and is not a production initial-trust approval.

An anonymous Linux `SOCK_SEQPACKET` socket is inherited as child stdin. Exact
per-message `SCM_CREDENTIALS` checks bind sender PID/UID/GID to the owned child or
parent for this test; they do not attest executable bytes or graphical session.
The bootstrap refuses missing/excess/truncated rights and metadata. Received
descriptors use `CMSG_CLOEXEC`, are independently checked as four distinct directed
nonblocking pipes, and close on refusal. No listener or filesystem socket exists.
Socketpair `SO_PEERCRED` would describe creation-time credentials, not the exec'd
child; it is not substituted for these observations.
[Linux Unix-socket semantics](https://man7.org/linux/man-pages/man7/unix.7.html).

The child executes three actual encrypted diagnostic request/view-consumption/
terminal-retirement cycles and checks exact attachment counts. A following
`Unlock` request must receive `Unavailable`. Success requires the child's checked
zero exit; the parent owns a pidfd and explicitly reaps it. A separate kill cut
requires a live observation, actual SIGKILL termination and closed core. This
proves neither descendant quiescence nor native lock cleanup. Drop cleanup is
bounded best effort; normal success always requires observed direct-child reaping.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-process-tests --test process_diagnostics -- --test-threads=1
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-process-tests --all-targets -- -D warnings
```

The helper is not included in default builds; its binary target disables implicit
unit-test/benchmark runs. Do not run it directly. All child-launching parent tests
serialize their ownership, including the controlled inheritable-descriptor fault.
The recorded native run required approved
execution outside a sandbox refusing `SO_PASSCRED`, without weakened checks.
See [executed results](../../docs/TESTING.md#process-local-keys-and-child-diagnostics-2026-09-10).
This is same-host, separate-process evidence, not two user messaging endpoints,
a displayed GUI, SSH, human authentication or production enablement. Trusted
artifact/launcher/session admission and a reviewed production bootstrap remain open.
The newer [source-substitution run](../../docs/TESTING.md#pinned-client-executable-2026-09-10)
also corrupts a disposable original inode and replaces its private pathname before
launch. Only the pinned own-build copy executes; success requires checked child
exit, reaping and exact fixture cleanup. The Cargo executable is never mutated.

## Opt-in direct-child owner

`linux-child-owner-evidence` supplies `LinuxClientChildV1`, `ClientChildErrorV1`
and `ClientChildStopV1`; it does not select the protocol, native endpoint or test
helper. `SECURE_CLIENT_CHILD_RUNTIME_ENABLED` stays false.
`spawn_authorized_local_peer` accepts only a retained independently authorized
executable, never a path, PID, argv, environment, profile or permission Boolean.
It fixes an empty environment, root cwd, null stdout/stderr and an anonymous
nonblocking `SOCK_SEQPACKET` bootstrap on stdin. Its own descriptors use CLOEXEC.
No bootstrap bytes, key or application message are serialized by this owner.

The thread-bound owner is returned before fallible pidfd acquisition, preserving
the cleanup handle if that step fails. `poll_exit` uses its exclusive `Child`
wait; observed exit or uncertainty closes bootstrap access. Borrowed bootstrap
and event fds and expected sender credentials require a current successful
ownership check. Credentials are never native/session admission or log data.
`retire_bootstrap` permanently closes handoff I/O without ending process watching.
`request_stop` closes bootstrap before direct-child SIGKILL. `shutdown` distinguishes
observed reaping from `CleanupPending`; repeated calls cannot renew its original
two-second monotonic wait budget. Drop attempts cleanup, not a guaranteed receipt;
OS calls/scheduling are not preemptible and this is not an authentication clock.
Keep pending owners fenced and explicitly poll/reap them. No descendants or process
groups are signaled, and no native custody cleanup is implied.

The embedding caller must exclusively reap these children, with no SIGCHLD-ignore,
`SA_NOCLDWAIT`, foreign waiter or competing handler. PID reuse safety of later
pidfd acquisition depends on that contract. `ECHILD` is uncertainty, not success.
[Linux pidfd ownership conditions](https://man7.org/linux/man-pages/man2/pidfd_open.2.html),
[Rust Child ownership](https://doc.rust-lang.org/std/process/struct.Child.html).
Root UID and real/effective-ID mismatches are refused; ambient capabilities and
supplementary-group policy remain unverified. The caller must be unprivileged.

Unrelated inheritable descriptors are **not atomically closed before exec** by
the direct method. The dedicated test helper refuses surplus fds before any
bootstrap/key work, but after its loader has already run. Its no-argv/empty-env/
cwd checks are fixture evidence, not a complete secure launcher admission.
Trusted executable/loader policy, pre-exec descriptor confinement, graphical
session binding, production bootstrap review and native lifecycle integration
remain required. Native commands and normal GUI launchers stay unchanged.
See [executed scope and remaining joins](../../docs/TESTING.md#owned-client-child-2026-09-10).

## Opt-in pre-client-exec confinement

`linux-client-exec-evidence` adds the separately built, feature-required
`wobbegong-client-exec-evidence` binary and
`LinuxClientChildV1::spawn_authorized_confined_local_peer(peer, trampoline)`.
It does not select the protocol, endpoint or diagnostic fixture. The caller must
independently authorize **both** sealed artifacts and the exact fixed helper
contract, including its loader/runtime. Any ELF or self-computed hash is not
authorization; the helper does not issue an admission permit.

The parent retains both artifacts through child ownership, duplicates the peer
read-only into helper stderr and otherwise uses the same fixed launch contract.
The dedicated helper checks its no-argument/empty-environment/root-cwd and
unprivileged context, single-thread observation, bootstrap shape and sealed ELF.
It keeps one CLOEXEC peer descriptor, restores null stderr, and closes surplus
inherited descriptors in **its own** descriptor table. The procfs inventory is
capped at 256 entries including stdio, retained peer and enumeration directory;
overflow or uncertainty refuses without launching the client. It verifies the
remaining set, then calls `execveat` with a fixed `argv[0]`, empty argument tail and
environment, retained descriptor and `AT_EMPTY_PATH`. There is no shell, PATH
search, mutable-source fallback, second child or retry after exec failure.
Successful ELF exec closes the retained descriptor before the client loader.
[Descriptor exec semantics](https://man7.org/linux/man-pages/man2/execveat.2.html).

Raw descriptor closure is deliberately private to this fixed single-thread
binary, not a callable library helper or a multithreaded post-fork hook. The only
owned descriptor above stdio at closure is explicitly excluded. Directory
iterators are dropped first; their stale fd yields `EBADF`. Other close errors
refuse and are never retried. No parent descriptor flags or shared offsets are
changed. [Linux close semantics](https://man7.org/linux/man-pages/man2/close.2.html).

The **helper and its loader initially inherit descriptors**; only the final
client boundary is confined. Trust in the helper/runtime, procfs and kernel is
essential; thread observations do not defend against a malicious loader or
same-UID/root interference. This is not a sandbox, loader pinning or graphical
session/fresh-auth/profile authorization. Spawn success means helper exec only;
later failure remains owned and must be reaped. Existing exclusive-reaper and
privilege limitations still apply. All production/native command gates stay
closed. [Executed scope](../../docs/TESTING.md#client-exec-confinement-2026-09-10).

## Owned boundary

`LinuxProtocolOwnerV1::{core,gui}` consumes fresh caller-custodied TLS material,
an attachment identifier and four exclusively admitted nonblocking pipe ends.
The separate transport component validates descriptors and pinned mutual TLS;
a trusted broker must still establish the real process/session provenance,
exclusive descriptors, stable ignored `SIGPIPE` and trusted procfs prerequisites.
Possessing certificate material or declaring a role is not human authentication.

The thread-bound owner joins both encrypted streams to the existing exact suite
1 hello. Each peer hello must declare the opposite role, this attachment and its
actual encrypted lane. Both peer hellos must validate, and both local hellos must
leave owned output buffers, before application callbacks or queue admission.
There is no plaintext fallback, old-stdio normalization or alternate-suite retry.
Local output retirement means kernel acceptance, not peer application receipt.

One absolute five-second BOOTTIME budget starts before TLS construction and
covers the complete TLS-plus-protocol exchange. Finishing TLS does not restart
it. An owned timer wakes the bounded pipe poll; readiness cannot renew either
owner's deadlines. Completion retires only the suite timer. Transport input,
queued output and wire-output ages remain independently enforced. Same-process,
pinned time-namespace and nonregressing clock observations remain checked after
readiness. The caller must drive `poll_once`/`wait_once`; this does not create a
background worker, wake a suspended OS or promise hard-real-time cleanup.

| Public operation | Enforced routing and meaning |
| --- | --- |
| `queue_command_candidate` | GUI → core, data lane, exact attachment-local next request number |
| `queue_control_candidate` | GUI → core, control lane, independent exact next control number |
| `queue_response_candidate` | Core → GUI, codec-classified lane; only `Invalidation` uses the reserved slot |
| `with_next_incoming` | At most one borrowed typed candidate, held control before data; never native dispatch |

Command/control sequences start at one, reject gaps/replays and never wrap.
`NotReady` and `Backpressure` do not admit or advance anything; a queued number
is consumed once even if later delivery fails. The final nonzero `u64` value is
usable once; no subsequent value can be admitted. Reconnection needs a fresh
attachment, not reuse of an old command number as a new native operation.
Responses have no correlation/replay/resource registry here: their tokens,
status, observations and claimed effects remain untrusted assertions.

## Retention and failure

Parsing borrows the transport's one retained record. The scoped read fence checks
the original receive age after parsing and before the caller, and again after
the callback. Consuming a first record does not renew a TLS-buffered second one.
Wrong family/domain/lane/scope/sequence, malformed or duplicate hello, observed
expiry/loss and callback unwinding permanently close the whole owner. A duplicate
hello held behind a completed lane is rejected before any application callback;
an absent other hello instead expires under the original construction deadline.

The callback cannot return a borrow of the input or transport guard. Explicit
caller-created copies, effects or returned values are outside this component's
erasure authority. Post-callback refusal drops a result normally; it cannot undo
effects, erase arbitrary values or preempt a callback. No guarded native effect,
renderer clearing, ACK or continuing authorization is implied by receiving syntax.

Underlying queues retain their three ordinary plus one reserved control slots
and one data slot. Encoders use one bounded zeroizing temporary (at most 65,536
bytes) before the lower queue copy. This is not admission-time global memory
accounting. A second occupied invalidation reserve closes; semantic coalescing is
not guessed. Independent streams provide no cross-lane total ordering, so a
the joined view owner below handles invalidation overtaking older data and holds
one newer Ready notice until its generation invalidation arrives.

## Verification and next dependency

### Opt-in core request owner

`linux-core-session-evidence` adds `LinuxCoreSessionV1`, consuming a pristine
core-role protocol and charged attachment storage. It composes with the actual
request/view client over pinned encrypted pipes. Its only executable handler is
`ExportDiagnostics`: an immutable snapshot of this attachment's real bounded
bookkeeping. No profile is selected, no observation installed and no native
controller owned, so profile/subscription counts are zero and lifecycle is
`Unavailable`. All other 25 commands receive `RequestRejected(Unavailable)`
without retaining their bodies, issuing references or performing native work.

The core prepays its fixed metadata, reserves at most 64 request records, eight
pending requests and eight retained view entries, and queues Accepted before snapshot
capture. Exact canonical request bytes remain charged until terminal publication.
Terminal/Ready and delivery bodies are encoded directly into charged storage;
there is one pending data response and three ordinary control responses, with
the transport's separate invalidation reserve unchanged. Backpressure keeps the
original output deadline; publication failure closes without retrying work.

Request references, terminal tokens and view tokens come from one private
OS-random-start checked 128-bit sequence. Zero/failed entropy and exhaustion
refuse without fallback, wrap or reuse, including after retirement. These are
**lookup/correlation names, not bearer capabilities or keys**: values after the
first are predictable. Guessing never grants access to an unpublished record;
scope, exact record and publication phase govern every control. A random start
does not prove global uniqueness, peer identity or native permission. The new
optional dependency edge uses already-locked `getrandom` 0.4.3; no new token
cipher, package version or cryptographic protocol is introduced.

Capture starts an original five-second view budget using the existing age owner.
One consume attempt erases the retained snapshot, including busy/expired refusal;
release and exact terminal acknowledgment discard it too. ACK reserves its receipt
before retiring the exact published request and cannot target pending work.
Retired names never retarget when a slot is reused. No unacknowledged request is
evicted to admit another. View metadata stays reserved through terminal ACK even
after payload erasure, matching the client's eight-entry table. This diagnostic-
only subset therefore admits at most eight unacknowledged requests; it does not
exercise 64 simultaneously admitted viewless commands. Pool/protocol loss and
errors drop the complete owner.
The application must keep driving it; no background erasure or suspend guarantee.

This implements the kind-7 request subset, not the complete 13-kind resource
registry, persistent-operation reconciliation, independent observations, trusted
process/profile/fresh-auth providers or native admission-deadline transfer.
No native command, GUI launcher, remote host, production gate or release gate
is enabled. See [execution evidence and remaining joins](../../docs/TESTING.md#secure-core-request-owner-2026-09-10).

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-core-session-evidence -- --test-threads=4
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-core-session-evidence --all-targets -- -D warnings
```

### Opt-in native profile listing

`linux-core-profile-evidence` adds `LinuxCoreSessionV1::with_profiles(protocol,
storage, attachment)`. The last input is a real, live, **unselected**
`NativeProfileAttachmentV1` from the trusted native registry, not a path, fake
provider, caller Boolean or wire reference. All inputs are consumed on refusal.
The ordinary `new` constructor stays diagnostic-only even when this feature is
compiled. Normal child/GTK launchers do not select this constructor.

This mode admits `ListProfiles` as well as diagnostics. Its immutable registry
configuration yields at most four ordered slot ordinals and privately issued
connection-local Profile references. No labels, identity data, custody handles,
storage paths, keys or native lifecycle state are returned. References share the
existing nonrepeating token issuer, stay stable within this owner and are not
capabilities; publication is counted only after a real view delivery is queued.
An empty/noncontiguous list is valid. No native repository or keyring is opened.

The original charged request/view/control machinery is retained: Accepted before
capture, terminal notification/ACK, one-use view consumption, fixed age deadlines,
bounded metadata and directly encoded charged payloads. Four-entry list scratch
is stack-only; the registry retains its own separately bounded native configuration
storage. Diagnostics report actual configured/published-reference counts but keep
lifecycle unavailable. Dropping/closing the core releases its internal registry
attachment, not disk data or a native custody session.

Every driven operation rechecks the retained registry's topology and owner; output
queueing checks again. Blocking wait is split into readiness-only waiting and
fresh registry/clock/storage validation before transport progress. No already-
queued transport data is intentionally advanced inside that wait. These are
observed-state fences, not atomic protection from a hostile OS or same-UID writer,
preemptive filesystem cancellation, background erasure or desktop-lock acceptance.

This supports **listing and exact reference release**, not selection or unlock.
`ReleaseResource` applies only to an exact, published Profile reference owned by
this attachment. Unpublished guesses, foreign/wrong-kind/released names return
`NoCurrentTarget`. Release erases that name, leaves the registry/store untouched,
and invalidates all attachment views conservatively because the wire invalidation
has no per-reference target. Already admitted requests keep their original target
context and generation. Release before terminal publication yields a stale,
viewless refusal; previously published terminals remain immutable.

The next profile-list capture issues a never-reused replacement for the released
slot; other live names stay unchanged. Capture alone does not publish the new
name. Release/expiry/ACK of a view does not retire these independent profile refs,
select a profile, delete data or grant native authority. Selection, unlock, all
remaining resource kinds and native commands remain unavailable.

Invalidation uses a separately charged reserved output. Pending invalidations
coalesce to the newest generation under their earliest deadline, and wait for
existing control output to drain before entering the transport reserve. Ordinary
receipts cannot displace it. Unqueued stale deliveries become bounded
unavailability; already queued old deliveries are discarded by the client after
invalidation. No cross-lane total order, peer-receipt or erasure claim follows.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-core-profile-evidence -- --test-threads=4
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-core-profile-evidence --all-targets -- -D warnings
```

Only existing workspace dependencies were joined: the optional native registry
and a repository dev dependency for synthetic configuration tests. No external
package version or production gate changed. The feature does not authorize
rendering private views, native commands, configured paths or a GUI process.
[Execution and remaining work](../../docs/TESTING.md#encrypted-core-profile-listing-2026-09-10).

### Retained Unlock intent (2026-09-16)

`linux-core-unlock-intent-evidence` is a separate, nondefault child of
`linux-core-profile-evidence`. Only `LinuxCoreSessionV1::with_unlock_intent_handoff`
and the explicit owned-child `start_with_unlock_intent_handoff` opt into it.
Existing constructors continue refusing Unlock, even when the feature is compiled.
Normal endpoint/GTK/launcher features do not inherit this feature.

After publishing Accepted for an actual encrypted empty Unlock request, the core
can hand out exactly one non-Clone/non-Send `CoreUnlockIntentV1`. It retains the
exact request storage, selected registry watcher and original 30-second BOOTTIME
deadline. Its fresh random challenge is a request binding, never an authentication
receipt or authorization. No caller-supplied password, success flag or target is
accepted. Getters do not renew the deadline or poll child/protocol/native owners.

`Lock`, `SelectProfile` and `Detach` commands cancel the older intent before admission,
even when the new command is refused. Consumer cancellation or explicit refusal
can produce only a refused terminal without an unlock view. Dropping live work,
expiry or storage/registry loss fences the core. Each retained cancelled ticket
keeps its own metadata and request-handle charges until dropped, even after ACK
or core retirement. Capacity refusal cannot issue a partial ticket.

This is **request bookkeeping, not native authentication or unlock**. The initial
request-only batch added no native join, success method, unlocked projection or
executable operation. Its owned-child constructor initially had compile/API-shape
coverage only; the later native-context batch below now exercises it with an actual
owned child. Account admission, authenticated custody, private-output fencing and
once-only fresh prompt-result consumption remain separate unfinished joins. See the
[executed request tests and limits](../../docs/TESTING.md#retained-core-unlock-intent-2026-09-16).

### Exact owner checks and native pre-authentication context

The later [native pre-authentication context](../../docs/TESTING.md#native-pre-authentication-unlock-context-2026-09-16)
batch adds `check_owned_unlock_intent` on the core and attachment. It checks the
actual shared ticket and exact registry attachment, not matching request numbers
or profile descriptions. A mismatch fences that core/child. The attachment's
`has_pending_unlock_intent` is only a scheduling hint; ordinary mode stays false.
This does not consume authentication or issue unlock authority. The separately
opted-in endpoint driver now exercises the actual child constructor and retains
native session context; custody and private-output admission remain separate.

### Completed-unlock lifetime witness (2026-09-17)

The existing nondefault retained-intent feature now also exposes
`CoreCompletedUnlockV1` through `take_completed_unlock_scope`. Only the exact
core, retained intent and registry attachment can issue it, once, after the
successful Unlock terminal has entered the encrypted protocol queue. Accepted,
native completion, snapshot capture and locally encoded output are insufficient.
Queueing is not peer receipt, display, human confirmation or private-output
authorization. Ordinary constructors still cannot unlock or issue this witness.

The original request captures a checked attachment selection revision. Deselecting
and reselecting an equal slot cannot revive either the pending intent or completed
scope; unchanged selections do not consume revisions, and overflow fences the
registry. The witness survives terminal ACK but not intent cancellation/drop,
core/storage/registry loss or a changed selection lifetime. Its original allocation
and metadata remain charged until the last holder drops. The witness has no Clone,
public constructor, serialization or credential-renewal API; dropping it does not
permit another issuance or by itself cancel the native unlock.

The attachment wrapper additionally checks the actual child, encrypted renderer
startup and explicitly trusted desktop. The native coordinator retains the result
and rechecks it inside existing source/account/child/custody checks. None of these
local checks polls unread peer input automatically or authorizes private content.
Issued contact/conversation/cursor ownership, retained private views and actual
output dispatch remain separate work. Neither this witness nor encryption protects
against an already compromised OS, compositor, core, keylogger or screen recorder.

### Endpoint-owned profile selection handoff

Within `linux-core-profile-evidence`, the separate explicit constructor
`LinuxCoreSessionV1::with_profile_handoff` enables
`CoreProfileSelectionWorkV1` bookkeeping for `SelectProfile` and
`CoreProfileDetachWorkV1` for terminal `Detach`. Ordinary `new`
and list-only `with_profiles` retain their existing refusals. This is not a
generic backend, native/source proof, GUI admission or production permission.

The core resolves only an exact published attachment-local reference, publishes
Accepted, invalidates old views and retires old names, then transfers its actual
unique registry attachment once. On a switch the endpoint already owns that
attachment. A weak watcher checks exact identity without retaining the registry
or its singleton. The ticket independently checks the original absolute BOOTTIME
work deadline and process/time namespace across endpoint awaits; checks never
renew the allowance. Abandonment, registry loss or an uncertain return closes
the core. Completion accepts no lifecycle value: it only queues a locked
projection after checking the original selected slot. Busy must return the
same actual unselected owner. Existing terminal, one-use view, ACK and bounded
retention rules continue to apply.

Completed handoffs pin the checked attachment revision until collection; the
selected core then retains that revision until the next explicit transition.
Release/reselection cannot be mistaken for the earlier completion or selected
lifetime, including before resumed protocol I/O. Returned Busy/Detach owners
remain unique and unselected. This is local lifetime bookkeeping, not a native
permission or protection against a compromised OS. See the
[reselection evidence](../../docs/TESTING.md#selection-lifetime-fences-2026-09-17).

The endpoint's nondefault `native-linux-core-profile-evidence` coordinator
performs actual fixed-source native startup and retains the resulting locked
owner. Core bookkeeping alone cannot establish that source. This standalone
coordinator does not own a child or GTK renderer, and it enables no unlock,
private view, `Quiesced` cleanup certificate or normal launcher. The newer owned-child
composition is described below.
[Current evidence and next join](../../docs/TESTING.md#endpoint-owned-profile-selection-2026-09-11).

The newer explicit `LinuxClientAttachmentV1::start_with_profile_handoff` retains
the actual child, core, storage and encrypted protocol together. It exposes only
bounded `take_profile_selection` and `take_profile_detach` bookkeeping, not raw
IPC/core extraction. The endpoint's nondefault profile-attachment driver checks
the pre-selection source continuously and independently validates the child
against each selected source before success. Ordinary diagnostic startup refuses this mode; the profile driver
refuses ordinary attachments. Pending refreshes drain before switching and the
original request deadline is never renewed. Core-first cancellation retains the
child for checked reaping. This join still does not admit GTK/display/human access,
unlock/private views, full cleanup certification or normal launchers.
[Supervised-child evidence](../../docs/TESTING.md#supervised-child-profile-selection-2026-09-11).

### Terminal detach epilogue

In explicit profile-handoff mode, Detach latches a non-resumable state at
admission. Outstanding native selection makes it Busy; once admitted, every
later command refuses Unavailable, including listing, diagnostics and another
Detach. After Accepted, the core invalidates prior views and retires names before
exposing one detach ticket. The original request deadline remains unchanged.
The endpoint drains outstanding selected-source membership checks before joining
the real native lifecycle and source, then returns the exact unselected registry
attachment. The bootstrap source and actual child remain supervised throughout.

The only view is `Detached { cleanup: Unacknowledged }`. Returning an unselected
registry alone is not native proof; neither that view nor its terminal ACK proves
full worker/child cleanup. This handoff accepts and emits no `Quiesced` assertion.
The five-second encrypted epilogue starts at checked ticket completion, not later
collection. Checked work getters and the first resumed poll enforce the deadline
before protocol I/O; delayed polling, ACKs and new requests cannot renew it.
Commands never resume, and expiration closes the core and requests supervised
child stop.
The graphical profile surface still has ordinary Close only; this batch joins
the actual encrypted peer/native workflow, not a GTK button or display admission.
[Executed scope](../../docs/TESTING.md#terminal-profile-detach-2026-09-12).

### Opt-in ordinary peer views

`linux-client-view-evidence` extends the request client with bounded ordinary
view ownership using the existing Linux age component. It does not add a core
issuer, trusted process/profile/fresh-auth provider, native dispatcher or renderer.
Default builds and every runtime/production gate remain unchanged. No new external
library, cryptographic primitive, wire format or plaintext fallback is introduced.

At most eight view records share the existing charged attachment budget. Each
binds the original accepted request/command, exact terminal-declared token,
fixed view kind and projection generation. Terminal and Ready may arrive in
either order; both must agree before consumption. Repeated, unknown, foreign,
retargeted or mismatched replies close the whole attachment. The client checks
current correlation, not the core's legitimate issuance or historical token
uniqueness. Subscription-install and observation views remain unsupported;
the other 21 ordinary view kinds use their existing exact codec shapes.

`consume_view(request_number)` generates its control from the privately retained
token. One attempt records local BOOTTIME **before** queueing. A blocked attempt
retains that exact control number and timing origin; retrying it cannot renew
the budget. Other controls wait behind that prepared, unqueued attempt. Queued
consumes, view/resource releases and terminal-ACK receipts share three outstanding-control
slots, leaving the transport's invalidation reserve independent. An unqueued
prepared consume meeting invalidation closes instead of resetting its number.

A delivery must match the exact queued consume, token, kind and generation.
The complete canonical response is captured directly into charged zeroizing
storage inside the transport receive fence, with no uncharged body staging copy.
The age component fixes its local deadline at original consume start plus the
peer's remaining-age field, never arrival time plus that field. This is bounded
age/correlation evidence over pinned encrypted pipes, not proof that the peer
captured an authorized native snapshot or that production peers share a kernel.

`with_peer_view` borrows the retained **untrusted peer snapshot**, rechecking its
unchanged age and owned transport/storage before and after the callback. It also
processes observable control-lane replies before reuse and after the callback.
Four fixed charged deferred events preserve those results for `with_next_event`;
a full event queue defers the callback until the application drains events.
Observed post-callback invalidation/expiry/loss refuses the return and drops the
owner. Caller-created copies or effects cannot be undone; this is not a renderer
publication permit, authenticated message projection or continuing native authority.

`release_view` discards a ready/delivered snapshot on successful exact-control
queueing. `discard_peer_views` clears local snapshots on navigation without
manufacturing a core generation or native lifecycle event. Monotonically newer
peer invalidations clear snapshots; an in-flight consume retains only bounded
correlation so its late payload is discarded. Stale Ready after an overtaking
invalidation is unavailable, never a resurrected snapshot. Terminal invalidation,
replayed generations, unsupported observations or lost owners close completely.

A newer-generation Ready that overtakes its invalidation is quarantined as one
charged, content-free notice. Further data intake waits while control processing
continues. No Ready event, consume or snapshot callback is allowed for it until
an observed invalidation reaches that generation; a superseding invalidation
makes it stale. Its original first-notice deadline never restarts. If invalidation
arrives between Terminal and Ready, the unclassified content-free notice can
wait for Ready to classify its generation under that same deadline. Old payloads,
prepared consumes and explicitly discarded views are never preserved by this rule.

`release_resource(&reference)` queues existing typed control syntax, not a claim
of issuance. Exact core lookup remains authoritative. Its
`ResourceReleaseReceipt` event correlates number, kind and disposition as a peer
claim, never profile deletion, native cleanup or authorization. Resource receipts
share the three-control cap and five-second original deadlines with view/terminal
controls. Request references still require terminal acknowledgment.

Expiry erases payloads but preserves bounded metadata for terminal acknowledgment.
The local first-notice cap never restarts; missing Ready past five seconds closes,
including after local discard/invalidation. ACK waits for Ready and any in-flight
view control to settle; successfully queued ACK discards the remaining view entry.
This conservative client does not detach view lifetime from its terminal request:
refresh after retirement requires a new authorized read, never mutation replay.
The caller must drive the owner; suspended/unscheduled code cannot promise timely
physical erasure. Native authorization and renderer-clearing joins remain open.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-client-view-evidence -- --test-threads=4
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-client-view-evidence --all-targets -- -D warnings
```

See the [ordinary-view evidence scope](../../docs/TESTING.md#secure-client-ordinary-views-2026-09-10).
The test-thread cap keeps concurrent pipe/namespace/timer fixtures within a
1024-descriptor process limit; it does not change runtime quotas or deadlines.

### Opt-in client request correlation

`linux-request-client-evidence` adds `LinuxRequestClientV1`, which consumes a
fresh GUI-role protocol owner and pristine charged attachment storage. Neither
owner can escape afterward. The default build still exposes only false gates;
no GUI launcher, native handler, broker or production API is enabled.

The client retains each successfully queued command's exact canonical bytes,
including its original opaque targets and literal user input. This is an
immutable **wire binding**, not resolution of those targets to authenticated
native resources. It reserves an actual typed 64-record table and its bounded
scratch space through the existing application budget before allocating them.
At most eight requests are pending. Encoding writes directly into charged
storage; the private protocol queue borrows that encoding without another
application staging copy. Transport internals retain their separate budgets.
NotReady/Backpressure creates no record and consumes no request number.

An `Accepted` statement must name an existing sent request and its original
command; its kind-7 reference cannot alias another live request or outstanding
retirement receipt. A terminal
statement requires that exact prior acceptance and reference. Rejection is
allowed only before acceptance. Unknown, repeated, wrong-command and retargeted
statements close both protocol and storage. The terminal's completion/effect/
refusal metadata is immutable and retained until acknowledgment; original
request payload storage is erased when terminal/rejection processing finishes.
`PeerRequestEventV1` and `terminal_claim` expose **peer claims**, not verified
admission, committed native effects, delivery, durability or rendering authority.
The client verifies correlation, not historical uniqueness or legitimate
issuance of every peer token. The future core issuer must enforce those rules.

`acknowledge_terminal` constructs the control from the exact privately retained
reference and terminal token. It accepts no caller-supplied replacement tokens.
Only successful queueing retires the local request; backpressure leaves it
intact. At most three retirement receipts may be outstanding, independently of
pending requests. The exact reference and terminal token remain privately
reserved until that receipt arrives, preventing collisions with a queued ACK.
Unknown/replayed/wrong-kind receipts close. Local retirement
and a peer receipt are not native cleanup, a recipient message ACK, deletion of
a durable operation, or permission to repeat an uncertain effect.

One 30-second BOOTTIME deadline begins before command capture/queueing and
covers pending acceptance and terminal receipt without renewal. Retirement
receipts have an original five-second control deadline. Every operation checks
ages and protocol/storage continuity before and after work. `wait_once` waits
at most one second before checking again; this is cooperative cleanup, not
hard-real-time preemption or a native admission-deadline transfer. Timeout or
lost reply closes without inventing a `NotApplied` result.

Reply parsing copies only bounded content-free fields; the transport's final
receive fence must succeed before table mutation or the caller's event callback.
Callback unwind or observed post-callback loss drops the complete owner. Caller
copies/effects cannot be undone. With this feature alone, views, observations and invalidation are not
silently ignored or rendered: they currently close the client, as does a terminal
with a view token. Their real scoped owners, core-side admission/issuance,
native/renderer joins and reviewed authentication providers remain required.
The additional ordinary-view feature above supplies only its stated client half.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-request-client-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-request-client-evidence --all-targets -- -D warnings
```

See the [request-client evidence scope](../../docs/TESTING.md#secure-client-request-correlation-2026-09-10).

### Opt-in retained application storage

The additional `linux-retained-storage-evidence` feature exposes
`StoragePoolV1`, `AttachmentStorageV1` and private `RetainedBytesV1` handles.
This is actual bounded storage, not a request/resource authority or a wire token
issuer. One process-local pool permits four retained attachment owners. Each
has a one-MiB application budget, including metadata; all owners and outstanding
handles share a four-MiB cap. Closed-but-held owners still occupy metadata and
an attachment slot. A second public pool is refused until the old pool, owners
and charged handles are dropped.

Each attachment reserves 8 KiB within that budget: three ordinary control
groups share 6 KiB, and one invalidation group has a separate 2 KiB budget.
Each group holds at most 1,536 payload bytes plus a conservative 512-byte handle
charge. Ordinary controls cannot spend invalidation capacity, including through
retired handles. Separate global class caps preserve those reserves even when
data handles accumulate across retired owners. These are storage groups, not
expanded wire-record limits.
The remaining budget includes the fixed table and at most 512 data segments.
Those are **buffer segments**, not the contract's 64 requests, eight pending
operations, 256 references, eight views or two observations; semantic tables
and their limits are not implemented here.

`capture` reserves a slot and bytes before initialization, charges actual vector
capacity before calling the writer, and publishes an immutable private handle
only on success. `copy_from` charges another copy separately. Writer refusal
rolls back the candidate; unwinding closes its attachment. `with_bytes` offers
only a scoped borrow; `consume` retires the block before its single callback,
even when that callback fails. `release` retires only that exact buffer, never a
durable operation. Stale/foreign handles and reused slot generations cannot
access or release replacement data; generation exhaustion closes without wrap.

Payload allocation is zeroized and dropped before its charge is released.
A Data handle retains a charge for its actual Rust value size; Control and
Invalidation handles retain their original 512-byte allowance. These charges
persist after payload release/consumption or owner destruction until the handles
drop. The shared owner/local allocation charge is retained once by their local
ledger until the final charged handle or registered weak reference is released.
An outstanding handle therefore cannot evade quota by keeping a retired owner's
allocation alive after its metadata was refunded. This keeps accounting alive,
not the owner's value, payload or any native authority. Observed pool/process loss clears all
registered attachment buffers. A currently borrowed callback is cooperative:
clearing finishes on return/unwind, including a refusing callback.

The owner does not charge TLS/kernel buffers, allocator internals or arbitrary
caller-created copies, and is not a total-process-memory or physical-erasure
certification. Higher layers must retain every application copy through charged
owners. Actual encrypted-pipe tests capture directly into an owned buffer and
return its handle through the protocol callback result; a failing outer receive
fence drops that unpublished result. Out-of-band effects/copies cannot be undone.
Accepted storage does not automatically close with a separately owned protocol
connection: their eventual shared lifecycle owner must join that teardown.
View expiry, core request admission, issued references,
observations, native dispatch and renderer revocation remain subsequent work.
The separate request-client feature above adds client-side reply correlation
and paired teardown; the storage allocator alone does not provide it.

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-retained-storage-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-retained-storage-evidence --all-targets -- -D warnings
```

See the [retained-storage test scope](../../docs/TESTING.md#secure-client-retained-storage-2026-09-10).

### Protocol-only selection

```sh
cargo test --locked --offline -p wobbegong-secure-client-session --features linux-protocol-owner-evidence
cargo clippy --locked --offline -p wobbegong-secure-client-session --features linux-protocol-owner-evidence --all-targets -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --locked --offline --no-deps -p wobbegong-secure-client-session --features linux-protocol-owner-evidence
```

See the [dated test scope](../../docs/TESTING.md#secure-client-protocol-owner-2026-09-10)
for executed evidence and unexecuted platform/review checks. Actual encrypted
anonymous pipes and deterministic public test certificates exercise this local
composition; they are not admitted production processes or a security review.
The feature exposes no owner on non-Linux targets, and default builds expose only
the false gates. This batch neither selects a GUI nor establishes native/SSH
desktop acceptance.

Next is the core-side semantic attachment/resource registry using charged
storage: authenticated target bindings, admission and issued-reference retirement,
plus one-use views, age-budget transfer and independently coalescing observations
on both sides. Client-side request correlation above does not supply core authority. Reviewed
broker/profile/fresh-authentication providers must precede native/renderer joins.
See the [admission contract](../../docs/SECURE_CLIENT_ADMISSION_CONTRACT.md) and
[response contract](../../docs/SECURE_CLIENT_RESPONSE_CONTRACT.md). All production,
release, remote-sending and contribution/compute gates remain untouched.

## Selected trusted-desktop entry profile (2026-09-12)

The nondefault Linux child/GUI features expose `TrustedDesktopWaylandV1`,
`spawn_authorized_trusted_desktop_peer` and
`from_inherited_trusted_desktop_bootstrap`. The dedicated renderer receives
only a validated absolute `WAYLAND_DISPLAY`; no arbitrary environment or argv
is inherited. The selector is redacted in Debug and is not display authority.
The launcher explicitly trusts its selected logged-in desktop and graphics
stack; connection-by-name does not pin a socket or resist same-user replacement.

Claim entry before GTK initialization, threads or new descriptors. Existing
parent checks, null output, root cwd, surplus-fd refusal, once-only claim,
original deadlines and four-FIFO/TLS protocol remain. The legacy empty-env
method and confined helper remain separate and unchanged. This new direct
profile is not descriptor confinement, fresh-human admission, private-view
permission, a normal installed launcher or production enablement.
