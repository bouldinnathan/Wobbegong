# Experimental Linux Qt 6/QML standard-I/O pre-probe

This directory is a bounded, native C++/Qt Quick comparison against the
existing Python/PyGObject GTK4 control. It consumes the opt-in synthetic
`org.wobbegong.client-core-stdio/v3` child protocol over anonymous standard-I/O
pipes. Version 3 is an isolated superset of the frozen v2 room-browsing
boundary. It adds only closed composer templates, zero-to-four fixed metadata-
only attachments, and one host-retained synthetic attachment state machine with
manual 2,500-basis-point advance, refresh, cancellation, retryable failure, and
one-use retry operations. No request ID or synthetic time is accepted from the
shell. The separate v1 and v2 fixtures, codecs, and hashes remain unchanged.
This pre-probe is **not** CXX-Qt
evidence, a framework decision, a stable IPC/API, an installable/reference
client, or evidence that Linux desktop is supported.

The pre-probe contains no GrapheneOS, broader Android, Apple, or other later-
platform target. Platform order remains Linux desktop, GrapheneOS/no-Google,
broader Android, then Apple.

Both independent moratoria remain active:

- the **crypto-economic moratorium** prohibits live or transferable credits,
  tokens, wallets, rewards, bids, auctions, settlement, slashing, and cash
  paths; and
- the **workload-safety moratorium** prohibits anonymous external jobs,
  requester-supplied or arbitrary code, private AI work, training, and fine-
  tuning.

The only contribution action asks the Rust host to activate one of the closed
`storage`, `bandwidth`, or `compute` labels and accepts only the exact
`MoratoriumActive`/`both` denial. An unexpected success or a different denial
terminally closes the child session.

## Scope and boundary

The executable loads only its embedded `qrc:/qml/Main.qml` application source.
It fixes QML import paths and post-initialization Qt library paths to Qt's
installed system paths, disables the QML and scene-graph disk caches and QML
local-file `XMLHttpRequest` read/write opt-ins, creates no application-
controlled listener or network destination, and creates no application-
controlled profile, setting, secret, log, or temporary file.
Qt and its platform, display, session, accessibility, theme, and plugin runtime
may still use ordinary operating-system transports and caches; this pre-probe
does not claim to eliminate or confine those framework-owned effects. Initial
Qt platform-plugin selection occurs while `QGuiApplication` starts, before the
application can narrow the library list, so this is not release load-path
hardening evidence.
It requires a canonical, existing, regular, non-symlink, executable absolute
core-host path. It compares path and opened-file identity before and after a
bounded copy, copies at most 64 MiB into a `MFD_EXEC` memfd, applies write,
resize, execution, and seal-set seals, executes that sealed image through an
inherited descriptor, and checks `/proc/<pid>/exe` against the image's device
and inode. The reported SHA-256 is diagnostic only: it is not a signature,
allowlist, publisher identity, or trust anchor. These checks narrow path-
replacement races but do not authenticate a malicious file already present at
the approved path.

This execution-image mechanism currently requires Linux 6.3 or newer support
for `MFD_EXEC`/`F_SEAL_EXEC` and a compatible anonymous-executable-memory
policy. An older kernel or a policy that denies executable memfds fails closed;
there is no unsealed path fallback. The child receives only `LANG` and
`LC_ALL`, uses `/` as its working directory, and is started with Qt's Unix
flags for reset signals/IDs, closed inherited descriptors, a new session,
disconnected controlling terminal, and disabled core dumps.

The sealed execution descriptor deliberately occupies child descriptor 2 so it
survives Qt's closed-descriptor launch path. The reviewed host is silent: it has
no usable standard-error diagnostics through this boundary, and an attempted
write targets the sealed image and fails rather than reaching a log or terminal.
This is an exact pre-probe contract, not a general-purpose process launcher or
an operational diagnostics design.

The reviewed Rust host has a strict **no-subprocess/no-daemonization contract**.
Shutdown closes input, then applies bounded TERM/KILL waits only to the exact
`QProcess` leader. A stored numeric process-group ID is diagnostic and is never
used for signaling, because it can be reused after the leader is reaped and a
delayed negative-PGID signal could hit an unrelated group. Consequently this
pre-probe does not contain, signal, or reap a hostile descendant; a descendant
can also escape a session with `setsid`. The regression suite demonstrates
that noncontainment and reaps its fixture with a test-only Linux subreaper.
Safe subprocess support would require a separately reviewed supervisor or
cgroup-style containment. If even the exact leader remains unreapable after
the bounded kill, the code disconnects and abandons its Qt wrapper rather than
risk an unbounded `QProcess` destructor. The wrapper and its pipe descriptors
then leak, so repeated occurrences could exhaust parent resources; that failure
mode is not release evidence.

Frames have a four-byte unsigned big-endian length and a 65,536-byte payload
maximum. The custom response parser rejects invalid UTF-8, duplicate or
unknown keys, null, negative/floating/excess integers, invalid JSON escapes,
excess depth or collections, wrong versions/IDs, and every noncanonical fixed
projection. Dedicated encoders accept no arbitrary room, term, result limit,
path, message, attachment name, attachment bytes, request identifier, time, or
workload value. The controller can select
one fixed room, replace its current model with a bounded 64-row page, search
only `status`, `attachment`, or `retry` for exactly 20 results, and mark the
selected room read. Fixed buttons expose only `status-check`,
`accessibility-check`, or `retry-path-check` composer previews and the exact
image/document metadata fixtures. The host retains at most one current
attachment workflow; a successful room selection or lock clears it. Starting a
second request while one is pending is rejected, and retry replaces one
retryable terminal failure with one fresh successful request. It does not
accumulate the 10,000-row synthetic timeline
or establish UI virtualization evidence. Locked responses contain no room,
timeline, search, community, or contribution view. A lock request synchronously
removes those models before calling the host; a subsequent page call must return
the exact nonterminal `ProfileLocked` error and cannot restore content. Terminal
failures remain locked and redacted.
Immediately adjacent trailing bytes and bytes present before the next request
are terminal protocol violations. A delayed unsolicited write after the final
response can still arrive after those checks and remain unclassified during
leader-only shutdown; this pre-probe does not claim a timing-proof quiescence
barrier for an untrusted child.

The controller admits exactly one action at a time and has no pending-action
queue. It lazily constructs and owns `CoreSession` and its `QProcess` on one
dedicated worker thread. Once construction succeeds, each admitted protocol
call has the existing fixed deadline and returns one owned completion through a
queued functor; while the controller remains alive, it applies that completion
and emits `operationFinished` exactly once on its Qt UI thread.
Other actions are disabled while busy, and a direct second invocation is
rejected locally rather than queued. The stalled-host regression keeps a UI
timer responsive while the worker reaches its bounded timeout.

The first action has a narrower guarantee. Canonical-path checks, opening and
copying up to 64 MiB, hashing, sealing, and `QProcess` startup occur during lazy
`CoreSession` construction before the first protocol-call deadline begins.
They remain off the UI thread, and cancellation is checked before and after
construction, but an already blocked filesystem operation or process startup
cannot be interrupted safely by this pre-probe. Destruction waits a value
derived from the validated call timeout; if the worker still does not finish,
the controller detaches and leaks that thread/worker rather than destroying a
thread-affine `QProcess` unsafely. The regression covers only best-effort early
cancellation and destruction with the regular local fake-host file. It is not
evidence of bounded recovery from hostile FUSE, remote, failing, or indefinitely
blocked storage.

Cancellation is deliberately fail closed at this experimental serialized
boundary. Repeated cancellation or lock requests share one idempotent worker-
close path. An atomic request is polled without touching `QProcess` from the UI
thread. A call that is still blocked returns terminal `CoreCancelled` after the
worker closes the entire child session. The controller synchronously locks and
removes all projected content first; if a successful worker result was already
queued for UI delivery, the controller discards it and still exposes one
cancelled outcome. Locking during another pending call uses the same terminal
session abort and does not hide a lock request in a queue. This is not
transactional rollback: a mutating operation might already have completed in
the child. It
therefore does not satisfy ADR 0013's requirement that cancellation cannot
commit a half-authorized operation, and it supplies no event-stream
backpressure evidence. The path remains a pre-probe, not a serious candidate.
The attachment fixture's `cancel_attachment` is a different, synchronous
synthetic state transition performed between manual progress steps. It does not
interrupt a running call, transfer, file operation, or workload and is not
concurrent-cancellation evidence. Its progress bar reflects retained fixture
state, not elapsed work.
It also supplies no CXX/CXX-Qt bridge, accessibility-device, native
Wayland/X11, portal, media, keyring, package, update, performance, or licensing-
gate result.

## Locally observed dependencies

The inspected Manjaro x86-64 host on 2026-08-02 provides Qt 6.11.1 Core, GUI,
QML, Quick, Quick Controls, Multimedia, DBus, and Wayland development files;
qmake 3.1; GCC 16.1.1; and GNU Make 4.4.1. CXX-Qt and its Rust crates are not in
the offline cache, so this experiment intentionally retains the reviewed
process boundary rather than pretending to test that bridge.

## Build and checks

Build outside the source directory:

```sh
qt6_spike_build_dir="$(mktemp -d /tmp/wobbegong-qt6-build.XXXXXX)"
qmake6 -o "$qt6_spike_build_dir/Makefile" \
  clients/linux-qt6-qml-spike/wobbegong-linux-qt6-spike.pro
make -C "$qt6_spike_build_dir" -j2
```

Keep `qt6_spike_build_dir` in that same shell for the commands below.

Lint the embedded source and run the strict protocol and hostile-host
regression executables:

```sh
qmllint clients/linux-qt6-qml-spike/qml/Main.qml
"$qt6_spike_build_dir/tests/wobbegong-linux-qt6-protocol-tests"
"$qt6_spike_build_dir/tests/protocol-v3/wobbegong-linux-qt6-protocol-v3-tests"
"$qt6_spike_build_dir/tests/core-session/wobbegong-linux-qt6-core-session-tests"
"$qt6_spike_build_dir/tests/controller-async/wobbegong-linux-qt6-controller-async-tests"
```

Build the existing Rust host and run the deterministic native Qt/QML lifecycle
test. The host path must be canonical, absolute, regular, non-symlink, and
executable:

```sh
cargo build -p wobbegong-client-core-stdio-host --locked
qt6_spike_core_host="$(realpath target/debug/wobbegong-client-core-host)"
QT_FATAL_WARNINGS=1 QT_QPA_PLATFORM=offscreen QSG_RHI_BACKEND=software \
  "$qt6_spike_build_dir/app/wobbegong-linux-qt6-spike" \
  --self-test --core-host "$qt6_spike_core_host"
```

The self-test retains the v2 lifecycle, room selection, pages 0–63 and 64–127,
20-result `attachment` search, mark-read, three exact moratorium denials, lock,
post-lock denial, and re-unlock checks. It additionally previews the fixed
two-metadata accessibility composer, proves a pending request cannot amplify
into a second request, manually advances and refreshes an image request before
cancelling it, then drives a document request through 2,500/5,000/7,500 basis
points, the exact retryable synthetic failure, one fresh retry, and `ready`.
Calling retry again while that fresh request is pending returns the exact
nonterminal `RequestNotRetryable` result. Lock synchronously removes the
composer and attachment projection; post-lock composer and attachment calls
return `ProfileLocked`. Re-unlock requires a fresh room selection, and selecting
a different room leaves no current attachment before an empty fixed status
composer succeeds. It loads the embedded QML while unlocked and verifies
exactly three room, 64 current-page, 20 search, one current composer-attachment,
and three disabled-contribution delegates. After locking through the native
controller, it verifies destruction of the unlocked loader item and removal of
every projected model and delegate. It captures QML
load/runtime warnings and criticals without reproducing their
content and fails at a fixed local stage if any occur. The hostile-host suite
checks the exact argument, locale-only environment, fixed working directory,
session, core limit, sealed executable descriptor, a bounded inherited-
descriptor scan with a live sentinel, invalid zero/oversize frame lengths,
fragment-plus-EOF, header EOF, timeout, trailing bytes, bounded leader
shutdown, selected-room projection drift, success before room selection,
composer/attachment success without required local state, pending-versus-
capacity precedence drift, a successful second start while one request is
pending, exact locked-versus-unselected authority, retry capacity without an
active request, sticky start/retry `CapacityExceeded`, impossible later
allocation success, modeled nonterminal locked-room errors, and the documented descendant
noncontainment. The separate controller suite verifies extreme-timeout rejection
before worker allocation, worker-thread dispatch, single-flight/no-queue
behavior, UI responsiveness during a stalled post-construction response,
bounded protocol timeout, idempotent terminal cancellation, synchronous lock
redaction, late-success discard, best-effort regular-file cancellation before
construction, bounded destructor waiting for that local fixture, and one
completion on the UI thread. It does not claim transactional rollback,
first-launch filesystem bounds, or backpressure. The offscreen plugin supplies
no displayed-GUI, screen-reader, keyboard, AT-SPI, Wayland, X11, or physical-
device evidence.
