# Experimental Linux GTK4 control shell

This directory is a local, synthetic Linux-desktop spike for the experimental
`ClientCoreApi` boundary. It is not a production client, a framework-selection
decision, a stable IPC contract, an installable package, or evidence that Linux
desktop is supported.

The production shell displays only fixed synthetic profile, room, timeline,
unread, search-result, composer-preview, attachment-metadata, and resource
labels supplied through the strict experimental
`org.wobbegong.client-core-stdio/v3` local child-process protocol. The frozen v2
adapter and tests remain available separately. The v3 shell accepts no identity
or recovery secret, arbitrary conversation text, file path or bytes, peer or
server address, request identifier or clock, executable job, valuable credit,
token, bid, or payment. Its application code creates no listener or
application-controlled network destination, temporary file, persistent
profile, notification, portal request, secret-store item, or background
service. The `Gtk.Application` is explicitly non-unique and has no application
ID, so it does not claim a D-Bus name or accept remote activation. GTK and the
desktop runtime may still use ordinary display/session transports and services
for rendering and settings; the only shell-to-core application-data path is
the direct anonymous pipe pair.

Both independent moratoria remain active:

- the **crypto-economic moratorium** prohibits live or transferable credits,
  tokens, wallets, rewards, bids, auctions, settlement, slashing, and cash
  paths; and
- the **workload-safety moratorium** prohibits anonymous external jobs,
  requester-supplied or arbitrary code, private AI work, training, and
  fine-tuning.

Storage, bandwidth, and compute switches are permanently disabled. A separate
“Verify disabled” button still asks the core host to activate the selected
resource and accepts only the structured `MoratoriumActive` denial. An
unexpected success is a terminal protocol failure.

Platform delivery remains, exactly: **Linux desktop**, then
**GrapheneOS/no-Google**, then **broader Android**, then **Apple**. This tree
contains no mobile project, target, package, binding, build, or probe.

## Local dependency evidence

The development host inspected on 2026-08-02 provided:

- Python 3.14.6;
- PyGObject 3.56.3;
- GTK 4.22.4;
- GLib/GIO 2.88.2; and
- Zenity 4.2.2, which is not used by this shell.

The runtime check requires GTK 4.14 or newer and PyGObject 3.48 or newer. It
imports and version-checks GTK without calling `Gtk.init`, creating an
application, or opening a display:

```sh
python3 clients/linux-gtk4-spike/wobbegong-linux-spike --check-runtime
```

The managed development shell had no usable display or session-bus connection,
and Orca/Accerciser were absent. Therefore this directory makes no Wayland,
X11, portal, keyring, AT-SPI, keyboard-only, screen-reader, package, device,
performance, or accessibility conformance claim.

## Running local checks

The headless self-test uses only the in-memory fake core and never imports GTK:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  clients/linux-gtk4-spike/wobbegong-linux-spike --headless-self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s clients/linux-gtk4-spike/tests \
  -t clients/linux-gtk4-spike -v
PYTHONPYCACHEPREFIX=/tmp/wobbegong-gtk4-pycache python3 -m compileall \
  -q clients/linux-gtk4-spike
```

The separate real-host tests build the experimental Rust child. Together they
exercise the frozen v2 room-browsing flow and the v3 fixed composer preview,
manual attachment progress, cancellation, deterministic failure, one-use
retry, room-switch invalidation, post-lock denial, and all three exact
moratorium denials over the anonymous pipes:

```sh
cargo build -p wobbegong-client-core-stdio-host --locked --offline
WOBBEGONG_CORE_HOST="$PWD/target/debug/wobbegong-client-core-host" \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s clients/linux-gtk4-spike/tests -t clients/linux-gtk4-spike \
  -p 'test_real_host*.py' -v
```

Those tests remain local and headless; they do not import or launch GTK.

The default GUI command expects an explicit absolute core-host executable. Its
default is `/usr/lib/wobbegong/wobbegong-client-core-host`. A development
override is accepted only when it is also absolute:

```sh
python3 clients/linux-gtk4-spike/wobbegong-linux-spike \
  --core-host /absolute/path/to/wobbegong-client-core-host
```

The isolated launcher ignores `PYTHONPATH` and user site packages. The shell
starts that exact path without a shell or `PATH` lookup. It uses one pair of
anonymous stdin/stdout pipes, `close_fds=True`, a new child process session, a
minimal locale-only environment, no temporary files, and no application
listener. The production session always invokes `--stdio-protocol-v3` and
requires the exact protocol identifier and version `3.0`; neither is caller-
selectable. The frozen v2 adapter still invokes only `--stdio-protocol-v2` and
is exercised by its original tests. The child protocol is experimental JSON
framed by a four-byte
unsigned big-endian length. Payloads
are limited to 65,536 bytes. It rejects duplicate or unknown keys, unknown
versions, non-integer numbers, nulls, excessive nesting, oversized strings or
collections, wrong response/request identifiers, and concurrent calls. Every
timeout, EOF, malformed response, or invariant breach closes the session and
terminates or kills the child.

## Closed protocol-v2 browsing slice

After unlock, the initial three-row snapshot is not mounted as a browsing
page. The user must select exactly one of `synthetic-general`,
`synthetic-accessibility`, or `synthetic-diagnostics`. The control can then:

- replace the rendered timeline with exactly one requested page of at most 64
  rows, using integer starts in the fixed `0..9999` range;
- load the next page only from the prior response's integer `next_start`;
- search for exactly `status`, `attachment`, or `retry`, with a fixed maximum
  of 20 results; and
- mark only the selected room read, replacing all three ordered unread counts
  from the host response.

No arbitrary room name, search text, message text, server, peer, path, or
cursor crosses the boundary. The parser verifies exact response keys, types,
room and result ordering, ordinal/kind/label correspondence, totals, page
boundaries, and unread-total consistency. Rust handles remain inside the host.

Every GUI request is performed by the existing single worker-thread path; the GTK
main thread only updates local redaction state and renders completed owned
views. Buttons have explicit visible names, timeline rows include their ordinal
and fixed accessible label, and search results are separately labeled. These
semantics are reviewable controls, not AT-SPI, keyboard, screen-reader, or
accessibility-conformance evidence.

When idle, locking synchronously removes room, selected-room, timeline, search, unread,
and contribution projections before waiting for the host. The host retains its
opaque selected-room capability internally; a post-lock page request must
return the modeled `ProfileLocked` error. The controller treats that error as
another redaction boundary and never restores prior content. A later successful
unlock clears the adapter's retained selection, so paging, search, and
mark-read require another explicit room selection.

## Isolated protocol-v3 composer and attachment slice

Protocol v3 retains the closed v2 browsing operations and adds a preview-only
composer plus metadata-only attachment lifecycle. The GTK surface has no text
entry, file chooser, drop target, clipboard action, or send control. Its only
composer action prepares the fixed `accessibility-check` template with the
fixed image- and document-metadata fixtures. Nothing is stored or sent.

The two start controls select either a successful image-metadata fixture or a
document-metadata fixture whose fourth manual step produces the fixed
`synthetic-transient` retryable failure. The only lifecycle controls are:

- refresh the current fixed projection;
- advance exactly one deterministic 2,500-basis-point step;
- cancel a pending fixture with the fixed `user` reason; and
- consume the failure's one-use retry, which creates a fresh successful
  synthetic request.

Request identity, deterministic time, deadline, and retry authority remain
inside the Rust host and Python session adapter. The UI sees only fixed names,
media categories, declared sizes, and the exact queued, progress, ready,
cancelled, or failed state. The `Gtk.ProgressBar` and adjacent fixed state label
render manual progress; there is no polling, event stream, background transfer,
file I/O, rollback, or real asynchronous workload cancellation.

The v3 adapter also checks nonblockingly that no host-output byte or EOF is
already queued immediately before a request and immediately after its one full
response frame. Preloaded or adjacent unsolicited frames are terminal protocol
violations. A child can still race a delayed write after the post-response
check; it is detected only if it remains queued at the next pre-request check.
This narrows deterministic ordering evidence and is not a transport sandbox or
proof against a malicious local process.

The existing one-worker/single-flight GUI path executes each bounded protocol
call away from the GTK main thread and rejects queuing a second action. Locking
still redacts synchronously before host acknowledgement, now including composer
and attachment projections. Closing the window also redacts synchronously,
invalidates an action epoch, requests child cleanup, and discards a worker result that
arrives after close before it can be rendered. Selecting another room, locking,
and a fresh unlock all clear attachment authority; fresh selection and a fresh
request are required afterward.

### Atomic worker publication and callback ownership

The normal v3 window now reserves one opaque controller-local callback ticket,
runs the worker through `run_async_action(ticket, action)`, and accepts its
result only in the owning GTK thread's `complete_async_action` callback. The
worker transforms a private staged controller state; it cannot expose partial
room/composer/attachment changes through the published state or its return value.
Only one worker and one ready result are retained. An unfinished completion
refuses another action with `SessionBusy`, without another core call.

Both dispatch and acceptance retain the original ticket/epoch. Local invalidation
before worker entry cannot turn old work into a fresh synchronous action. Foreign,
wrong-thread, duplicate and stale callbacks do not consume another slot or erase
newer content. Lock-attempt redaction discards ready views immediately; terminal
failure and close permanently fence the controller and close its session.
The window checks its own current ticket before clearing busy state or rendering.
Plain synchronous controller calls remain available to headless fixtures;
asynchronous callers must use the dispatch wrapper, not an unbound method call.

This is synthetic v3 UI ownership, not the separate stdio v4 reference protocol,
native lifecycle joining, authenticated IPC, cancellation of an already-running
core operation, rollback, memory erasure or physical key/data separation. The
busy UI still disables room/cancel buttons during a worker; Lock now has the
explicit interruption path below. Local
invalidation tests are not proof of a responsive native lock/suspend path. A
blocked GTK event loop can delay cleanup/rendering; retained state is bounded,
but no new callback wall-clock deadline is claimed.

The [dated test evidence](../../docs/TESTING.md#gtk-atomic-response-publication-2026-09-07)
records 22 new headless regressions and an actual own-window held-callback test,
plus execution of the headless controller selection on the prepared Ubuntu SSH
account. Test automation remains source-only; no launcher flag or package hook
was added.

### Responsive local Lock during pending work

The fixed **Lock and remove content** control remains available while an action
is pending, including first unlock. Since the stdio protocol is single-flight,
busy Lock does not queue a second RPC or invent an acknowledgement. It calls
`end_local_session()` to immediately invalidate publication, discard staged and
published projections, detach the old window ticket and remove mounted content.
The local session is terminal, all action controls are disabled, and the client
must be restarted. The window explicitly distinguishes this from an acknowledged
core lock. Ordinary idle lock still uses the existing lock/reunlock workflow.

One background worker requests closure after rendering the cleared view.
Controller terminal paths share one close-attempt latch; repeated clicks,
window destruction and late callbacks cannot start multiple underlying closes
or restore old views. Lock still clears the window when a worker has already
fenced the controller but is blocked closing its session. State ownership is
released before cleanup. Application exit waits up to one second for an already
started close attempt after its event loop ends; this is not a process-containment
or memory-erasure guarantee. If cleanup-thread creation fails, the fallback
attempts cleanup synchronously and can delay painting/input; nonblocking behavior
is not promised under that resource-exhaustion condition or a stalled GUI loop.

The [dated evidence](../../docs/TESTING.md#responsive-gtk-lock-2026-09-08)
distinguishes headless fake-session checks, actual own-window button tests and
remote headless execution. The existing GUI test API still waits for settled
GTK operations; these interruption tests drive the ordinary button directly in
their own window, not a new concurrent automation command. There is no native
desktop lock/suspend, cancellation/rollback acknowledgement, secure transport,
real key custody or production enablement in this synthetic client change.

### Direct session close and retained-state publication

The normal `V3StdioCoreSession` now owns the complete public operation, including
post-response validation. A second operation refuses with `SessionBusy` instead
of entering after the pipe read but before the first validator finishes. Each
operation uses one small immutable retained-state draft; inherited v2 validators
see that stable draft without changing the frozen v2 adapter or wire formats.
Only a validated operation can atomically publish its draft to the shared cache.
That guarded commit is the acceptance point, not delivery to a GUI/caller.

`close()` first terminally revokes and clears that shared cache, then runs the
existing bounded child cleanup without waiting for the operation lock. A late
operation whose commit follows close returns `SessionClosed`; modeled errors
keep their existing
safe code but cannot restore denial/attachment/unlocked cache markers after
close. New public operations refuse even while the old operation or process
cleanup is still pending. Normal modeled denials still update precedence state
while open. Unexpected local exceptions revoke the session and propagate.

This protects direct session callers as well as the controller. It does not
cancel an already admitted host command, retract a value accepted before close
(even if the caller has not received it yet), erase a worker's private draft
before it unwinds, or prove native lock/suspend
acceptance. The source-only v4 adapter retains its separate operation/deadline
owner; these v3-private locks do not replace it. No testing import or launch flag
was added to the normal package. See the [dated evidence](../../docs/TESTING.md#v3-terminal-session-publication-2026-09-08).

## Explicit non-claims

A separate [source-only GTK v4 experiment](../../testing/gui_api/README.md#separate-gtk-v4-response-owner-experiment)
now connects attachment refresh to bounded one-use core response views and
validates the deterministic v4 generation/deadline contract. It reuses this
window's callback publication owner through a private fixed-factory runner;
the ordinary launcher still fixes its v3 session. V4 code and launch options
remain exclusively under the excluded testing tree. All data are synthetic;
there is no native lifecycle, keyring, encryption or transport join.

Passing these checks proves only deterministic controller behavior, hostile
frame/projection rejection, the real Python-to-Rust v2 and v3 child flows for
fixed synthetic data,
the GTK import/version floor, and the shape of a local synthetic UI. It does not
prove the proposed protocol is safe or stable, GTK was selected, the UI can
open on a supported desktop, locked content is absent from process memory,
accessibility is correct, or any Linux support gate has passed. It also does not
provide cryptography, networking, identity, recovery, persistence, a
homeserver, contributor daemon, real rooms, message composition or sending,
attachment selection or transfer, files, notifications, media, portals, secure
storage, diagnostics submission, packaging, signing, updates, reproducibility,
or device tests.
