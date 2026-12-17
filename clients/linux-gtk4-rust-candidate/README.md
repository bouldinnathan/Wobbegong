# GTK Rust comparison client

A separate, explicitly synthetic GTK/gtk-rs application for the open
[ADR 0013 comparison](../../docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md).
It uses the existing [ClientCoreApi fixture](../../crates/client-core-api/README.md)
in process. It does **not** connect to the encrypted client, plaintext prototype,
repository, keyring, carrier, or contributor subsystem.

Run locally on your desktop:

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo run --locked --offline \
  -p wobbegong-gtk-rust-candidate --features synthetic-gui
```

The binary is absent from the default feature selection. It accepts zero or one
bounded synthetic URI argument (optionally after `--`); the core decides whether
the scheme and route are permitted. No host registration is installed automatically.
Explicit desktop launch uses ordinary stock GTK display discovery; it is not
the exact-stream admission required for the separate encrypted client. The
private GTK patch is not used, linked, installed or promoted. gtk4 0.10.3 and
its existing locked dependencies are reused without version changes. Matching
gdk4-wayland/gdk4-x11 0.10.3 bindings provide native parent-window handles.

## Working surface

Create a synthetic profile, simulate second-device approval, unlock, and select
a room. Three rooms expose synthetic unread counts and a 10,000-row `ListView`.
The list stores ordinal/epoch metadata, not 10,000 content projections; widget
binding asks the core for one bounded row. Search offers the three fixed fixture
terms and at most 20 matches. Composer controls select fixed templates and up
to four attachment-metadata records. Preview sends nothing and opens no file.

Metadata request controls exercise queued state, manual synthetic progress,
cancellation, fixed failure and one-use retry through the existing core. The
request uses the explicit **Next request target** selector (image by default),
independent of composer attachment order or clearing. The selector cannot
change during pending work. Choosing the target for a later request does not
change an existing request or its retry. Neither kind represents a real file.
**Refresh request** re-reads core state and displays the original request's
filename, media type, size and progress/state without advancing the clock or
creating work. Locked, missing, stale or mismatched requests cannot expose
attachment metadata. This is not real-time transfer or
deadline evidence. The core retains at most 64 request records per session;
exhaustion refuses, and lock clears the records. Room switching refuses while
a request is pending, and clears old composer/request projections otherwise.

Lock clears content, selection and request state. Re-unlock requires fresh room
selection; the request target is hidden until a room is selected, then resets
to image. Old timeline epochs cannot render. Widget callbacks do not retain
core borrows across GTK calls. Closing retires the local synthetic session;
it is not the encrypted client's Detach protocol or a memory-erasure guarantee.
Diagnostics display the core's bounded redacted fixture export and offer an
explicit native save dialog. Publication creates a new file without overwriting
an existing destination; cancellation and stale owners refuse publication. Contribution controls
exercise unconditional denials under both active moratoria, not activation.

**Refresh local status** works before profile creation without creating a
profile or session. After creation it reads the core's local-service status;
all five experimental/local/network/platform/projection flags are displayed.
The expandable read-only overview shows three generic timeline samples, the
total row count and the three disabled contribution explanations. Reading it
does not select a room or advance work. Lock, stale session and close hide it.
Preview displays its returned destination independently of the navigation header.
Missing room/request explanations are candidate-local display labels; underlying
core error codes and checks are unchanged.

**Check incompatible adapter (synthetic)** submits the fixed unsupported API
version 0.0 to the core's existing exact-version negotiation and displays
`VersionMismatch`. It does not replace the active negotiated handle, create a
profile, advance pending work or unlock anything. The ordinary close and lock
checks still apply. This exercises a local compatibility refusal; it does not
implement database migration or a second external adapter process.

## Synthetic local restart state

Normal startup opens `$XDG_DATA_HOME/wobbegong-synthetic-gtk` (the platform user
application-data directory when the variable is absent). The Rust core creates
missing directories through no-follow traversal and owns the schema and files.
Only fixed synthetic approval and unread counters are stored, unencrypted; no
identity, message, key, unlock authorization, session, call, or pending request
is persisted. Restart always creates fresh capabilities and a locked profile.

A single worker performs startup, explicit legacy migration and atomic saves.
The UI retains only one pending latest snapshot while a save is running. Close
waits for queued saves and the worker to terminate. A successful rename followed
by uncertain durability is reported as published with uncertainty, never as a
rollback. Corrupt, unsupported, unsafe or busy stores refuse startup without
silently replacing existing data. Interrupted staging is discarded only after
the committed snapshot has been validated, with a visible recovery explanation.

The core's process-interruption controls do not establish power-loss safety or
secure-storage admission. The transient `build` test seam still creates an
in-memory session; native persistence tests exercise the normal startup path.

## Synthetic call controls

The expandable synthetic call panel uses the opt-in Rust core call owner. Start,
mute/unmute, deafen/playback, built-in/headset fixture selection and hangup
operate on one opaque call per session. Navigation preserves the call; lock,
close and core-session loss retire its projection. The core rechecks every
operation; widget sensitivity supplies no authority.

The preview is an animated two-color test pattern, limited to 160×90 and one
update per 100 ms. It holds no frame buffers, files or native device handles.
Lock/hangup/close remove its timer and hide it immediately, including reentrant
lock during publication. All labels identify synthetic behavior. Real audio,
camera and video transport remain unavailable.

**Select screen or window…** explicitly opens the desktop ScreenCast portal.
The candidate retains an exported parent-window handle and one private bus
connection per attempt. It requests one nonpersistent monitor/window selection;
it opens only the portal-granted PipeWire remote and copies bounded packed-video
frames into a local preview. Frames do not cross the general client/core bridge
or go to a network peer. The capture accepts supported readable CPU buffers,
owns one bounded frame slot, and rechecks the original owner/core/window guards
before and after publication. Cancel, lock, hangup,
close, window unmap, core-call loss and backend revocation retire the selection.
A replacement attempt waits for connection cleanup. Unsupported window export
or portal service displays a fixed unavailable/refused state. Actual desktop
backend selection/release, preview clearing, reentrant release/lock/unmap,
pending chooser cancellation, and frontend/backend-process-loss checks pass
in an isolated synthetic desktop with the pinned task backend and PipeWire
module. Selected video nodes return to the initial count. This does not establish
the same behavior for an installed stock backend: the earlier stock wlr 0.8.1
frontend-loss orphan remains recorded. Mock protocol evidence is separate;
human chooser interaction and network frame delivery remain unverified.

An [experimental backend staging recipe](../../packaging/linux-portal-backend/README.md)
pins the upstream source, creator-lifetime and readable-buffer fixes, chooser
cleanup, and companion PipeWire module used by these tests. It does not replace
the installed desktop service or
establish a supported deployment configuration.

## Simulated external navigation

The expandable external-navigation panel supplies only fixed local link and
notification events to the existing core. Receipt creates one inert pending
action, including while locked; it never unlocks, authorizes or navigates.
The panel refuses a second receipt until the first action is executed or the
candidate closes. This panel supplies no native notification bodies or arbitrary
input; the native action bridge below is separate from these fixed controls.

Unlock, explicitly authorize, then execute to navigate to the synthetic general
room or an empty synthetic inbox. The core consumes the action once. Lock
retains the pending action but invalidates its authorization; re-unlock does
not authorize or navigate automatically. Locked output hides the route kind.
Navigation refuses while a metadata request is pending, without consuming the
action; cancel or finish that request first. Successful navigation clears the
previous timeline epoch, composer and request projections.

Fixed rejection choices exercise the core's scheme/route, query, fragment,
NUL, UTF-8 and size checks. Only a fixed error code is displayed, never the
input bytes. Authorization labels and button sensitivity describe core state;
the core rechecks every command. This is a comparison workflow, not real user
authentication.

## Live native actions

The application uses one GIO instance per session. Its live `native-link` action
accepts a string and passes its bytes directly to the core's bounded synthetic
link parser. `native-notification` receives only the fixed inbox action. Both
create inert pending actions; neither unlocks, authorizes or navigates. Inputs
are never echoed or persisted. A second receipt is refused while one is pending.
Closing the window retires its action registrations; stale callbacks cannot
reopen a closed model.

“Send test notification” submits a fixed GIO notification with a fixed inbox
action. Submission is not proof that a desktop notification service displayed
it. A task-private Mako/Wayland test verifies the rendered fixed popup, injected
pointer click, locked pending receipt, explicit authorization and retirement;
see `target/step09-shared-trace-20261025/notification-daemon-v2/` for evidence.
This is synthetic desktop evidence, not human approval.

Native actions are registered before the store opens. At most one input of up to
256 bytes can wait in memory during startup; another receipt is refused rather
than replacing it. Failed or closed startup discards the waiting input. Delivery
to the restored locked model still requires explicit unlock and authorization.
The application forwards later command lines to its existing GIO instance.

For isolated desktop testing, `scripts/stage_gtk_candidate_desktop.py --root NEW_DIR
--binary ABSOLUTE_BINARY` creates a new private XDG data root containing the
synthetic scheme handler, its default association and a D-Bus activation service.
The helper refuses existing roots and executable paths requiring quoting. It does
not update the host's desktop defaults. End-to-end URI/service activation evidence
is still pending; live notification evidence above does not establish cold-start
delivery.

## Still incomplete

This is an initial implementation of the named GTK Rust candidate, not a
complete [six-section comparison slice](../linux-desktop-candidate-contract/README.md).
The complete frozen v3 36-step functional trace now has actual-widget replay
evidence for this candidate. Other candidates and required evidence classes
remain incomplete. Full native notification/protocol integration and secure
storage remain incomplete.
The synthetic disk store now joins startup, migration and restart with a
locked restoration; native end-to-end verification is recorded separately. Synthetic
call controls and local portal preview exist; real audio/camera transport and
remote screen delivery remain open. Diagnostics support bounded native file export. The application
calls out its media, storage and secure-client gaps. A synthetic profile or
approval is not a real identity.

The native attachment picker now uses asynchronous GTK `FileDialog`, with one
pending request or retained local file reference. It rechecks the core-issued
session/room context, navigation epoch and request identity; cancellation,
lock, navigation, unmap and the original deadline retire selection. It does not
read the file, expose its path, or send attachment content. Local tests and an
actual GTK injected-completion test cover stale/cancelled callbacks and
reentrant lock/unmap publication. Actual local GTK FileDialog selection,
pending cancellation and dialog dismissal pass on an owned synthetic file in
the private Ubuntu desktop. The complete 17-test native/display registration
set also passes on the exact picker candidate, recorded as
`E.STEP09.FILE-PICKER-REGRESSIONS.20261026`. Real portal-backed cancellation
and GTK backend-process loss also pass in the isolated Ubuntu harness.
The picker now watches the portal owner before opening the native dialog and
cancels selection on subsequent owner changes. On candidate `76738038`, frontend
loss reaches the real client terminal callback, but the GTK backend chooser
still remains mapped at the original test deadline. This combined failure is
retained in `E.STEP09.FILE-PORTAL.FRONTEND.V3.20261026`. Backend-loss and 13
selected native/mock controls pass on this artifact, including cancellation
before initial bus observation; the older complete-suite result above applies
to its original artifact. Teardown removes owned processes and scratch.
Frontend-loss backend cleanup and successful portal-backed file selection
remain unaccepted.

A task-local GTK portal backend prototype now watches each FileChooser request's
exact D-Bus caller and closes the dialog when that caller disappears. A fresh
unmodified-source control reproduces the orphan window; the patched backend
passes frontend- and backend-loss tests with the same client and portal frontend,
under the original bounds (`E.STEP09.FILE-PORTAL.FRONTEND.V4.20261026`). The
prototype is not installed or packaged. Broader caller-lifetime controls and
successful portal-backed selection remain required before integration acceptance.

The next prototype (`45c71f23`) passes two-caller isolation, unrelated disconnect,
multiple requests per caller, eight mapped cancellation cycles and fresh real
frontend/backend-loss integration. Immediate queued OpenFile/Close still fails
with `UnknownMethod` in the private backend protocol harness; that failure is
recorded separately as `E.STEP09.FILE-BACKEND.QUEUED.V2.20261026`. Export/dispatch
ordering needs investigation before claiming complete cancellation coverage.
The real frontend reproduces this gap too: immediately closing the returned
request handle fails, then a chooser appears and both request objects remain
exported (`E.STEP09.FILE-PORTAL.QUEUED.V1.20261026`). Mapped-dialog cancellation
passes do not establish correctness for this early-cancellation path.

The ordered-admission prototype (`0d213a4e`) addresses that race by retaining
an early Close for its exact caller/request until cleanup completes. Both
original queued-cancellation tests now pass eight cycles, alongside caller
isolation, foreign/duplicate request refusal, terminal path reuse and fresh
GTK service-loss integration. These results are retained separately from the
failures above. Sanitizer/exit-lifetime verification, reproducible packaging and
successful portal selection remain open; this backend is still task-local.

An ASan/UBSan build of the same source passes the direct cancellation,
adversarial and readiness-gated frontend controls with no address/UB reports.
Normal exit with unsuppressed leak detection fails, reporting 335,936 bytes in
8,908 allocations. That failure remains open for baseline comparison and
cleanup review; passing live checks does not establish leak-free shutdown.
The unmodified distro backend reports exactly the same exit totals in paired
zero-dialog and eight-dialog workloads. The measured patch adds no reported
leak in those cases; the existing exit-cleanup failure is still unresolved.

A separate ownership fix now destroys and releases the chooser's temporary
parent window. Weak-reference diagnostics showed eight hidden parents surviving
eight cancellations before the fix, and zero surviving after every cancellation
with it. Fresh ASan/UBSan lifecycle controls pass on the build without counters.
The reported exit leak total is unchanged and remains a separate open issue.

Keyboard/Orca/AT-SPI, scaling/RTL, physical rendering, media, package lifecycle,
bridge/fuzz/sanitizer review, dependency-license closure, provenance and
predeclared performance/coexistence measurement remain open. The workspace
inventory records the new package's unresolved license; it is not distribution
authorization. No framework has been selected and no production gate changed.

## Checks

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo test --locked --offline -p wobbegong-gtk-rust-candidate \
  --features synthetic-gui -- --test-threads=1
```

The original two actual GUI tests are ignored by default and require the separate
[owned-headless runner](../../scripts/run_gtk_rust_candidate_tests.py). Supply
an independently authorized private Weston 15 prefix; the runner downloads or
installs nothing. It builds only this candidate test binary, creates its own
headless compositor/runtime, excludes ambient desktop/session-bus selectors,
and requires both exact native tests to pass before reporting success. They
run in separate processes, with the original ten-second internal and thirty-
second parent deadlines per case. The previous process must be confirmed
terminal before the next starts; a cleanup failure remains fatal.
It bounds
output and waits, checks the compositor remains alive, and kills/reaps its owned
process groups even after failure. It does not sandbox a malicious replacement
build/toolchain or a child escaping its process group.

The trace test embeds the unchanged `fixture.v3.json` as its expected result,
drives real controls and decodes widget labels rather than using model views
as the oracle. Refusal cases deliberately emit disabled controls to check the
underlying refusal, not claim those inputs are available in the UI. Each button
needs fresh result publication; a disconnected control cannot reuse a stale
denial. Request summary and metadata must agree, and composer output must name
the actual preview destination. The runner bounds and pins fixture bytes before
and after build; only two successful cases produce the 36-step trace report.
Existing locked `serde_json` is a dev-test dependency only, not a new runtime
JSON interface or external version change. This is functional evidence, not
formal verification or protection from a malicious same-user build toolchain.

The test-only environment selects stock GTK's Cairo renderer and disables
accessibility integration, on a fixed 1280×960 headless output. Native widget
results from that configuration are
not GPU, accessibility, trusted compositor or physical-screen evidence. Raw
child output is discarded; private scratch directories are retained. See
[the dated test record](../../docs/TESTING.md#gtk-frozen-displayed-trace-2026-09-12)
for what actually ran.

The expanded candidate registers 15 native/display tests, including portal,
preview and monitor controls. The original two-test runner does not execute this
whole set. Exact-artifact Ubuntu campaigns and their coverage audit are retained
under `target/step09-shared-trace-20261025/gtk-preview-service-loss-v1/`, with
tracker evidence `E.STEP09.GTK-PREVIEW-SERVICE-LOSS.20261026`. All 15 registrations
have passing evidence on candidate SHA-256
`f25e6f455eb2f66158a0fbe939dd0a852fe197227b720294bdd5193fd87512e6`.
Those campaigns removed owned guest scratch and transferred binaries after
retaining fixed results. This is scoped functional evidence; accessibility,
full candidate comparison and production acceptance remain open.
