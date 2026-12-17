# GTK4 encrypted diagnostic control candidate

Nondefault evidence only. This is the GTK4 Rust control permitted by
[ADR 0013](../../docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md), not a
framework selection, installable client, display authorization or release.
Default builds contain no toolkit, encrypted peer or renderer API.

The 2026-10-15 contact import draft adds **Import contact**, **Choose invite file**,
**Choose signed history file**, **Request contact comparison** and **Continue to
comparison prompt**. Clear displayed content before beginning an import. Choose
the original binary invite and signed history files; no text re-encoding or path
is sent to the core. File selection alone establishes no trust. The bounded
history stream uses one protocol chunk, and successful comparison displays the
entire safety code without marking the contact verified. The last button requests
the separately authorized prompt, where the actual comparison takes place.
Clear the checked result before another operation. Closing during confirmation
may leave an uncertain outcome that must be reconciled after reopening.
The existing launcher must explicitly admit the separate contact prompt; the
GTK client does not select or authorize its executable. The fixed renderer
allowance and all production gates remain unchanged. Local model/file checks
and builds are separate from displayed GTK/native workflow acceptance; see the
[current evidence](../../docs/TESTING.md#gtk-contact-import-and-confirmation-2026-10-15).

The 2026-10-14 abandonment follow-up stops the exact passive lifecycle observation
before submitting a mutation. It waits for the correlated Stopped event and
rechecks the original preview without renewing its age. Only clearing the checked
outcome is available until result/resource/preview disposal finishes; observation
is then installed again through the ordinary checked request flow. This prevents
the mutation's native lifecycle update from interrupting its own content workflow.
Model tests and builds do not establish actual GTK/native acceptance. See the
[transition evidence](../../docs/TESTING.md#gtk-abandonment-observation-transition-2026-10-14).

Work resumed on 2026-10-14. History paints now bind both the original request and
the local row offset: navigation during a GTK setter invalidates an interrupted
paint even when the journal request has not changed. Original checked-view and
post-setter lifetime checks remain mandatory. Six additional synthetic regressions
cover page replacement and literal journal/review/outcome projection; the controls
still await displayed GTK and combined native acceptance. See the
[current evidence](../../docs/TESTING.md#gtk-history-paint-binding-2026-10-14).

Checkpoint 2026-10-13: the profile candidate now contains draft contact-history
and abandonment controls. It displays four rows from a bounded 32-entry journal,
requests review only for unfinished entries and leaves fresh authentication and
consent to the separate trusted prompt. Submitted operations retain an uncertain
status on connection loss until exact result/resource/preview retirement completes.
Compilation and synthetic state tests do not establish displayed GTK or native
acceptance. That checkpoint paused work by user request; widget/reentrancy/lifetime acceptance,
the combined supervisor failure and recovery reconciliation remain open. See the
[checkpoint evidence](../../docs/TESTING.md#gtk-journal-draft-and-requested-checkpoint-2026-10-13).

The original diagnostic binding consumes the existing `LinuxGuiPeerV1` and an
already-open caller display after GTK initialization. It does not open a display, initialize GTK,
read environment selectors, spawn a child or offer a plaintext fallback.
Installed code/loader, the actual display connection, lifecycle and human
authorization remain independent prerequisites. Existing Python/Qt/web
prototypes and normal launchers remain untouched.

The separately opt-in [credential experiment](#dedicated-credential-surface-2026-09-16)
opens an explicitly selected desktop and owns a separate hardened authentication
broker. It is not part of the normal profile client or diagnostic binding.

The original feature supports only encrypted redacted diagnostics. The separate
profile feature below adds fixed browsing, locked selection, terminal detach,
a request for separately enabled authenticated unlock and the candidate reader
described below. It does not enable message sending, file attachment transfer, media, bots, carrier
or contributor authority. GTK can
retain plaintext labels and pixels: clearing widgets is not verified memory
erasure or protection from a compositor, screenshots or accessibility services.

`GtkDiagnosticSurfaceV1::new(peer, &display)` consumes one peer; `present()` shows
only the candidate's window, and `close()`/Drop retire its timer, widgets and
peer without closing the caller's display or quitting a shared main loop. There
is no exported widget handle, mutable peer, arbitrary-command input or external
automation endpoint. The existing source-only GUI test API is not silently
connected to this new candidate.

The two controls are **Check encrypted channel** and **Close**. The check stays
disabled until encrypted protocol startup completes and while its single
diagnostic request is pending. Accepted/terminal/view/consume/retirement events
must follow the fixed order. Only a fixed success label is published, after an
unavailable-lifecycle diagnostic view and checked retirement; even diagnostic
counters are not copied into GTK. Errors, unexpected events and callback panic
retire the peer. A sticky failure fence handles nested callback borrow refusal
after the outer borrow releases. Protocol and GTK polling remain cooperative,
not a wall-time or preemptible-erasure guarantee.

Deliberate display closure synchronously retires the peer and renderer. A click
checks display liveness even if another closed-signal listener runs first;
label notifications cannot republish a stale enabled state. Teardown retains
the display-loss handler through window destruction, including nested toplevel
removal notifications. Abrupt Wayland compositor loss is different: native GTK
can exit the process without Rust Drop or widget-retirement observations.

GTK Rust 0.10.3 is pinned for this experiment (upstream MSRV 1.83); native GTK
4.14+ is required only for the explicit feature. Dependency/license/advisory,
packaging, performance, accessibility and actual Wayland acceptance are not
completed by compilation. This crate has no release authorization or selected
repository license; the existing license inventory's stdio-host dependency
closure does not audit this separate GTK dependency closure.

```sh
cargo test --locked --offline -p wobbegong-secure-client-gtk-control
cargo test --locked --offline -p wobbegong-secure-client-gtk-control \
  --features linux-gtk-control-evidence
```

Both commands are display-free; neither is actual displayed-window evidence.
The secure launch contract still carries no
admitted display connection; there is deliberately no new launcher here.

## Dedicated contact comparison prompt (2026-10-11)

`linux-gtk-contact-prompt-client` builds the separate inherited-entry executable
`wobbegong-contact-comparison-prompt` and `GtkContactComparisonPromptV1`. It requires
an independently admitted sealed executable and an explicitly trusted Wayland
desktop. Direct CLI launch refuses; no input, success flag or fixture selector is
accepted by this binary. This feature does not pull in PAM/password authentication
or install a consumer in the normal profile launcher.

The prompt displays the entire 32-byte safety code as eight uppercase hexadecimal
groups, with static comparison instructions and a distinct history-update caption.
Cancel receives initial focus/default activation. Matching requires the same live
mapped window, exact text/widget order and original encrypted parent entry. Code
replacement, hiding/detachment, parent/time/display loss or cancellation retires
the surface. The parent accepts the fixed result only after terminal exchange and
checked zero exit of its actual child; it keeps cleanup ownership after failure.

The private compositor fixture passes new-contact/history-update matching and
five refusal cases: Cancel, altered code, detached code, hidden code and display
closure. Both positive screenshots were visually checked. The separately gated
`linux-gtk-contact-prompt-tests` executable uses synthetic data and programmatic
activation; it proves no human comparison or native custody. Its screenshot and
fault-injection methods are absent from the client-only build. GTK/input/OS remain
trusted, and clearing the surface is not verified erasure of toolkit/display copies.

Exact native ceremony/backing integration, fresh invite-time policy, once-only
current history/store CAS, ordinary workflow acceptance and security/release review
remain open. No contact pin or production gate is enabled. See
[process/surface evidence](../../docs/TESTING.md#contact-comparison-process-and-surface-2026-10-11).

## Conversation and message reader candidate (2026-10-11)

The encrypted profile surface adds **Browse conversations**, four conversation
choices, **Next conversations**, four literal message rows, **Next messages** and
**Clear content**. Availability follows completed unlock and the existing
observation state; the native core still checks every request independently.
Candidate unit/API/lint checks and the existing native GTK Unlock, manual Lock
and reentrant display-loss controls pass. Native GTK content acceptance remains
open; those three controls do not operate the new reader.

The expanded surface scrolls within the configured window. Each operation requests
at most four entries. Internal references and cursors
come only from its exact checked peer view. Navigation retires the previous view
with its matched ACK receipt and releases unused resources before the next
request. Cursor movement is once-only. Lock first retires visible content; Close
can abandon pending work through the existing attachment cleanup.

Literal painting uses plain GTK text, escapes control and bidirectional formatting
characters, and checks the original view immediately after each content setter.
Expiry, source/display/peer loss, malformed ordering or unexpected refusal clears
the projection and/or closes the attachment. Polling and clearing are cooperative;
blocking callbacks and toolkit/OS copies are not protected by this model.

One fixed 400 KiB data-budget reservation covers the bounded application text
copies and metadata. It remains charged after peer/storage closure until the
renderer drops it. The reservation contains no data or authority and cannot renew
a view, native lease, idle window or deadline. It does not account for all toolkit
allocation or establish erasure. No production gate changes.

## Manual profile Lock control (2026-09-17)

The fixed **Lock selected profile** button requests retirement of an acknowledged
unlock. It stops the old lifecycle observation first and disables other actions
while pending. Success requires the existing exact Locked/Unacknowledged LockStatus
view and applied ACK, followed by a fresh locked observation. Duplicate clicks
cannot create another request. Native ownership and custody release remain the
core's responsibility; neither the button nor a cached label grants authority.

Lock leaves the client usable but requires fresh authentication for future unlock.
Failure retires the attachment without claiming success. Cleanup Unacknowledged
does not mean native keys remain held: it means complete client/worker quiescence
is not certified. GTK/input/display/OS remain trusted, and copied plaintext,
screenshots, swap and verified erasure are outside this control's guarantees.
See the [exact evidence](../../docs/TESTING.md#encrypted-gtk-manual-lock-2026-09-17).
Normal-launcher Unlock/Lock admission and production sending remain disabled.

## Authenticated profile Unlock control (2026-09-17)

The profile surface now includes **Unlock selected profile**. This fixed action
accepts no password or caller-supplied success: it requests the core's explicit
native authentication/custody composition. Ordinary parents still refuse Unlock.
The separate supervised prompt owns credential input on the explicitly trusted
desktop; the profile window carries only fixed public lifecycle metadata.

Unlock first stops the selected profile's old observation and requires its
correlated Stopped End. Older controls retain their original ages and cannot
resurrect output. The exact Unlocked result must be read and its terminal ACK
applied before a new Unlocked observation is installed and acknowledged. Queued
work is never completion. The historical “unlock completed / observation
installed” label is distinct from a freshly borrowed Unlocked snapshot; expiry
or invalidation clears the latter. A displayed label or enabled button grants
no authority: each click polls first, and native ownership remains core-enforced.

Unlock is disabled during its retained work and while reporting completed/unlocked
state. Refresh or Detach stops the observation before proceeding; closing during pending Unlock
retires locally without claiming successful Detach. The new button participates
in per-setter sensitivity checks and synchronous loss clearing. GTK callbacks
remain cooperative, not preemptible clearing or verified memory erasure.

See [current tests](../../docs/TESTING.md#gtk-authenticated-unlock-controls-2026-09-17).
This is not installed-policy, real-human, private-message or production acceptance.
A compromised trusted OS, input method, compositor, keylogger or screen recorder
can observe plaintext at the endpoint despite encryption on the wire.

## Inherited credential process (2026-09-16)

`linux-gtk-authentication-prompt-client` builds the separate
[`wobbegong-authentication-prompt`](src/bin/authentication-prompt.rs). Its strict
inherited entry hardens the single-attempt process, verifies the exact parent
and public bootstrap, receives encrypted configuration and starts the actual
PAM worker before GTK. It has no CLI/backend selector, scripted input, fixture
markers or success callback. Build it separately without test features:

```sh
CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --offline \
  -p wobbegong-secure-client-gtk-control --features linux-gtk-authentication-prompt-client \
  --bin wobbegong-authentication-prompt
```

It is launched only through the opt-in endpoint's
`NativeAuthenticationPromptProcessV1::spawn_authorized`, with independently
trusted sealed executables, an explicitly trusted desktop, reviewed policy pins
and the earlier context/deadline. It is not a standalone interactive CLI. The
parent observes encrypted completion, terminal ACK drainage and exact prompt
exit/reaping; the password never returns to it. The one-use result does not
establish human consent, live intent, native unlock or private-output authority.
Normal/default profile features do not inherit these credential dependencies.

The driver continuously checks its parent/deadline around bounded GTK dispatch,
retains exact worker cleanup and refuses uncertain completion. Cancellation may
kill the prompt before inner cleanup; no descendant-quiescence or all-copy
erasure claim follows. Trusted callbacks, loaders and name-selected Wayland
remain endpoint trust, not secure attention or protection from a keylogger,
screen recorder, hostile compositor or compromised OS. No host PAM policy,
privileges, credentials or normal launcher were changed.

`linux-gtk-authentication-entry-tests` extends only the existing synthetic fixture
with 14 parent/entry cases. All 29 direct/inherited GTK cases and 17 existing
broker/PAM cases passed. The normal executable itself was exercised only for
cancellation/expiry; programmatic successful input belongs to the fixture.
See the [executed evidence](../../docs/TESTING.md#inherited-credential-process-2026-09-16)
and [remaining admission joins](../../docs/SECURE_CLIENT_LAUNCHER_DESIGN.md#inherited-credential-process-2026-09-16).
Production and native unlock remain disabled. Dated sections below retain their
historical batch scope.

## Dedicated credential surface (2026-09-16)

`linux-gtk-authentication-prompt-evidence` exports `GtkAuthenticationPromptV1`.
Construct the existing `NativeAuthenticationBrokerV1` **before GTK**, in a
dedicated admitted broker process, then pass that owner and an explicit
`TrustedDesktopWaylandV1` to `open`. Ordinary renderer/profile features do not
enable this dependency. There is no normal broker executable/bootstrap or
native-unlock consumer in this batch.

The fixed-label window uses `GtkPasswordEntry` with reveal/undo disabled and
private password input hints. Borrowed insertion/deletion signals update a
fixed 511-byte zeroizing UTF-8 mirror; the code never reads a GTK plaintext
getter into an unmanaged `GString`. Invalid/oversized edits refuse rather than
truncate. Submission is single-use and transfers a zeroizing value to the real
encrypted broker/PAM path. Clearing replaces the toolkit password buffer instead
of relying on deletion to erase its old allocation. Toolkit/input-method/OS
copies are not all observable, and the application mirror is not memory-locked.
GTK's own secure allocation is platform-dependent, not a no-swap guarantee;
see upstream [PasswordEntry](https://docs.gtk.org/gtk4/class.PasswordEntry.html)
and [PasswordEntryBuffer](https://docs.gtk.org/gtk4/class.PasswordEntryBuffer.html).

`present` exposes only this public credential surface; `cancel` is terminal.
The fresh-after-work five-ms timer drives the broker under its original deadline.
Window/display loss, invalid widgets, callback failure and reentrant cancellation
retire input and the surface. Retain the owner through `shutdown` and require
`DirectChildReaped`; Drop is not cleanup evidence. `take_check` returns the
broker's original once-only observation only after its checked completion. It
is **not fresh-human, live-intent, lifecycle, private-output or unlock authority**.
The embedding supervisor must cancel on actual intent/session/lock/suspend loss.

The test-only `linux-gtk-authentication-prompt-tests` binary and
[isolated runner](../../scripts/run_gtk_authentication_tests.py) use public dummy
credentials, synthetic PAM and a fresh headless compositor. Fifteen actual
cases passed, including UTF-8 edits, wrong/empty/oversized input, repeated submit,
widget substitution, original expiry, close and nested cancellation. These are
programmatic widget/process tests, not a real human ceremony or visible-frame
acceptance. A hostile input stack, compositor, keylogger, screen recorder, root
or kernel remains outside protection. See the
[boundary and remaining joins](../../docs/SECURE_CLIENT_LAUNCHER_DESIGN.md#dedicated-gtk-credential-surface-2026-09-16).
Production stays disabled; no host account or installed PAM policy was changed.

## Encrypted profile controls (2026-09-11)

`linux-gtk-profile-evidence` adds `GtkProfileSurfaceV1`, consuming the same
owned encrypted peer and caller-selected display. Its controls are **Refresh
profiles**, **Select profile 1–4**, **Detach and close**, and **Close**. Only ordinal and fixed locked/
unavailable status strings reach GTK; no paths, profile names, references, content
or keys are widget text. Up to four opaque attachment-scoped reference names are
kept internally after the profile view is consumed and acknowledged. A queued
selection retires those names immediately; refresh is required before another
selection. The core still validates the exact published reference and the endpoint
still checks the actual child and native source. The UI cannot manufacture success.

Refresh now disables the old choices immediately and moves their at-most-four
names into a private retirement queue. It releases one name at a time, preserving
unqueued names on backpressure. Each correlated Applied receipt must follow one
Unavailable/nonterminal invalidation; NoCurrentTarget is accepted only without
that invalidation. Only after all receipts retire does it request a fresh list.
Selection and another refresh stay disabled throughout. Close/error retires both
the pending names and the peer; it does not claim remote deletion or deselection.
The native fixture refreshes populated choices while profile one stays selected,
then selects profile two using the new list; its plain display-close case closes
with a release awaiting its receipt. Existing production/display gates stay off.

Controls stay disabled during a single request and until terminal retirement is
acknowledged. Unavailable invalidation can overtake Accepted on the independent
control lane; only the bounded expected transition is accepted. Unexpected/private
views, wrong ordering, loss or callback failure close the peer. Every GTK setter
is followed by a fresh state check before enabling a subsequent button, including
display closure nested inside label or sensitivity notifications.

**Detach and close** latches terminal intent and clears local profile choices
before attempting its one queued Detach request. Backpressure cannot reopen the
controls; a refusal or malformed transition closes locally without claiming
success. Completion requires the exact `Detached { cleanup: Unacknowledged }`
view, its preceding invalidation, and the client's correlated Applied terminal
retirement receipt with no outstanding requests/receipts. A queued ACK alone is
not completion. The fixed status explicitly says full cleanup is not acknowledged;
the peer and window then close. No `Quiesced`, fresh-human, native permission or
resumable-profile claim is introduced. Ordinary **Close** and window-manager
closing now use the same terminal exchange when the connected surface is idle.
Repeated close requests during Detach keep the original request and clocks;
they cannot reopen controls or substitute an early local close for its receipt.
Closing during nonterminal work or after connection loss remains immediate,
without a successful Detach claim. Explicit owner `close()`/Drop also remain
immediate. Timer, click and `poll_mapping()` completion all retire terminal
state; a caller that never dispatches GTK cannot keep receiving cached `Mapped`.

Profile `poll_mapping()` also repaints ordinary protocol progress and clears
refused connection/display state synchronously, without waiting for the GTK
timer. The exact display and window mapping are checked after painting, since
a label or sensitivity callback may close the peer or change the display.
Refusal stops the owned timer; repeated polling cannot restore the connection.
The fixed closed label is not proof of memory erasure or remote cleanup.

After bootstrap, the existing checked event operation also drives transport;
the timer no longer adds a redundant full poll. Bounded local view reading and
empty release-list preparation lead directly to the separately checked ACK or
relist attempt. Each controls call still attempts at most one queue operation;
the four-event cap, original ages and exact receipt completion remain unchanged.
Release-to-relist bookkeeping now follows the already checked list-entry or
release-receipt boundary, removing adjacent duplicate counts calls. Every queue
still performs fresh checks; removing the last local name cannot substitute for
its correlated receipt. Three normal repetitions and all compatibility cases
passed, but an earlier source-lock early exit remains unexplained. Stable timing
is not established.

After SelectProfile's applied retirement receipt, the fixed surface now installs
ObserveLifecycle and waits for its own initial view and applied receipt. That
completion is labelled "selected" and "observation installed", not a perpetually
fresh copy of the initial Locked snapshot. Separately delivered updates retain
their installation/sequence correlation and use the checked observation borrow;
only a locked, nonterminal snapshot is projected, and it is rechecked on later
ticks. Missing or invalidated snapshots lose that projection; uncertainty closes
the peer. No lifecycle text enables a private action or admits a native source.

Refresh and Detach first latch their intent, disable actions and stop the exact
retained subscription. Queuing Stop or receiving NoCurrentTarget is not End.
The surface requires the actual Stopped end and the existing request-retirement
check before continuing. The same client retains independent in-flight consume
controls, erases their bytes and suppresses late output after End. Request counts
are not an observation-control drain witness. Original control ages and bounded
backpressure remain enforced by the peer; close during other busy work remains
immediate. See the
[current progress evidence](../../docs/TESTING.md#gtk-active-lifecycle-observation-2026-09-12).

```sh
CARGO_INCREMENTAL=0 cargo test --locked --offline -p wobbegong-secure-client-gtk-control --features linux-gtk-profile-evidence --lib
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case normal
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case sensitive-display-close
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case source-lock
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case detach
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case detach-empty
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case close-window
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case close-button
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case close-busy
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case poll-display-mismatch
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case poll-reentrant-display-close
python3 -B -m unittest scripts.test_gtk_profile_harness -q
```

The `linux-gtk-profile-window-tests` peer and endpoint
`native-linux-gtk-profile-tests` are source-only opt-ins. The private
headless cases use actual encrypted GTK controls and two independent private
login1 buses. It is not desktop lock/suspend acceptance, compositor admission,
fresh-human authentication, private output, production enablement, a general GUI
automation endpoint or SSH-host evidence. The existing diagnostics and launchers
are unchanged. [Initial profile evidence](../../docs/TESTING.md#encrypted-gtk-profile-controls-2026-09-11).

The terminal cases detach one selected locked profile or an initially unselected
attachment. The latter drives completion solely through `poll_mapping()` without
GTK timer dispatch. The parent now keeps driving through actual GUI retirement
and checked child exit; the selected success path also joins its actual native
and bootstrap workers. Fixed markers observe fixture progress only; they are not
a production acknowledgement. The busy-close fault instead pauses the test
parent at an explicit barrier to observe immediate GUI closure before resuming
its real error path and checking exact-child SIGKILL/reaping. It cannot produce
a successful Detach marker. All cases retain the original resource/time limits.
The fixture checks weak-widget retirement separately from worker cleanup.
[Terminal GTK scope](../../docs/TESTING.md#gtk-terminal-detach-2026-09-12).
[Ordinary-close evidence](../../docs/TESTING.md#ordinary-gtk-profile-window-close-2026-09-12).

## Dedicated encrypted profile client

The `linux-gtk-profile-client` feature builds
`wobbegong-encrypted-profile-client` from `src/bin/encrypted-profile-client.rs`.
This entrypoint has no fixture selector, marker protocol, scripted profile
operation, test controller, or automatic profile operation. It requires the
parent to independently authorize the executable, inherited bootstrap, and
explicitly trusted desktop before GTK starts. Its zero exit is local retirement
only; it does not distinguish Detach from connection loss, acknowledge complete
cleanup, produce Quiesced, or enable an installed/production launcher.

The bounded opt-in runner is `scripts/run_gtk_client_tests.py`. Its five cases
are `startup`, `source-lock`, `legacy-suite`, `missing-bootstrap`, and
`invalid-entry`; `--release` selects the existing Cargo release profile. The
runner builds the dedicated bin, then selects the exact ignored endpoint test
`integration_evidence::first_device::native_custody::lifecycle::logind::fixture_tests::attachment_tests::gtk_client::dedicated_encrypted_profile_client`. It uses
an owned headless compositor and checks only bounded process/fixture outcomes;
no native result is implied by this source description.

```sh
cargo build --locked --offline --release -p wobbegong-secure-client-gtk-control \
  --features linux-gtk-profile-client --bin wobbegong-encrypted-profile-client
python3 -B scripts/run_gtk_client_tests.py \
  --weston-prefix /absolute/authorized/weston/prefix --case startup
python3 -B scripts/run_gtk_client_tests.py \
  --weston-prefix /absolute/authorized/weston/prefix --case startup --release
```

The parent still enforces its 64 MiB artifact bound. An ordinary development
build with debug symbols can exceed it; the runner's existing debug profile
disables debug symbols. Build completion or a locally computed digest alone is
not installation or release authority.

## Explicit encrypted profile renderer startup

`linux-gtk-renderer-startup-evidence` adds
`GtkProfileSurfaceV1::new_with_renderer_startup`, consuming an explicit,
still-unreported GUI peer. The timer and `poll_mapping` share post-paint checks
of the exact window/default display/native surface and current peer lifetime.
Only that owner queues the encrypted Report. Public mapping does not enable
profile controls; actual Accepted processing is still required. Legacy entry
remains explicit, with no automatic fallback or default-feature change.

The source-only profile runner's `--encrypted-startup` pairs the child and
endpoint feature selections. Its `detach-empty` startup exercises timer-only
Report/acceptance; subsequent terminal detach keeps its existing explicit-poll
check. `poll-reentrant-storage-loss` revokes the owned storage pool inside a
repaint callback, requiring synchronous refusal/clearing while GTK stays open.
It is not an elapsed-deadline or real desktop-loss test. Every other case rejects
its distinct marker; all cases still require exact native execution and cleanup.
See the [composition contract](../../docs/SECURE_CLIENT_RENDERER_STARTUP_V1.md#explicit-standard-gtk-and-native-composition).

```sh
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case normal --encrypted-startup
python3 -B scripts/run_gtk_profile_tests.py --weston-prefix /absolute/authorized/weston/prefix --case poll-reentrant-storage-loss --encrypted-startup
```

## Diagnostic own-display fixture

The runtime candidate now exposes `poll_mapping() -> Result<GtkSurfaceMappingV1, GtkControlErrorV1>`.
It advances bounded encrypted diagnostic work and observes only this owner's
window on its original selected/default display. `Pending` means encryption or
mapping is incomplete; `Mapped` requires the live peer and actual same-display
GDK surface. Loss refuses instead of trusting GTK's cached mapped bit. It does
not search global windows, dispatch GTK's shared event loop, admit a display,
complete the parent deadline or add cross-process readiness transport. The
caller still owns display admission and teardown.
[Owned mapping evidence](../../docs/TESTING.md#owned-gui-mapping-observation-2026-09-10).

`linux-gtk-window-tests` additionally builds a separate, source-only test peer.
It preserves the real empty-environment/no-argument encrypted bootstrap. A fresh
private Wayland socket selector is compiled into this fixture only; it is not
a production display permit or application transport. The normal binding still
accepts only a caller's already-open display.

```sh
python3 -B scripts/run_gtk_window_tests.py --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_window_tests.py --weston-prefix /absolute/authorized/weston/prefix --case compositor-exit
python3 -B scripts/run_gtk_window_tests.py --weston-prefix /absolute/authorized/weston/prefix --case parent-exit
python3 -B scripts/run_gtk_window_tests.py --weston-prefix /absolute/authorized/weston/prefix --case startup-ready
python3 -B scripts/run_gtk_window_tests.py --case startup-timeout
python3 -B scripts/run_gtk_window_tests.py --case startup-cancel
python3 -B -m unittest scripts.test_gtk_window_harness -q
```

Run from the repository root with native GTK and cached Cargo inputs; mapped
cases additionally require independently authorized Weston 15. The runner never
installs packages or uses an ambient display. Mapped cases create their own
headless/pixman/kiosk compositor and an ignored test
selected by exact name. Zero selected tests, missing completion, timeouts and
unconfirmed child cleanup fail. Fixed empty marker files coordinate fixture
teardown; no content, paths or keys are forwarded in result output.

The original nine case selections of this one test passed locally: normal Close; idle,
locally queued, and repaint-reentrant display close; display loss during explicit
close-label, Drop-label, and toplevel-removal notifications; and owned compositor
death or core-parent death. Each maps a GTK window and completes three real
encrypted diagnostic cycles first. The eight nonfatal cases check weak widget
retirement and exit 0.
Compositor death requires a live-child post-injection witness and checked native
exit 1, explicitly **without** a widget-retirement/Drop claim. This is not
physical-pixel/screenshot evidence, memory zeroization, OS lock/suspend acceptance,
display authorization, a generic GUI automation API or completed secure chat.
The parent intentionally stops protocol polling at the fixed teardown barrier
so its close-on-EOF policy cannot kill the child during widget assertions.
The queued fourth request is not evidence of core receipt or interrupted native
work. `parent-exit` checks actual core SIGKILL, live renderer adoption by a
dedicated test subreaper, changed parentage and refusal before explicit teardown,
then exact adopted-child reaping. Its process observation handle never grants
cleanup authority while the original core remains alive. A separate owned-child
regression tests interrupted cleanup before and after group-leader reaping.
Only the test feature gains an edge to already-pinned rustix 1.1.4; no production
subreaper, ownership-transfer API or extra launcher is added. Parent loss during
startup/pending work and actual desktop lifecycle acceptance remain open.
See [parent-loss evidence](../../docs/TESTING.md#gtk-parent-death-and-reparenting-2026-09-10)
and the [display-loss matrix](../../docs/TESTING.md#gtk-display-loss-and-reentrant-teardown-2026-09-10).

Three additional selections now pass natively, and all nine previous cases were
rerun successfully. `startup-ready` retains the attachment's original five-second
deadline until the supervisor observes actual GTK mapping, then completes three
encrypted diagnostic cycles and normal widget retirement. `startup-timeout` and
`startup-cancel` use an owned silent Wayland socket in the Rust test, not Weston.
They observe only the initial public registry/sync requests and send no reply;
the real GTK child remains blocked while independent core polling requests stop.
Timeout does not restart its allowance at encryption; explicit cancellation
occurs earlier. Both require signal 9 and exact child reaping, with **no** mapping,
diagnostic-cycle, Rust Drop or weak-widget-retirement claim. A source-only empty
marker is not a production readiness protocol. Normal launch/bootstrap remains
unchanged. [Startup evidence and remaining joins](../../docs/TESTING.md#gtk-startup-deadline-and-cancellation-2026-09-10).

The separate `startup-supervised` runner builds this same GTK fixture with its
`startup-ready` barrier, then selects an endpoint private-login1 test. One typed
in-process startup notification joins actual mapping to the SAME continuous
attachment/lifecycle driver, followed by three encrypted diagnostic cycles,
survival past the original five-second cutoff and synthetic lock revocation.
The core requests SIGKILL and checks reaping; weak widget retirement is not
claimed. The endpoint gains no GTK dependency, and no normal launch/bootstrap,
display-admission or native-operation gate is changed.
[Joined startup evidence and limits](../../docs/TESTING.md#renderer-startup-lifecycle-join-2026-09-10).

## Standard GTK trusted-desktop startup (2026-09-12)

`open_trusted_desktop_wayland_v1` is available only with the existing opt-in
Linux GTK control feature. After claiming the dedicated trusted-desktop peer
entry, it verifies the exact one-selector environment, restricts GDK to Wayland
and initializes stock GTK once. It returns the display for the existing
surfaces; retire/drop surfaces before closing that display. Failure is terminal,
with no retry, backend fallback, environment mutation or custom toolkit.

The launcher and selected logged-in desktop/graphics stack are explicitly
trusted. This is name-based connection, not compositor authentication, exact-FD
admission, physical separation or permission to display private content.
All production gates remain closed. The profile fixture exercises this real
shared startup path only against its owned headless compositor. Its compiled
path still confines test marker files, but no longer opens the GTK connection.
The older empty-environment diagnostic fixture remains a separate experiment.
