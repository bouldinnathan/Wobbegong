# Source-only GUI testing API

`GuiTestApiV1` controls the **three existing synthetic interfaces** through
inherited stdin/stdout. It is an automation tool, not a production app feature,
remote service, encryption API, or native-desktop acceptance permit.
Opt-in `GuiTestApiV2` adds only native attachment-outcome observations; V1 remains
the default, and web remains V1-only.

Normal launchers, web assets/routes and Qt builds do not import this directory.
The private Linux installer allowlists exclude it. There is no production
environment variable, URL, preference or command-line switch that enables it.
Only the separate source-tree test launchers accept `--allow-synthetic-ui`.
Future platform GUIs must implement and test their own adapter; they do not
automatically inherit coverage from these prototypes.

## SSH readiness recheck (2026-09-10)

Read-only SSH checks covered four disposable guests. Each attempt to list
the allowed directory failed with `connection_unreachable` or "No route to host"
(exit 255). No remote command, upload, installation, GUI test or host/profile
change occurred. Current operating systems and dependencies were not verified.
The remote-ssh-work skill stopped remote work at this connection failure; no
alternate destination, credential or direct-SSH fallback was attempted.

The dated successful SSH records below remain historical evidence, including
ordinary Linux suites and separate headless-browser/offscreen-QML execution.
They are neither invalidated nor refreshed by this failed readiness check.
Once the configured hosts are reachable again, recheck their actual prerequisites
before staging current test artifacts. The inherited-stdio test API remains
source-only, separate from normal launchers, with no network listener.

## Interfaces and limits

| Backend | Actual surface driven | Supported controls | Execution evidence |
| --- | --- | --- | --- |
| `web` | Unmodified local web UI, bundled file-demo data, fresh Firefox context | Buttons, checkboxes, text inputs, selects, modals, one-shot room prompt, fixed palette/history actions, responsive overlay | Real disposable-browser tests; desktop and mobile viewport presets |
| `gtk` | Unmodified GTK window and synthetic Rust child | Existing visible/enabled buttons | Actual local GTK window lifecycle/close test plus widget-double tests; no visual/accessibility inspection |
| `qt` | Same embedded QML and synthetic Rust child in a separately built driver | Existing QML button signals and fixed search selector | Actual offscreen QML lifecycle and refusal tests; not a displayed desktop |

The browser does not attach to a personal profile, accept a URL/state path, or
open the plaintext server. The context is offline, service workers/downloads
are disabled, popups close, and routed requests allow only the five fixed
local assets. Browser-level background traffic is not an independently verified
OS network-isolation guarantee. Browser prompts are cancelled unless one
`click_prompt` request explicitly answers the exact room-name prompt from an
advertised room-create button. The answer is scoped to that single click;
unknown, repeated and late prompts are cancelled, and the pending answer is
cleared after the action. There are no screenshot, arbitrary key,
drag/drop, file chooser, coordinate-input, raw DOM or controller-evaluation APIs.
Only four fixed web actions are available: open the command palette through
the normal keyboard handler, cancel that palette through normal Escape handling,
or scroll the conversation to its start/end. Cancellation requires the palette
to be the sole open modal and its input to be visible/enabled; it cannot dismiss
another dialog or a navigation overlay. Arbitrary key input remains unsupported.
Inert background controls and history actions are refused while a navigation
overlay is open; the existing overlay-dismiss click is exposed as a button.
For that full-screen overlay, the driver chooses an uncovered top corner and
retains browser hit-testing; a completely covered target is refused.

Native adapters activate the normal widget/QML signal handler and enforce
current root membership and enabled/visible state. They do not simulate real
pointer hit-testing, screen-reader access, occlusion, compositor focus or
physical input. The normal UI/core still owns authorization; no test operation
supplies a key, grants unlock, patches state, opens a carrier, or sends a real
message. Only fixed synthetic content is involved.

## Launch

Use a prepared test account. No dependency is installed automatically. Python
3.10+ is required; the web backend additionally requires Playwright and its
compatible Firefox runtime. See the official [browser context documentation](https://playwright.dev/python/docs/api/class-browsercontext)
for the underlying isolated-context API.

Discover an adapter's supported operations without starting a GUI, requiring
native executables, importing optional GUI dependencies, or probing the host:

```sh
python3 testing/gui_api/run.py --allow-synthetic-ui --backend web --describe
# Replace web with gtk or qt for the other existing interfaces.
```

This prints fixed JSON: protocol/version, backend, synthetic mode, inherited-stdio
transport, `production_available: false`, supported operations and their control
kinds, fixed `actions`, launch-time `viewports`, byte/count limits, and unsupported
features. Empty operation-kind lists
mean no target is needed. It is a support declaration, **not installed-dependency
or GUI readiness evidence**, and does not grant any authority. `--describe`
rejects GUI startup options; the normal client launchers reject the testing flag.

Start the actual web fixture separately:

```sh
python3 testing/gui_api/run.py --allow-synthetic-ui --backend web
# Add --headed only when a disposable displayed browser is wanted.
# Or use --viewport mobile for the fixed 390x844 responsive-web fixture.
# The default --viewport desktop is 1280x900; neither emulates a native phone app.
```

Native fixtures require the existing synthetic host:

```sh
cargo build --locked --offline -p wobbegong-client-core-stdio-host
python3 testing/gui_api/run.py --allow-synthetic-ui --backend gtk \
  --core-host "$PWD/target/debug/wobbegong-client-core-host"
```

GTK retains its normal runtime/display checks and never falls back to a fake
desktop. It needs the [GTK prerequisites](../../clients/linux-gtk4-spike/README.md).
Build Qt's independent test executable with the existing
[Qt prerequisites](../../clients/linux-qt6-qml-spike/README.md):

```sh
gui_api_repo="$PWD"
gui_api_build_dir="$(mktemp -d /tmp/wobbegong-gui-api.XXXXXXXX)"
(
  cd "$gui_api_build_dir"
  qmake6 "$gui_api_repo/testing/gui_api/qt_driver/gui-api-driver.pro"
  make -j2
)
QT_QPA_PLATFORM=offscreen QSG_RHI_BACKEND=software \
  python3 testing/gui_api/run.py --allow-synthetic-ui --backend qt \
  --qt-driver "$gui_api_build_dir/gui-api-qt-driver" \
  --core-host "$PWD/target/debug/wobbegong-client-core-host"
```

The GUI API adds no listener or forwarded port. An authorized SSH command can
launch the same harness on a prepared host and carry its inherited pipes over
SSH. No SSH enrollment, credential forwarding, deployment or host changes are
performed by this tool. Display/session preparation is still separate work.

### Separate GTK v4 response-owner experiment

The ordinary GTK launcher and `run.py --backend gtk` still use v3. A separate
source-only adapter can exercise the opt-in Rust v4 attachment view protocol
and its bounded diagnostics extension:

```sh
gtk_v4_build_dir="$(mktemp -d /tmp/wobbegong-gtk-v4-build.XXXXXXXX)"
cargo build --locked --offline -p wobbegong-client-core-stdio-host \
  --features response-lifetime-evidence --target-dir "$gtk_v4_build_dir"
python3 testing/gui_api/run_gtk_v4.py --allow-synthetic-ui \
  --core-host "$gtk_v4_build_dir/debug/wobbegong-client-core-host"
```

Use a separate build directory to keep the normal default-feature host intact.
This runner has no fallback to v3, no network listener, no runtime enable flag
in a normal client, and no native keyring/lifecycle connection. In addition to
the required options shown it accepts `--gui-api-version 2` for the bounded
attachment observations below. Its default inherited GUI API remains V1;
core protocol v4 and GUI API V2 are separate version selections. Capability
discovery describes the existing GTK button surface, not a new authority.

`V4StdioCoreSession` validates exact connection generations and closed response
shapes. All complete session operations are single-flight. Attachment refresh
captures and consumes a one-use view under one overall pipe timeout; the normal
GTK callback owner still controls final publication. At most eight leases are
retained; copied/foreign live leases are refused before I/O, and replay or
invalidated references must receive the exact stale refusal. Leases are local
provenance objects, not authentication tokens or global identifiers.

The adapter also exposes `export_diagnostics()` as a direct Python method,
not a GUI API action. It sends the exact empty-argument feature-only v4 command
and validates the existing core's exact 14 LF-terminated ASCII report, at most
1,024 bytes, with format version `1.0`, fixed synthetic/safety fields and five
bounded counts. The Rust core rechecks the host's current private session;
no selected room is needed, and an absent or locked profile produces
`ProfileLocked`. The method returns a frozen, repr-redacted
`SyntheticDiagnostics` snapshot with `active_profiles`, `active_sessions`,
`pending_actions`, `pending_requests`, and `terminal_requests`. The first three
are exactly `1`, `1`, and `0`; the last two sum to at most 64 and must match
the adapter's current allocation count. No raw report is cached or exposed by
that snapshot. It is not a durable or continuously current state claim.

This read creates no request/view slot, advances no work, and does not
invalidate or renew attachment leases. Its envelope ID still ticks the existing
synthetic clock. It is independent of async `DiagnosticsReady` and needs no
preparation token. There is no file export, path argument, diagnostics cache,
widget or GUI dispatcher addition; the normal GTK controller remains v3 and
production payloads still exclude this testing tree. Diagnostics deliberately
extends unstable v4: older experimental v4 hosts reject the opcode, so use a
matching explicitly trusted feature binary. There is no downgrade/fallback or
stable compatibility claim. See the [host contract](../../crates/client-core-stdio-host/README.md#feature-only-version-4-response-ownership).

The fixture's clock is the request-envelope counter, **not wall time**: pending
work expires 100 command ticks after start/retry, while a terminal view lasts
5,000 ticks. Equality is expired. Reading does not advance work or renew its
deadline. Deadline failure is installed only by advance/cancel; retries create
a fresh bounded request. Expired retained views still count toward the eight
slots until release/consume/invalidation. The core's 64-request allocation limit
survives room changes and clears on successful lock.

```sh
WOBBEGONG_RESPONSE_CORE_HOST="$gtk_v4_build_dir/debug/wobbegong-client-core-host" \
  python3 -B -m unittest testing.gui_api.tests.test_gtk_core_v4 -v
# Direct diagnostics adapter tests, including the actual host; no GUI required.
# This variable must name an existing absolute, explicitly trusted feature binary.
WOBBEGONG_RESPONSE_CORE_HOST="$gtk_v4_build_dir/debug/wobbegong-client-core-host" \
  python3 -B -m unittest testing.gui_api.tests.test_diagnostics_v4 -v
# Requires an explicitly prepared disposable graphical session:
WOBBEGONG_RUN_GUI_GTK_V4_TEST=1 \
WOBBEGONG_RESPONSE_CORE_HOST="$gtk_v4_build_dir/debug/wobbegong-client-core-host" \
  python3 -B -m unittest testing.gui_api.tests.test_gtk_v4 -v
```

See the [dated evidence](../../docs/TESTING.md#gtk-v4-response-adapter-2026-09-07)
for local window and SSH headless results, and unavailable host prerequisites.
This does not select GTK, complete Step 09, encrypt the prototype, accept native
lock/suspend behavior, or enable Step 05/production.

## Request/response contract

Send one UTF-8 JSON object per newline. Wait for a reply before sending another
request. Each session has strictly increasing integer IDs, `1..2147483647`.

```json
{"v":1,"id":1,"op":"inspect"}
```

The response is `{"v":1,"id":1,"ok":true,"result":...}`. An inspection
in V1 contains backend, synthetic-mode marker, generation, controls, and only five
view fields: busy, locked, room count, timeline count and search-result count.
Web `locked` is `null`: that plaintext prototype has no secure unlock state.
It never serializes a full controller, message history, session, path, private
key, bearer capability or input-field value.

Each control has an opaque generation-qualified ID, kind, short label and
enabled state; selects also list their bounded options. Use IDs from the most
recent snapshot, not guessed or retained IDs. New snapshots invalidate old
handles; deleted, reparented, disabled and modal-obscured controls are refused.
An optional `{"v":1,"id":1,"op":"capabilities"}` first request returns the same
fixed declaration as `--describe`; use a higher ID for the next request. Unlike
inspection, capability discovery does not walk the GUI or invalidate handles.
It still counts toward the session command limit and increasing-ID rule.

| Operation | Exact additional request fields | Meaning |
| --- | --- | --- |
| `capabilities` | none | Fixed support declaration for this adapter, not a snapshot |
| `inspect` | none | Fresh control list and minimal view |
| `click` | `target` | Activate an enabled button/checkbox; browser prompts cancel |
| `click_prompt` | `target`, `value` | Web only: click a current room-create button and answer its one exact room-name prompt |
| `action` | `value` | Web only: `command_palette`, `command_palette_cancel`, `history_start`, or `history_end` |
| `set_text` | `target`, `value` | Fill a web text control with synthetic text |
| `choose` | `target`, `value` | Choose one advertised select option |
| `close` | none | Close the owned fixture and end the command session |

```json
{"v":1,"id":2,"op":"click","target":"control-1-0"}
{"v":1,"id":3,"op":"close"}
```

For example, `{"v":1,"id":2,"op":"action","value":"command_palette"}`
opens the palette and returns its current input/buttons. Use
`{"v":1,"id":3,"op":"action","value":"command_palette_cancel"}` to cancel
it without running a command, including after a search with no matches. A
successful cancellation produces a fresh snapshot and invalidates palette
handles; cancellation when the palette is absent returns `Disabled`.
A room-create request
uses `click_prompt` with the latest room-create control ID and a synthetic name
in `value`; an empty name exercises the normal app validation. Neither request
can supply arbitrary key sequences, selectors, scripts, dialog messages or
state paths. Actions and prompt clicks produce fresh snapshots and invalidate
old handles just like other successful interactions. GTK/Qt reject these
web-only operations as `Unsupported` without forwarding them to the native core.

The example target is illustrative, **not stable**. Successful actions return
a fresh snapshot, not proof that an underlying core operation succeeded or
committed. Qt replies after a UI event turn; inspect `busy` and poll for settled
state, or use the normal enabled Cancel button while busy. GTK waits for its
normal render completion; it has no separate busy-only cancel button. The web
fixture allows its normal 140ms search debounce to settle. UI-signal success
is not delivery, durable storage or native authorization evidence.

Requests are limited to 4096 bytes including newline, 512 UTF-8 bytes per input,
eight JSON nesting levels and 1024 commands/session. Replies are limited to
65536 bytes, 256 controls and 96 UTF-8 bytes per label; tree walks are bounded.
Duplicate/unknown fields, invalid encodings/IDs, arbitrary operations and
oversized records are rejected before action dispatch. Error replies contain
only `Protocol`, `StaleTarget`, `Disabled`, `Unsupported`, `Unavailable`,
`Timeout`, `Limit` or `DriverFailure`. Invalid protocol/limits and terminal
driver errors close the session. No request echo is included in errors.

Timeouts are **cooperative**, not a hard process watchdog. In particular,
Playwright inspection/evaluation and browser cleanup can block before a
five-second elapsed-time rejection can run; a stalled native GUI can also
stop event-loop cleanup. An external test supervisor should bound the complete
fixture process tree. After a timeout, do not assume the UI action was rolled
back or blindly retry it. These are disposable fixtures, not real-user stores.

### Opt-in native attachment observations (V2)

Add `--gui-api-version 2` to a source-only GTK/Qt launch, or to
`run_gtk_v4.py`. Use `"v":2` on every request; replies also use version 2.
There is no per-request negotiation, automatic upgrade or fallback. V1 and V2
reject each other's request versions and snapshot shapes. No new action or
file-upload API is added: the same advertised normal buttons drive fixed
synthetic metadata fixtures.

```sh
python3 testing/gui_api/run.py --allow-synthetic-ui --backend gtk \
  --gui-api-version 2 --describe
python3 testing/gui_api/run.py --allow-synthetic-ui --backend gtk \
  --gui-api-version 2 --core-host "$PWD/target/debug/wobbegong-client-core-host"
```

Every native V2 snapshot adds exactly `view.attachment`, with one of these
closed shapes:

| Status | Additional fields |
| --- | --- |
| `absent`, `queued`, `ready`, `cancelled` | None |
| `in-progress` | `progress_basis_points`: exactly 2500, 5000 or 7500 |
| `failed` | `failure_code`: `synthetic-transient` or `deadline-expired`; `retryable`: boolean |

For example, `{"v":2,"id":1,"op":"inspect"}` may return
`"attachment":{"status":"in-progress","progress_basis_points":5000}`
inside the usual snapshot view. No filename, MIME type, media kind, size, path,
content, cancellation reason, identifier, request/view handle or key is included
in this projection. Capabilities add the fixed observation vocabulary and
`metadata_available: false`; they do not claim a particular backend can reach
every vocabulary value. In particular, the ordinary V3 fixtures do not produce
the V4 command-clock deadline case.

These observations describe the normal UI's last accepted synthetic state,
not a current core query, actual transfer, delivery, durability or encrypted
storage. Qt can return a busy snapshot: poll until `busy` is false before
asserting an outcome. GTK waits for its normal render completion; V2 requires
exactly one owned window. A present attachment requires an unlocked selected
room. A locked V2 snapshot must have an absent attachment and all three counts
zero; stale content is refused, never hidden by substituting cleared values.
Room replacement clears the workflow. Cancellation does not mean rollback.

The [dated testing record](../../docs/TESTING.md#native-gui-attachment-observations-2026-09-09)
distinguishes widget doubles, actual GTK windows and offscreen Qt execution.
Normal launchers and package payloads exclude both versions.

## Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s testing/gui_api/tests -v
WOBBEGONG_RUN_GUI_WEB_TEST=1 PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest testing.gui_api.tests.test_web \
    testing.gui_api.tests.test_web_layout -v
# Explicitly opens/closes only its own synthetic GTK test window.
WOBBEGONG_RUN_GUI_GTK_TEST=1 PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest testing/gui_api/tests/test_gtk.py -v
QT_QPA_PLATFORM=offscreen QSG_RHI_BACKEND=software \
  WOBBEGONG_GUI_QT_DRIVER="$gui_api_build_dir/gui-api-qt-driver" \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest testing/gui_api/tests/test_qt.py -v
# V2 actual native traces: set the matching GTK and/or Qt variables above.
python3 -B -m unittest testing.gui_api.tests.test_attachment_observation_windows -v
# Optional GTK core-v4 trace uses its separate trusted feature binary:
WOBBEGONG_RUN_GUI_GTK_V4_TEST=1 \
  WOBBEGONG_RESPONSE_CORE_HOST="$gtk_v4_build_dir/debug/wobbegong-client-core-host" \
  python3 -B -m unittest \
    testing.gui_api.tests.test_attachment_observation_windows.GtkV4AttachmentObservationWindowTests -v
```

The ordinary suite explicitly skips real-browser/GTK-window/Qt tests unless opted in;
those skips cannot be counted as GUI execution. Python test flags select tests,
not production capability. Exclusion regressions check normal source paths,
static routes, package allowlists, Qt build isolation and launcher opt-in.
The new actual native traces require Linux pidfd support for bounded supervision
of the exact owned launcher/driver/core descendants, including GTK's detached
core session. They test forced launcher termination after startup and confirm
those processes exit. No unrelated process command line or environment is read,
and no system-wide process kill is used. This test prerequisite is not a new
production or later-platform gate; it is not a general hard-watchdog guarantee.

## Adding a future GUI adapter

For each new platform UI, keep its driver in this source-only testing tree and
declare only implemented control operations. Drive normal UI handlers, preserve
their lock/authorization checks, and use disposable synthetic state. Add the
backend to the fixed launcher/declaration list, test its protocol and real UI
round trips, and extend normal-launch/package exclusion checks for its actual
shipping layout. Do not add a production preference or environment override.
Android, Windows-native, macOS-native and iOS adapter/platform evidence remains
future work; desktop/browser results do not establish it. The wider
[platform test plan](../../docs/PLATFORM_TEST_PLAN.md) remains advisory for the
initial Linux release, and this API does not change production gates.

## Current-source SSH regression recheck — 2026-09-08

Ubuntu, Fedora and Arch each passed 89 tests with 20 explicit skips.
Ubuntu used the system Python interpreter. Fedora and Arch used
separately prepared interpreters.

Each run discovered the same 109 tests, matching the local result. The twenty
skips comprise three real feature-host headless cases, six GTK own-window
cases, three Qt/QML cases and eight browser cases. No graphical case ran in
this batch. The ten production-exclusion checks passed, alongside protocol,
capability, widget-double and synthetic adapter regressions. The three
guests shared a single kernel.

The command was `python3 -B -S -m unittest discover -s testing/gui_api/tests`,
using the appropriate explicit interpreter, a cleared environment, fixed
PATH/library paths and `timeout --kill-after=5s 45s`. Each returned exit zero
without timeout. No dependency was installed or existing runtime changed by
the preparation. Normal launchers and packaging still exclude the source-only
testing API; no listener, port forwarding or production enable switch was added.

Guarded transfers installed a fresh 141-file snapshot on each Linux host. It
exactly matched the current nonignored client/package/API source inventory,
including all 93 production-source scan inputs and the fixed launchers and
package inputs; the exclusion tests were not run against a pruned tree. The
359,944-byte archive contains 1,799,357 source bytes and has SHA-256
`e2c11084863e1c694aeaa18883648b405ad8d508e93b206c0f000dcdf878fb1e`.
All 141 source hashes and transfer-helper hashes matched afterward, with no
unexpected source files. Private nonsecret snapshots, manifests and bounded
result records are retained. This evidence paragraph was added after capture;
hashes establish transfer integrity, not release authorization or host attestation.

The read-only Windows check could not access the configured working
directory. The Windows command processor rejected the file helper's POSIX
wrapper with `Environment variable -eu not defined`.
A valid operator-configured allowed root and compatible
file tooling remain necessary; no alternate root or shell-profile change was
attempted and no Windows test pass is claimed. Displayed desktop, lock/suspend,
native custody, encrypted messaging, later-platform acceptance and production
gates remain outside this regression batch.

## SSH regression campaign — 2026-09-07

The unchanged source-only API was copied into a new private directory on each
configured Linux test host and exercised over SSH. No listener, port forwarding,
installed service, personal profile or production testing toggle was added.

| Test environment | Result |
| --- | --- |
| Ubuntu, Fedora and Arch | Each passed the same 48 tests with 11 explicit GUI skips |
| Windows | SSH readiness only. Python and the configured working directory were unavailable. |

The three Linux environments shared one kernel. Each suite discovered
59 tests and skipped seven browser, one GTK window and three Qt/QML
cases. The passing cases covered protocol boundaries, widget doubles, fixed
backend declarations, normal-launcher refusal and all nine production-exclusion checks. Capability
discovery is not installed-GUI readiness.

The exact ordinary command, from the transferred source root, was:

```sh
python3 -B -S -m unittest discover -s testing/gui_api/tests -v
```

Each execution used an empty environment with a fixed system PATH, bytecode
writes disabled and, on Fedora/Arch, the explicit already-prepared private
Python executable/library directory. An outer `timeout` bounded the command
to 45 seconds with a five-second termination grace. No dependency was installed.
Source scope was all current nonignored files in `clients/`, `packaging/` and
`testing/gui_api/`, plus `LICENSE_POLICY.md`; all 85 production-source inputs
used by the exclusion scans were verified present, avoiding a pruned-tree pass.
The 125-file, 322,297-byte compressed snapshot had SHA-256
`efa09096f6d6894370f85a20c3d54836f760f14b7421dfe3aefc6693634a1ed8`.
Guarded transfers and bounded fresh-directory extraction were checked before
execution; all 125 source hashes were unchanged afterward, with no unexpected
files. Private nonsecret source snapshots, manifests and result summaries were
retained. Hashes establish transfer integrity, not release authorization.

No remote browser or native GUI was opened in this ordinary-only batch.
The three Linux SSH sessions are
remote TTYs with no display variables; browser, Xvfb and Qt build tools were
absent from the normal PATH. The subsequent headless browser campaign is
recorded separately below; remote Qt preparation was still open in this batch
(see the subsequent [Qt campaign](#ssh-offscreen-qtqml-campaign--2026-09-07)). Actual
desktop lock/suspend acceptance separately needs an authorized local graphical
test session; Xvfb/offscreen results cannot establish it. Windows needs a valid
operator-configured SSH file root and Python before source tests can run; no
alternate root or credential setup was attempted. Later-platform requiredness,
Step 04 acceptance and production gates remain unchanged.

## SSH headless browser campaign — 2026-09-07

The next campaign ran disposable headless Firefox on the Arch guest.
Two runs of the seven original browser cases each passed five and failed two.
A separate diagnostic confirmed the member sidebar intercepted Send: the
conversation's implicit grid column overflowed its allocated width. The scoped
stylesheet fix gives that column `minmax(0, 1fr)`. The new opt-in layout test
checks composer and Send containment at both desktop and mobile sizes, with
empty, short and multiline drafts, then sends through the normal click handler.
It closes each browser before starting the next viewport; no forced click,
hit-test bypass, DOM mutation or new test-API operation was added.

The final browser run passed all eight cases with zero skips and no timeout.
Both owned driver/namespace-launcher PIDs were subsequently absent; the runner
verified all 751 runtime and 126 source-file hashes unchanged and removed its
private temporary fixture directories. The updated ordinary suite has
60 unique cases: 48 passes and twelve explicit GUI skips, both locally and on
Arch. Local client 92 and Linux packaging 16 tests passed; all nine production
exclusions remain covered. The stylesheet is a normal asset change, but normal
launchers and both package layouts still exclude the GUI testing API.

Runtime inputs were existing local testing tools, copied with guarded writes
and checked file-by-file: Playwright 1.59.0, Firefox 148.0.2/revision 1511,
Python helper packages, fonts and 69 compatible shared libraries. No system
package transaction, service change, agent runtime, credential or personal
browser/profile transfer occurred. The 751-file runtime archive SHA-256 is
`42cb008923c2c7af3fccd64f77c4d5685404c817d81582c2eff583442261dcf6`;
the final 126-file source archive SHA-256 is
`1dabf6635437c61689e3a4f3fb4bb85813f31f40863125d28c2be1db497fb0a9`.
These hashes record transfer integrity, not release authorization or official
Arch support. Runtime, source snapshots, redacted results and campaign helpers
are retained in the new private Arch test directory (approximately 1 GB).
Ubuntu's new readiness directory remains empty after its outbound dependency
probe failed; Fedora and Windows were not mutated by this browser campaign.

The browser campaign uses a rootless user/PID/network namespace whose only
network interface is loopback, private temporary fixture/XDG directories,
and a 240-second external supervisor. The supervisor retains ownership of its
child group until cleanup/reaping; five synthetic checks cover normal exit,
record-write failure, timeout, spawn failure and termination handling. This is
not a complete filesystem sandbox, host attestation or a SIGKILL-proof parent
supervisor guarantee. The separate in-app Browser connection was unavailable;
only the owned disposable Firefox harness was used. Remote GTK/Qt execution,
desktop lock/suspend, native key custody, different-kernel/device, native mobile
and Windows/macOS/iOS acceptance remain unestablished by this campaign.
The plaintext prototype remains local-only; Step 04 and production gates stay
unchanged.

## SSH recheck — 2026-09-07

A follow-up checked all four guests again. Guarded transfers copied the
126-file GUI, client and package snapshot into fresh private directories
on the three Linux guests. Ubuntu, Fedora and Arch each passed the same
48 ordinary tests, including all nine production exclusions, with twelve
explicit GUI skips out of sixty discovered cases.
The command remains `python3 -B -S -m unittest discover -s testing/gui_api/tests`,
using the appropriate prepared interpreter, an empty environment with fixed
PATH/library paths and `timeout --kill-after=5s 45s`. No dependency was installed.
All 126 source hashes matched after execution, with no unexpected source files.

The 314,195-byte archive contains 1,572,648 uncompressed bytes and has SHA-256
`7c196d2b2e5e8aec7e6661757d1fb296e37036b89fadc06d36f6f01ced537f8e`.
It includes all nonignored current client/package/API source inputs, not a
pruned production-exclusion scan. This report was added after snapshot capture.
The three guests shared a kernel, so the repeats covered a single kernel.
Fresh source and result artifacts were retained.

Arch additionally passed all eight actual headless Firefox cases with zero
skips, using the existing 751-file prepared runtime, new source snapshot and
fresh private fixture directories. This covers normal composer/Send, search,
room prompts, command-palette actions/cancellation, history and desktop/mobile
layout. The supervised child confirmed a private PID/network namespace with
only loopback; the runner verified all runtime/source hashes before and after,
removed its temporary fixture directories and returned success without its
240-second watchdog expiring. Five synthetic supervisor regressions passed
locally. These are repeats of existing cases, not eight newly added tests.

The initial SSH launch call timed out after fifteen seconds. Read-only PID and
completion-record inspection established that the already-started owned runner
continued and completed; it was not blindly relaunched. Its recorded test exit
was zero, and all four observed launcher/driver/namespace PIDs were absent
afterward. The inherited supervisor still assumes quiescent caller-owned inputs:
pre/post hashes are not protection against a same-UID writer racing path reads,
nor is it a complete filesystem sandbox. No native GTK/Qt window was opened.

Windows SSH shell discovery succeeded using noninteractive PowerShell.
The configured working directory was absent. The Python launcher reported
no installed Python runtimes. The generic SSH file helper also failed
because it expects a POSIX shell, while this connection defaults to Windows
command processing. Windows testing therefore requires an operator-configured
valid allowed root, compatible file-transfer tooling and a prepared Python
runtime. No alternate root, package install, credential or shell-profile change
was attempted; Windows was read-only and no Windows test pass is claimed.

The source-only testing API remains absent from normal launchers and package
payloads. No network listener, port forwarding, production switch or security
gate change was introduced. Remote GTK/Qt were not exercised by that recheck;
the subsequent Qt campaign is recorded below. Real desktop lock/suspend and
native mobile/macOS/iOS acceptance remain separate work.

## SSH offscreen Qt/QML campaign — 2026-09-07

The first remote Qt run on Arch passed **three Qt/QML cases and nine
production exclusion checks** with zero skips. These twelve existing tests
ran on the same kernel as the other Linux guests.

The Qt cases exercised the embedded application QML with the real synthetic
Rust core child: create/approve/unlock/lock, room/search controls, stale and
disabled target refusal, unsupported text refusal, capability discovery, and
public stdin/stdout launcher/close. The nine exclusion checks verified normal
launchers, imports, assets/routes and package allowlists still omit this API.
The fixed supervised selection was `test_qt.QtGuiTests` and
`test_isolation.GuiIsolationTests` under `testing.gui_api.tests`.

Both native executables were freshly built locally from the unchanged current
sources, using Qt 6.11.2/GCC 16.2.1 and locked offline Rust 1.98.1. This is
execution on Arch, **not a target-host build or release package**. The private
runtime contains 207 regular files, including required QML modules, offscreen
plugin, font, dependency libraries and the two executable artifacts. The
local Qt library required a newer glibc than the guest provided. Only the
Qt process used a private matching loader and libc. The host installation
stayed unchanged. A trusted fixture wrapper supplies that library path
after the adapter clears its environment.
Adjacent [Qt configuration](https://doc.qt.io/qt-6/qt-conf.html)
redirects plugin/import lookup. The synthetic core retains its normal pinned
executable path and cleared environment; no production environment forwarding
or loader override was added.

The current 126-file client/package/API snapshot contains 1,576,068 bytes;
its 315,329-byte archive SHA-256 is
`6f7aabd5b769e91d1c29f9b37333d109ad044b381ae0b62d9e1f2c0d49ea1c5a`.
This execution report was added after snapshot capture.
The 125,628,343-byte runtime's 49,553,508-byte archive SHA-256 is
`081c839d73983783f09e2e86850b8adf20f4b730f64e79b557889c9ee26d3727`.
Guarded transfers matched every part; bounded extraction checked the complete
manifests before creating executable fixtures. All 207 runtime inputs, 126
source inputs and the separately copied core executable matched after testing,
with no unexpected source/runtime files. The supervisor/decoder hashes also
matched their local inputs. These are transfer/integrity checks, not release
authorization, host attestation or a dependency security audit.

The private campaign's `python3 -B -S run_qt.py` invocation used the explicit
prepared interpreter and a cleared environment. Its 240-second supervisor
required a fresh user/PID/network namespace with only loopback, fixed test
counts, zero skips and explicit successful completion. Execution finished
without timeout; temporary XDG/font/cache/test directories were removed, and
both recorded supervisor/namespace-launcher PIDs were absent afterward. The
same isolated twelve-case run passed locally; five supervisor fault regressions
passed. The ordinary local suite still reports 48 passes/twelve explicit GUI
skips out of sixty cases.

Preparation failures are not hidden: local admission rejected a noncanonical
loader dependency name; one sandboxed launch produced no child completion
record and was not counted. The first isolated GUI run passed the exclusions
but failed all three Qt startups because the bundle omitted required control
modules. Only the corrected bundle was transferred; no application source or
test assertion was weakened. Private nonsecret source/runtime/result artifacts
are retained, approximately 200 MB on the remote host. No package manager,
system service, personal profile/keyring, SSH forwarding or listener changed.

Offscreen signals do not establish pointer hit-testing, a displayed compositor,
accessibility, GTK, actual lock/suspend, native key custody, different-kernel/
device or Windows/mobile/macOS/iOS acceptance. This is still synthetic UI
evidence, not encrypted messaging or Step 04 completion. Production and later-
platform release requirements remain unchanged.

## Recorded local GUI evidence

2026-09-07 palette-cancellation follow-up: all three current adapters retain
their test-only source launcher. Added fixed web `command_palette_cancel` for
the otherwise Escape-only palette, including a no-matching-command case.
Tests cover absent/wrong/multiple/inert modal and hidden/disabled input refusal,
the exact scoped Escape action, stale handles, repeated cancellation, preserved
unsent draft/room/timeline, strict request fields and repeated request IDs.
The suite now has **59 unique tests**: 48 ordinary passes and eleven explicit
GUI skips. Seven of those GUI cases were then run successfully in disposable
headless Firefox; that web-module run reported 17 passes including ten already
counted unit tests. The four GTK/Qt execution cases were not rerun in this batch.
Normal client 92 and Linux packaging 16 tests, all nine production exclusions,
backend discovery and documentation checks passed. No normal GUI source,
production launcher, package payload, security gate or SSH host changed.
The Browser skill's connection check found no in-app browser; approved tests
used the existing isolated browser harness, not a personal profile.

2026-09-07 control-completeness follow-up: added fixed palette/history actions,
one-shot room-name prompt input, desktop/mobile viewport presets, and normal
overlay-dismiss clicks. Inspection/actions now respect the UI's inert regions;
web-only operations are rejected by native adapters. The suite has **56 unique
tests**: 46 ordinary passes and ten separately executed GUI cases (six web,
one GTK window, three offscreen Qt/QML). The final web command passed all 14
cases, including eight ordinary unit tests; these overlapping totals must not
be added. Current Qt driver build was verified up to date. Normal client 92,
GTK 59 and Linux packaging 16 tests passed, along with documentation and diff
checks. Initial browser failures identified fixture/overlay-click issues that
were corrected before the final passing run. An initial Qt repeat used an older
existing driver; all cases passed with the current verified build. No production
source, package payload, gate or SSH host changed. Browser-skill availability
checks found no in-app browser; tests used a separate disposable browser. GTK's
owned test window ran with explicit approval. Responsive-web evidence does not
establish native mobile or other-OS support.

2026-09-07 follow-up: added common `capabilities`/`--describe` discovery and
strengthened normal-launcher and both Linux package-layout exclusion checks.
The suite then had 41 tests: 35 ordinary passes and six explicitly opted-in GUI
cases rerun successfully (two disposable-browser, one GTK window, three
offscreen Qt/QML). GTK and Qt stdio round trips also verify capability replies.
The browser connection was unavailable; the Browser skill directed the
availability check before the existing separate disposable-browser tests ran.
The normal prototype's 92 tests, GTK's 59 tests, and Linux packaging's 16 tests passed. Current
Linux GUI adapters remain synthetic; no SSH, other-OS or production acceptance
is claimed. No production source, runtime dependency, package payload, CI
requiredness, security gate or native-custody implementation changed.

Recorded on 2026-09-06: 29 tests total, with 23 passing in the ordinary run and
six actual GUI cases separately executed through the explicit opt-ins (two web,
one GTK window, three Qt/QML). GTK execution required approval to access the
local desktop from outside the restricted sandbox. The web command reports four
passes including two additional unit cases, and GTK reports six including five
widget-double cases; these overlapping totals must not be added together.
Qt built with qmake6/Qt 6.11.1; the compiler emitted an existing Qt-header
`-Wsfinae-incomplete` warning, not a warning-free build claim. The unchanged
prototype's 92 tests, GTK's 59 existing tests, and 308 governance tests passed.
Internal agent review is not independent security sign-off.

These local GUI results and the separate remote browser results are synthetic.
The ordinary-only SSH campaign adds protocol/source-exclusion evidence, not
OS lock/suspend, native key-custody join, comprehensive visual/accessibility, other-platform,
physical-device, production-security or independent-review acceptance.
The Browser skill found no available in-app browser; local web execution
used this harness's separate disposable browser, not the user's browser/profile.
