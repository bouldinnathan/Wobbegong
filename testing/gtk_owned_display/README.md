# Private GTK owned-connection constructor experiment

This source-only Linux experiment adds a **proposed public API to a private
GTK 4.22.4 build**. It is not an upstream-supported API, a selected application
dependency, a compositor authority or a production launcher. System GTK, Rust
crates, existing bootstrap contracts and production gates are unchanged.

Dated evidence sections below are historical snapshots, newest first.

The [patch](gtk-4.22.4-owned-fd.patch) declares
`gdk_wayland_display_open_owned_fd_wbg_v1(int fd)` in GTK's public Wayland header.
It validates a connected Unix stream, sets CLOEXEC, consumes valid supplied descriptors on
success and failure, and invokes `wl_display_connect_to_fd` exactly once.
It does not enter the existing environment/global-fd/name-opening branch.
Existing name-based opening keeps its original behavior. A shared initializer
retains GTK's protocol setup and disposal order.

The new constructor returns an extra owned display reference, protected across
synchronous opening callbacks. Closing during publication returns NULL. On
success, close the display and then unreference the returned reference. GTK must
already be initialized; its initialization guard does not initialize it for you.
The supplied transport must be a fresh protocol connection, not a descriptor
borrowed or duplicated from an active `wl_display`. Initialization can block in
roundtrips; display loss may terminate GTK's process without orderly disposal.

## Construction callback lifetime — 2026-09-12

Public GObject toggle-reference controls reproduced a lifetime defect in the
first private Cairo policy: the automatic constructor could publish a realized
renderer after its surface was destroyed, or its exact display closed, while
acquiring a surface reference. Both controls reported `CONSTRUCTED` / `EXIT_76`;
the observe-only control passed. The failure category requires the callback to
run once and observe that policy selection is already sealed, followed by a
realized result for a destroyed surface. It is not an accepted refusal or crash.

The private factory now seals policy, pins the surface, and rechecks its surface
and display after the reference callback before starting Cairo realization.
It also checks them before publishing a realized result. Cancellation returns
NULL without unsealing the policy or entering the GPU candidate loop; ordinary
Cairo realization failure retains its fatal behavior. Temporary references are
released on every path. No diagnostic toolkit hook or system-library change is
used; the test exercises the public automatic factory and public toggle refs.

All three new cases passed separately after the fix, then passed three times
each in the **44-observation campaign: 42 passed and two failed**. The successes
comprise 18 mapped Cairo completions, three closed-display selection refusals,
nine nonmapped callback observations and 12 original controls. Both original
default-renderer mappings still failed `WINDOW_CONFIGURED` / `SIGSEGV`, leaving
campaign exit one. Every observation completed owned cleanup. Original limits,
empty GUI environment, parent deadline and mapped acceptance remain unchanged.

Nonmapped callback success requires `IAQ`, a live child under the original caps,
parent `C`, then `T`, exit zero and EOF. `Q` records exact callback causality,
sealed policy and either verified Cairo/raster output (control) or no published
renderer (close cases). Teardown requires surface finalization and zero original
socket aliases. Callback/weak-notify storage stays alive through removal.
`IAQT` cannot satisfy a mapped-window case, nor can `IR` satisfy a callback case.

These controls exercise the public factory's **attach=FALSE** path, not callback
loss during GTK's internal attached-renderer construction. Forced attached Cairo
failure, multimedia fidelity, real desktop/kernel acceptance, supported toolkit
and compositor admission, fresh-human authentication and the encrypted client
remain open. The new private library hash is
`5215bc63ca8da3ebd9ddc69c52cf471f3389a138feeb01f410ebf834251d3dcf`;
the pre-fix Cairo library remains retained. Weston signature and all nine staged
file/link entries were reverified. Hashes are local identity, not release authority.
The four-file patch dry-run and strict C compilation passed. Python/parser
verification is recorded in the [current test batch](../../docs/TESTING.md#cairo-construction-callbacks-2026-09-12).

## Explicit automatic Cairo policy — 2026-09-11

The same private patch now adds the proposed public
`gsk_renderer_require_cairo_for_display_wbg_v1(GdkDisplay *)`. Select it on the
GTK main thread before the display's first automatic renderer construction.
Repeated selection before that attempt is idempotent; later or closed-display
selection returns false. Toolkit-owned per-display state is sealed before
realization callbacks and survives surface destruction. Automatic window and
popover construction then uses Cairo directly, without consulting environment
selectors, the private renderer override, or the GPU candidate loop. Cairo
realization failure is fatal and does not fall back to another renderer.

This is not an upstream-supported API, application binding, graphics-device
sandbox, multimedia-renderer selection, pixel-fidelity guarantee or graceful
out-of-memory policy. Explicit renderer/context creation remains outside this
automatic policy. Forced realization failure and callback-driven display loss
during Cairo realization have not been exercised. No installed library,
application bootstrap, dependency version, Rust unsafe policy or production
gate changed.

The final **35-observation campaign passed 33 observations**: all seven Cairo
cases passed three times each (18 mapped completions and three closed-display
refusals), plus 12 original cases. The original `normal` and `path-replaced`
default-renderer cases still failed with `WINDOW_CONFIGURED` / `SIGSEGV`.
The campaign exited one for those failures, with confirmed cleanup after every
observation; neither crash is counted as a pass. Successful Cairo samples used
6–8 threads, about 410–490 MiB mapped virtual ranges and about 35 MiB resident
memory with the host's default CPU affinity. These are sequential acknowledged samples,
not peak-memory measurements. Original 1-GiB AS, 2-second CPU, 128-descriptor,
empty-environment and deadline requirements remain intact.

Each mapped Cairo case checks the actual native renderer type and its exact
surface/display, downloads and verifies a synthetic opaque-white 2×2 raster,
observes native/widget mapping and frame-clock progress, then requires the full
existing acknowledgement/disposal/exit/EOF sequence. Wayland popovers share the
parent frame clock: this witnesses clock progress, not an independently
observed on-screen popup paint or physical pixels.

The first campaign passed only 28/35: three popup timeouts and two numeric-FD
refusal errors occurred in addition to the default-renderer crashes. Investigation
and corrections were kept separate:

- Refusal observation now captures device/inode/file type before transfer for
  sockets and pipes, scans all 128 descriptor slots for the original object,
  and refuses unexpected `fstat` errors. A recycled FD number is not a retained
  socket. A bounded diagnostic observed two such reuse cases in 20 repetitions.
  The closed-FD control reserves descriptor 128 before GTK initialization, then
  lowers the hard limit to 128 and closes that descriptor; it cannot subsequently
  be recycled into a toolkit-owned FD. A pre-existing tighter limit refuses setup.
  Alias scans are bounded observations, not atomic process-wide ownership proofs.
- GTK initially mapped the popup, then called popdown with a surface below its
  measured minimum size. The menu button filled the entire kiosk window, leaving
  no space above or below its anchor. Centering a naturally sized button and using
  ordinary public menu presentation fixed the fixture; manual popup mapping,
  forced allocation, renderer changes and weaker acceptance were not used.
  A temporary toolkit callback diagnostic did not observe stable-protocol popup
  dismissal in its run. That source cut was removed and the library rebuilt to
  its exact pre-diagnostic hash before final verification.

The private library now exports both proposed symbols; its SHA-256 is
`bda4d9a0e581d3f12aa41d0634866d2f8fe3c2d98a67301d38f4345b3658786e`.
The pre-Cairo library (`26d986296863a96e1760c908e976847cd5de2866226c22d44d0be3a8cbcc7512`)
and the pre-diagnostic Cairo library are retained separately. These hashes record
local artifact identity, not release authority. The private Weston package
signature and all nine staged file/link entries were reverified. Four-file patch
dry-run and strict per-case C compilation passed. Primary independently reran
202 selected Python tests, including 39 owned-display harness/helper tests, plus
23 scratch cleanup regressions. Ten of the 39 compile the actual C metadata
helpers and exercise owned socket/pipe/datagram aliases, number reuse, retained
duplicates, missing capture and injected syscall errors; these are not native
GTK constructor tests. No Rust, hosted/SSH, distinct-kernel, fresh advisory audit
or qualified independent review ran for this C/Python continuation.

Next: establish a supported toolkit/renderer strategy and installed compositor
provider before application binding or display-handoff runtime integration.
Keep default-renderer failures explicit; extend real Linux lifecycle and kernel
acceptance and fresh-human/private-output fencing. This moves the Linux GUI
experiment forward without completing the encrypted distributed product.

## Private build provenance and reproduction

Build only separately authorized source and tools in a newly allocated private
scratch root; **do not install or replace system libraries**. This runner never
downloads, builds or installs GTK. The current layout is `gtk-4.22.4/` for source
and `build-isolated/` for the build. Require both new public headers, generated
`gdk/gdkconfig.h` and `gtk/libgtk-4.so.1.2200.4` before running.

The inspected source is the [GNOME GTK 4.22.4 release](https://download.gnome.org/sources/gtk/4.22/),
SHA-256 `51bd9f60c7d23a665a556c7364c21fb2e4e282566b3e7e092455e8f910330893`.
The same-service checksum establishes consistency, not independent execution or
release authority. This is a user-scoped local source-build experiment, with
reviewed source changes and no production admission. The GTK source retains its
upstream license notices and LGPL-2.1-or-later distribution license; the patch
does not relicense it. No third-party binary is placed in the repository.

The local preparation used signature-verified distribution packages, extracted
privately without installation: Meson 1.12.0-1, Wayland protocols 1.49-1 and
GLib development generators 2.88.3-1. Their detached signatures verified against
the previously retained distribution public key. Artifact hashes, respectively:

```text
eab28750cb6df8a020dd77c8d8e0b6209c006f0a90c6debdab2ef730250f1620
79efa08167c423c6bdbba0efeb05ccc0ef9172c930be96a5b93f8208bdab04a4
07c1434a09e2267377bce44ce52a2c280175cc0bce4c5b5ef8c728255e8f49f0
```

Private pkg-config copies redirect only the missing GLib generators and protocol
XML data to scratch, keeping system library/include locations. The build uses
the private Meson Python module, private generator PATH and pkg-config directory;
none of these are inherited by the GUI probe. The successful Meson configuration
uses `--wrap-mode=nodownload`, Wayland only, debug enabled, optimization 1, and
disabled Vulkan, media, printing, introspection, docs, tests, demos and examples.
Build only `gtk/libgtk-4.so.1.2200.4` with Ninja `-j2` and a bounded 600-second
driver. Do not run an install target. Initial preparation exposed missing
generators; `nofallback` alone still attempted a program-provider Git fallback
(network denied). The completed configuration instead forbids downloads and
resolves those tools explicitly. The ordinary library build emitted existing
upstream enum warnings against the newer local dependencies; it was not a
whole-GTK strict-warning or upstream test-suite run. The later Cairo-policy
incremental library rebuild used the same private inputs and Ninja `-j4`.

## Run

Authorize and independently verify the private GTK build and a private headless
Weston prefix first. Paths identify test inputs, never authority. The runner
compiles against the new public header and exact private shared library using a
fixed rpath; it rejects alternate linker inputs. It cannot silently link an
upstream GTK in place of the required new symbols. No private application FFI,
application qdata manipulation or environment mutation is used. Only the
separately named Cairo cases select the proposed public renderer policy.

```sh
python3 -B -m unittest scripts.test_gtk_owned_display_harness -q
python3 -B scripts/run_gtk_owned_display_tests.py --case normal --gtk-build-root /absolute/authorized/gtk-build --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_owned_display_tests.py --case stalled --gtk-build-root /absolute/authorized/gtk-build
python3 -B scripts/run_gtk_owned_display_tests.py --case cairo-popover --gtk-build-root /absolute/authorized/gtk-build --weston-prefix /absolute/authorized/weston/prefix
```

| Cases | Required observation |
| --- | --- |
| `normal`, `path-replaced` | Mapped own window; exact supplied socket; one live local alias and none after window/display disposal; replacement listener receives no connection |
| `missing-fd`, `extra-fd`, `environment`, `wrong-peer` | Pre-GTK guard exit 72, empty output, owned reaping; crashes are not refusals |
| `api-pipe`, `api-datagram`, `api-unconnected`, `api-negative`, `api-closed` | Constructor returns NULL with no original input-object alias remaining; exact refusal witness, not a guard exit |
| `reentrant-close` | Opening callback actually executes once and closes the display; constructor returns NULL with no retained socket alias |
| `peer-eof` | Connected peer disappears; constructor returns NULL and releases the socket |
| `stalled` | Actual protocol bytes without readiness, bounded exact-child SIGKILL/reap and bounded peer EOF |
| `cairo-normal`, `cairo-path-replaced` | Explicit Cairo native window, synthetic raster and unchanged exact-connection/decoy/disposal checks |
| `cairo-rerealize` | Old renderer unrealized and detached, new distinct Cairo renderer after re-realization; original deadline retained |
| `cairo-popover` | Mapped Cairo parent and centered-button popover, each with its own native Cairo renderer/raster; no seat grab |
| `cairo-late` | Policy changes refused after automatic construction begins |
| `cairo-closed` | Closed-display policy selection refused with exact `IR`/exit/EOF |
| `cairo-second-window` | Policy survives destruction of the first window and governs a second window on the same display |
| `cairo-ref-control` | First automatic construction invokes the exact surface toggle callback after sealing; realized Cairo/raster verified without mapping |
| `cairo-ref-surface-close` | Surface destroyed in that callback; NULL renderer, display still open, policy still sealed and complete disposal |
| `cairo-ref-display-close` | Exact display closed in that callback; NULL renderer, destroyed surface, alias retirement and complete disposal |

The refusal runs establish return/cleanup behavior. Since their environment and
default backends are empty, they do not independently prove a name-opening call
was never attempted; that property is checked in the patch. The path-replacement
case tests exact *successful* adoption. No kernel identity proves compositor
provenance, current exclusive peer ownership, a trusted session or fresh human
authorization.

The probe has no arguments, an empty environment, cwd `/`, fixed fixture pipes
and one inherited descriptor. This is separate from the application v1 entry,
which still cannot carry a display descriptor. A fixed `B` barrier lets the
parent close every alias before toolkit adoption. The exact successful phase
stream is `IAWMOT`: entry/caps/barrier passed, exact connection adopted, window
configured **before** presentation, mapped surface checked, shutdown handshake,
then complete window/display disposal. The parent sends `C` only after `IAWMO`,
live-child and independent resource checks. API refusal requires `IR`, `C`, exit
zero and EOF; guarded entry refusal still requires empty output and exit 72.
Stalled construction requires `I` and actual Wayland protocol bytes, not a
readiness claim. Every case retains its complete exit/EOF and cleanup checks.

The runner accepts fragmented or coalesced fixed phases, never a success prefix,
reordering, duplication or trailing output. Failures report only a fixed phase
and terminal category, for example `WINDOW_CONFIGURED` / `SIGSEGV`; arbitrary
child bytes, paths, PIDs, exceptions and GTK diagnostics are never copied to the
report. Available wait status is retained across acknowledgement/limits/I/O
races without reaping the owned child before cleanup. These bytes are a bounded
test-only observation channel, not an application API, bootstrap or authority.
Core size is zero; CPU, address-space and descriptor
limits remain 2 seconds, 1 GiB and 128. Parent lifetime is bounded by the original
five-second test deadline; mapping also has a three-second cooperative bound.
Stalled EOF drainage is capped at 64 KiB. Scratch and source artifacts remain
retained; only exact owned processes are terminated and reaped.

## Earlier default-renderer evidence — 2026-09-11

The private GTK library builds and exports the new symbol. Twelve of fourteen
initial native cases passed with Wayland 1.26.0 and signature/file-link-reverified
private Weston 15.0.1-3. Both mapping cases initially failed before their witness.
Of ten subsequent unmodified mapping repetitions, only two passed (one normal,
one path-replaced). Three further failing runs independently reported SIGSEGV
through non-reaping wait observations. Successful runs demonstrate the connection
and teardown path, **not stable GUI acceptance**.

A separate debugger-only probe captured SIGSEGV in
Mesa's Gallium library with llvmpipe worker threads active. Initial debugger
attachment was unavailable under the host's ptrace policy. The diagnostic probe
then granted consent only to the exact owned debugger; no global ptrace setting
was changed. This scratch-only variant and its longer debugger allowance are
not part of the repository probe or native acceptance. Three independent 2-GiB
address-space diagnostics also failed; the normal 1-GiB limit is unchanged.
These older 2-GiB runs were not phase-classified.

The updated phase-aware 14-case native rerun again passed twelve cases; both
normal and path-replaced reported `WINDOW_CONFIGURED` / `SIGSEGV`. A separate
normal run reproduced that exact diagnostic. The fuller retained debugger
backtrace localizes window realization to GTK's default renderer probing and
EGL/GLES context creation. At the Gallium fault, the instruction writes through
NULL plus 24 after an allocation returned NULL. The installed instruction and
allocator disassembly match Mesa 26.2.2 `nir_instr_create` inlined into
`nir_deref_instr_create`, whose allocation failure is unchecked. This is a
source/instruction correspondence, not matching installed debug symbols.

At that stopped process, summed mapped virtual ranges occupied 1,073,713,152
bytes: only 28,672 bytes below its 1-GiB AS limit. Mesa's allocator can require a
new roughly 32-KiB slab for the small instruction. Address-space pressure is
strongly supported for this captured fault; the failed syscall/errno was not
observed, and this does not prove every earlier failure shares that cause.
Virtual mapping sizes differ from resident memory usage. The host exposed
more CPUs than the two llvmpipe pools could use. Mesa caps each of its
raster and compute pools at 32 workers. The debugger also observed graphics
driver libraries and a GPU device mapping. GTK's default driver probe could
still reach host graphics devices through the private headless compositor.

Two separate scratch-only controls changed one factor before GTK initialization:
three trials with child affinity restricted to two available CPUs all completed
mapping and teardown under the original caps; three trials with a 4-GiB AS cap
and inherited CPU affinity all reported `WINDOW_CONFIGURED` / `SIGSEGV`.
GUI environment, CPU-time and descriptor bounds stayed unchanged. These
controls narrow the next investigation to renderer/thread/resource behavior;
they do not replace or pass either failing normal case, prove a driver fix or
select a production CPU-affinity/resource profile. Raising AS alone was not a
successful remedy in these trials. No upstream matching fix was verified.

Further private controls configured glibc's documented
[`mallopt(M_ARENA_MAX, ...)`](https://sourceware.org/glibc/manual/latest/html_node/Malloc-Tunable-Parameters.html)
before GTK initialization, after observing exactly one task in the owned
process. No environment variable was introduced. Every run retained the normal
peer/descriptor checks, parent-alias barrier, fixed phases, CPU/descriptor/core
bounds and complete teardown requirements. Only the explicitly named 2-GiB
control changed the address-space bound.

| Private profile | First three-trial result | Observations at acknowledged mapping |
| --- | --- | --- |
| Unmodified baseline, 1 GiB | Three SIGSEGV before mapping | No successful sample |
| One allocator arena, 1 GiB | Three SIGSEGV before mapping | No successful sample |
| Two allocator arenas, 1 GiB | Two SIGSEGV and one SIGABRT before mapping | No successful sample |
| One allocator arena, 2 GiB | Three complete mappings and teardowns | 70 threads, inherited CPU affinity, about 1.199 GB mapped virtual ranges |
| Two-CPU affinity, 1 GiB | Three complete mappings and teardowns | 10 threads; about 1.028 GB mapped virtual ranges |

GB in this table is decimal; the resource limits are binary GiB. Measurements
are bounded sequential reads of the exact unreaped child's procfs status,
affinity and mappings while it waits at `O`. They are not atomic snapshots or
measurements of failed runs. No raw addresses, paths, process identifiers or
native diagnostics are exported. The one-arena/2-GiB samples had no matching
64-MiB-aligned writable-prefix/inaccessible-tail pairs; the two-CPU samples had
four or five. These are mapping shapes, not verified allocator metadata. The
retained crash map includes five such pairs totaling 320 MiB. Both allocator
reservation and thread-related pressure matter; restricting arenas alone did
not make the original 1-GiB/high-core case work.

The scratch campaign also exposed a supervision defect: an unclassified cleanup
failure could previously be caught and followed by another repetition. Its
corrected owner retains exact handles in a fatal error, requires successful
cleanup and observed terminal return codes before proceeding, and restores all
temporary harness hooks on every exit. Even an exception resembling an ordinary
probe result cannot convert failed cleanup into a diagnostic pass. This is a
test-driver correction, not a change to the application launcher or its process
contract. All 23 new scratch regression tests passed on primary review/rerun,
including a real capped child whose exact termination, reaping and pipe closure
are checked. Retained handles in a raised error do not imply a supervisor
continues running after the diagnostic CLI exits.

After that correction, a second 15-repetition native campaign completed with
confirmed cleanup on every repetition: baseline and one-arena/1-GiB each failed
three times with SIGSEGV; two-arena/1-GiB failed twice with SIGABRT and once with
SIGSEGV. One-arena/2-GiB completed all three mappings/teardowns, but two-CPU
affinity completed only two: its other run reported `WINDOW_CONFIGURED` /
`SIGSEGV`. Thus even the affinity control is not a stable fix. Successful
mapping totals and thread counts remained consistent with the table. The
campaign's exit zero means all diagnostic outcomes were classified and cleaned
up, **not** that its ten crashes passed native acceptance. The private GTK hash,
Weston signature and all nine staged file/link entries were reverified first.

Pinned GTK source inspection confirms that `GtkWindow` creates its renderer
internally during realization. Public Cairo-renderer creation and renderer-query
APIs do not provide a pre-realization window renderer setter. The available
per-display object-data override is private; the environment selector is outside
this experiment's empty-environment entry contract. No existing supported
software-only `GtkWindow` selection or no-OpenGL build option was found in this
pinned release. A supported renderer policy remains a separate implementation
decision, not permission to mutate private GTK state or change a passing result's
meaning.

Read-only comparison used the [official Mesa 26.2.2 source archive](https://archive.mesa3d.org/),
SHA-256 `eeb29ca7e56cfaa8e8a79538dcf834e3b18e501c31bef5145e959ea437cc4216`.
Only relevant source/docs were extracted; no Mesa source was compiled or
executed, no driver was replaced, and no independent archive signature was
verified. Do not treat this read-only source reference as executable admission.

Do not interpret constructor-only and negative passes as a stable mapped-GUI
result. The earlier installed-GTK/default-renderer failure has not been proved
to have the same cause or fixed. No physical pixels, device/kernel matrix,
hosted job, upstream acceptance, independent security review or product
enablement is claimed. The harness tests, adjacent fixture/packet regressions,
strict probe compilation and patch dry-run are separate evidence.

The integrated Python selection was rerun and passed 183 tests, including 20 owned-display
harness tests. Real socket-free children exercise successful disposal, missing
teardown, trailing bytes, abort and a hung teardown; the parent retains wait
ownership through diagnostics and then terminates/reaps only its own child.

Remote comparison checks ran against four disposable test hosts.
All four read-only attempts returned `connection_unreachable`
with no route to host. No remote command, file transfer, test, package install
or service change ran. This is current connection evidence, not a claim about
remote OS versions or a native platform pass.

Next: specify and review bounded renderer execution, including worker/virtual
memory behavior and graphics-device access; retain high-core/default-renderer
failures as explicit regressions. Repeat original and separately identified
resource controls on another declared Linux environment. Then review the
supported-toolkit strategy
and installed compositor provider together with the separate
[candidate display handoff v2](../../docs/SECURE_CLIENT_DISPLAY_HANDOFF_V2.md).
An eventual lifetime-safe Rust binding and runtime handoff must preserve that
reviewed ownership contract; this patch does not add either.
