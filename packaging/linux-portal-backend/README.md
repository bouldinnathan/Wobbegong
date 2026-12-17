# Experimental portal backend staging

This recipe builds upstream `xdg-desktop-portal-wlr` 0.8.1 with creator, request
and shutdown lifetime fixes. When the portal frontend disappears, the backend
releases only sessions created by that unique D-Bus connection. It releases
sessions, contexts and output records during shutdown and refuses a pending
Start after PipeWire failure. The ordinary application still
uses the portal API; it does not call the backend directly or destroy shared
PipeWire nodes.

The archive, all 49 source files before and after patching, patch, and upstream
license are pinned in `source-manifest.json`. The recipe accepts a local archive,
refuses an existing output directory, and never installs a service or downloads
build dependencies. Failed staging/build output remains available for diagnosis.

On an authorized disposable Linux test guest, install the build prerequisites:
Meson, Ninja, a C compiler, `patch`, pkg-config, and development packages for
PipeWire/SPA, Wayland, wayland-protocols, inih, GBM, DRM, libsystemd and libdbus-1. Obtain the
archive from the URL in the manifest, then run:

```sh
python3 packaging/linux-portal-backend/build.py \
  --archive /path/to/xdg-desktop-portal-wlr-0.8.1.tar.gz \
  --output /path/to/new-staging-directory
```

Use `--prepare-only` to verify/extract/patch without compiling, or `--sanitize`
for AddressSanitizer plus UndefinedBehaviorSanitizer. The staged executable is
`build/xdg-desktop-portal-wlr`; `prepare-result.json`, `build-result.json`, and logs
bind the build to its inputs. Select that executable only in an isolated test
harness. There is no installer, systemd activation change, or automatic fallback.

The controlled experiment `E.STEP09.BACKEND-OWNER.20261025` reproduced the orphan
with an unpatched build and eliminated it with this patch on the same guest.
Normal selection/release/lock/decline and empty-session owner isolation passed.
This does not establish simultaneous frame delivery, complete memory safety,
other backend compatibility, screen-frame delivery, or production readiness.
The tested stock wlr 0.8.1 backend remains affected until a supported dependency
solution is adopted; other portal implementations need their own evidence.

`E.STEP09.BACKEND-PACKAGE.20261025` records fresh normal and ASan/UBSan builds
through this recipe. Frontend loss, normal selection/release, and owner isolation
passed without sanitizer reports on the instrumented backend. The harness stops
the backend by signal, so these runs do not establish leak-free normal shutdown.

`E.STEP09.BACKEND-CAPTURE.20261025` adds six two-selection cycles: either creator
can disappear while the other node/session survives, and final close removes all
nodes. These checks read no frame contents. A separate compositor-loss exit check
failed LeakSanitizer on those earlier artifacts: the unpatched baseline leaked
292,232 bytes in 175 allocations; the older creator-only patch leaked 292,709
bytes in 182 allocations. That failed evidence remains valid for those binaries.

The current combined patch retains the filename `creator-lifetime.patch` and
adds the verified request, shutdown and pending-Start fixes. It directly links
and initializes libdbus before PipeWire creates threads. This keeps libdbus's
global caches and locks owned by the process when PipeWire unloads its realtime
module; it neither calls global `dbus_shutdown` nor disables leak checking.
Standalone context controls exit cleanly after 1, 10 and 100 cycles, with equal
live allocated bytes at cycles 10, 50 and 100.

**A separate PipeWire client-node fix is still required.** With the stock 1.6.2
module, losing the daemon during pending Start leaks two pre-transport mix
allocations (1,688 bytes). The pinned patch identified in the manifest removes
that leak. The manually built experimental backend/module pair passed sanitized
pending-Start refusal, capture/close, service-loss and missing-service startup
checks. The fresh recipe artifact `ddcb0410` also passes pending Start, six
two-node close cycles, Wayland/PipeWire loss and all three startup refusals.
Its bus-loss run instead exits 1 through the `sd_bus_process` error path,
failing the harness expectation of exit 0; both nodes are removed, handles
terminate and sanitizers report no errors. That failure is retained separately
from `E.STEP09.BACKEND-RECIPE-EXIT.20261025`, which establishes compositor-loss
exit cleanup. Those failed results remain evidence for that older artifact.
The current patch treats required D-Bus/PipeWire transport loss as failure,
including socket hangup, and uses the same ordered resource cleanup. On the
new sanitized backend `8af3a60d` with module `098a98c9`, three bus-loss runs,
PipeWire loss and pending Start exit 1; compositor closure and six capture/close
cycles exit 0. All three startup refusals also pass; all handles and scratch
are cleaned with no sanitizer reports. Individual poll/API detection branches
were not forced. These results do not establish frame delivery or platform support.
The separate `pipewire-client-node/build.py` recipe stages the companion module
from the pinned PipeWire 1.6.2 archive. It verifies all 1,348 source files,
applies only the pre-transport mix cleanup patch, and retains the upstream
COPYING and LICENSE notices. It shares this recipe's strict archive preparation
and refuses an existing output directory. Run it separately:

```sh
python3 packaging/linux-portal-backend/pipewire-client-node/build.py \
  --archive /path/to/pipewire-1.6.2.tar.gz \
  --output /path/to/new-module-staging-directory --sanitize
```

The module is staged at `build/src/modules/libpipewire-module-client-node.so`.
The build uses Meson/Ninja and disables unrelated optional components and
network downloads. `--prepare-only` verifies inputs without compiling. Each
receipt records the recipe, shared preparation helper and source hashes.
Use a task-private module search path only in the backend test process; do not
replace installed modules or alter the shared PipeWire daemon configuration.
`E.STEP09.PIPEWIRE-COMPANION-PACKAGE.20261025` records seven local and seven
Ubuntu recipe tests, the fresh sanitized build (`098a98c9`), and exact paired
pending-Start loss plus six two-node close cycles with backend `ddcb0410`.
Process maps verify the task module and installed PipeWire library; both
campaigns exit without sanitizer reports and leave no owned handles or scratch.
Broader lifecycle compatibility and dependency admission remain open. This adds no installer or platform-support claim.

`UPSTREAM-LICENSE` preserves the upstream MIT notice verbatim. The patch retains
upstream context and attribution; owner-controlled recipe material remains under
the repository's current policy. This directory creates no distribution approval
or platform-support claim. Any shipped artifact still needs the applicable
dependency, rights, compatibility, and release reviews.

The recipe now also marks MemFd capture planes READABLE, leaving DMA flags
unchanged, and frees the chooser's getline buffer on EOF/error. Its 49 source
pins exactly match the sanitized backend `0cebc40a` tested in
`E.STEP09.GTK-PREVIEW-NATIVE.20261026`. That campaign passed actual GTK local
preview, release, lock and chooser decline with zero remaining capture nodes
and a clean sanitizer exit. The earlier backend passed the GTK assertions but
leaked 120 bytes on chooser EOF; that failure is retained. This is scoped
synthetic-headless evidence, not human chooser, network or release acceptance.

Run the recipe's local refusal controls with:

```sh
python3 -m unittest discover -s packaging/linux-portal-backend -p 'test_*.py'
```
