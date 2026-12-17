# Isolated inherited GTK display experiment

Source-only Linux fixture, **not an application launcher or display authority**.
It studies the environment-based mechanism already identified in the
[launcher design](../../docs/SECURE_CLIENT_LAUNCHER_DESIGN.md), using only public
GTK/GDK/Wayland C APIs. It adds no Rust FFI, dependency, Cargo target, production
constructor, bootstrap exception or installed payload. No private data is used.

## Run

Use an explicitly authorized, separately verified private Weston prefix. This
runner does not download or install packages or establish trust in that prefix.
Native prerequisites are Linux, a non-root user, Unix sockets, `/proc`, a C
compiler, pkg-config, GTK4 and libwayland development files. Runs create retained
private scratch directories under `/tmp`; no ambient desktop or keyring is used.

```sh
python3 -B -m unittest scripts.test_gtk_inherited_display_harness -q
python3 -B scripts/run_gtk_inherited_display_tests.py --case normal --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case path-replaced --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case missing-fd --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case wrong-type --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case extra-fd --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case environment --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case negative-selector --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case raw-negative-fallback --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_inherited_display_tests.py --case stalled
```

## What is checked

The parent connects to its own fresh headless compositor, verifies exact peer
credentials, then passes that connected Unix stream to the fixed compiled probe.
Every parent alias is closed immediately after spawn. The probe checks exact
entry context, stream/domain/connectedness, socket device/inode and owned peer
credentials, then sets CLOEXEC on its own descriptor before GTK can consume it.
These kernel observations identify the fixture's connection, not a trusted user
session or authorized compositor.

The isolated probe has no arguments, cwd `/`, fixed fixture stdin/stdout pipes,
null stderr and only the intended inherited descriptor. Its exact two-variable
environment is `WAYLAND_SOCKET=<compiled descriptor>` and `GSK_RENDERER=cairo`.
These are deliberately **not** the application's empty-environment entry
contract. The raw-negative demonstration alone accepts the compiled `-1`
selector and closes its original descriptor before opening GTK.

| Case | Required observation |
| --- | --- |
| `normal` | Actual own mapped GTK window; exact supplied socket retained; one local descriptor alias, then none after window disposal and display close |
| `path-replaced` | Same result with the original pathname replaced by a listening decoy **before GTK starts**; no connection reaches the decoy |
| `missing-fd`, `wrong-type`, `extra-fd`, `environment`, `negative-selector` | Distinct pre-GTK guard exit 72, empty observation pipe, checked reaping; a crash or later GTK failure is not accepted |
| `raw-negative-fallback` | Own mapped window on a **different** socket to the same compositor; reported as fallback, never inherited adoption |
| `stalled` | Actual GTK protocol bytes to a silent socketpair; no mapping witness; bounded SIGKILL/reap of the exact owned child and bounded peer EOF |

The synchronous native pointer/fd borrow never escapes the observation function;
it is not duplicated, read, dispatched or closed by the observer. Closed-display
checks precede native access. The widget and its owned reference are retired
before closing the display. Fixed `O`/`F` observations and `C` shutdown byte are
fixture coordination only, not application readiness or admission messages.

Every normal native run has a five-second parent deadline; window mapping also
has a three-second cooperative deadline. The stalled peer is observed for one
second before forced termination. Limits are core size zero, two CPU seconds,
one GiB address space and 128 descriptors, independently inspected by the parent
after a live witness. Compiler/version subprocesses are separately limited to
30 seconds and one MiB output. EOF draining has a 64-KiB ceiling and checks the
original deadline even after reading EOF. Cleanup uses only retained owned
process handles and checked group termination/reaping; scratch files are retained.

## Native result and remaining gap — 2026-09-11

All nine cases passed locally with **GTK 4.22.4, Wayland 1.26.0 and privately
staged Weston 15.0.1-3**. The retained distribution signature and all nine staged
file/link entries were rechecked against the signed package before execution.
The tests establish widget/surface mapping, not screenshots or physical pixels.

Two development failures are not hidden by that result. Runs without the fixed
Cairo setting encountered a pre-observation SIGSEGV; its cause remains
unexplained, and no default-renderer/GPU acceptance is claimed. With Cairo, a
later teardown abort exposed the probe's retained window reference outliving its
display. Destroying **and unreferencing** the window before display closure fixed
that ordering defect; GLib criticals still fail the test.

GTK 4.22.4 captures and removes `WAYLAND_SOCKET` during pre-initialization. A
nonnegative descriptor is attempted with `wl_display_connect_to_fd`; construction
failure can reach name-based opening. A negative selector bypasses adoption and
opens by name, as the raw-negative test demonstrates. Later roundtrip failure is
not the same fallback branch. See the pinned
[initialization source](https://github.com/GNOME/gtk/blob/4.22.4/gtk/gtkmain.c),
[Wayland backend](https://github.com/GNOME/gtk/blob/4.22.4/gdk/wayland/gdkdisplay-wayland.c),
and public [Wayland API](https://wayland.freedesktop.org/docs/html/apb.html).
GTK documents renderer environment switches as debugging facilities, not stable
end-user configuration APIs: [running GTK](https://docs.gtk.org/gtk4/running.html).

Successful conditional adoption is therefore **not** a supported environment-free,
unconditional no-fallback delivery contract for the application. Its v1 entry
still rejects environment variables, surplus inherited descriptors, a fifth
bootstrap right, and replacing any of its four distinct FIFO rights with a stream.
No public application exception is introduced. Trusted installed display
provenance, reviewed exact delivery, fresh-human authorization, private-output
fencing, real desktop lock/suspend and independent security review remain open.
No SSH host, other platform/kernel, installer or production gate changed.
