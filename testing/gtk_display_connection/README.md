# GTK-owned connection observation experiment

Source-only Linux test, **not** an application component, secure GUI bootstrap,
display authorization mechanism or selected product binding. Nothing here is
included by a Cargo workspace, normal launcher or installer. No private content,
window, message key or application store is created.

## What is inspected

The installed public C APIs expose GTK's own Wayland display and its socket.
The native pointer is borrowed from the GDK object; opening a GDK display does
not itself transfer a caller reference. The probe takes explicit references,
checks closed state before borrowing, samples synchronously without pumping
events or callbacks, and retains only copied metadata. It never reads, writes,
duplicates, closes or dispatches the borrowed native descriptor. GTK remains
its owner. [GDK native getter](https://docs.gtk.org/gdk4-wayland/method.WaylandDisplay.get_wl_display.html),
[GDK open ownership](https://docs.gtk.org/gdk4/type_func.Display.open.html),
[Wayland client API](https://wayland.freedesktop.org/docs/html/apb.html).

Observations check connected AF_UNIX/SOCK_STREAM, exact fixture compositor
PID/UID/GID via `SO_PEERCRED`, and socket device/inode. The parent retains its
own unreaped compositor and checks liveness around the result. This proves
fixture connection identity, **not** installed compositor provenance, a live
authenticated display protocol, trusted pixels or protection from hostile
same-UID code. Credentials and inode values never leave the probe.

`gdk_display_open` performs protocol work before this observation is possible.
This is not preconnection admission or supplied-FD adoption. An empty renderer
environment and the existing test-only empty-backend initialization sequence
prevent ambient display selection; the exact private selector/PID/case are
compiled into this disposable binary. No runtime environment workaround or
change to the application's four-pipe bootstrap is made.

## Running

Requires installed native GTK 4/Wayland development headers, `/usr/bin/cc`,
`/usr/bin/pkg-config`, Linux Python and a separately authorized Weston 15 prefix.
The harness does not install packages, download dependencies or use Cargo.
Dependency include paths are system headers; the probe compiles with strict
warnings including `-Werror`, `-Wconversion` and `-Wpedantic`. Installed C
dependencies are not a newly pinned/reviewed product dependency closure.

```sh
python3 -B scripts/run_gtk_display_connection_tests.py --case normal --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_display_connection_tests.py --case path-replaced --weston-prefix /absolute/authorized/weston/prefix
python3 -B scripts/run_gtk_display_connection_tests.py --case stalled
python3 -B -m unittest scripts.test_gtk_display_connection_harness -q
```

Cases are `normal`, `wrong-peer`, `two-displays`, `display-close`,
`path-replaced`, `stalled` and `environment`. All successful-display cases
require repeatable metadata and post-close refusal while an explicit GDK
reference remains alive. Wrong-peer refusal follows a successful correct-peer
observation. Two live connections to the same compositor must differ; closing
the second must not alter the first. `display-close` additionally tests refusal
inside the synchronous GDK `closed` signal. GLib critical diagnostics are fatal,
so invalid-object warnings cannot silently count as successful refusal.

`path-replaced` renames only the owned fixture socket after GTK opens it and
binds a decoy listener at the old name. Re-observation must identify the original
connection and the decoy must receive no connection. This tests observation,
not GUI rendering or GTK reconnect behavior under every failure.

Only literal `O`/`C` fixture bytes cross private stdout/stdin pipes. They are
timing observations, not readiness capabilities. The runner checks exact exit
status and EOF and rejects late results against one five-second parent clock.
`stalled` observes actual GTK protocol output at a silent owned listener, waits
one further second with no observation, then verifies exact-child SIGKILL and
reaping. GTK calls themselves remain potentially blocking; cleanup has a
separate finite wait. No hard scheduler, library memory-safety or OS-suspend
bound is established. CPU, address-space, descriptor and core-dump ceilings
are independently checked on the live child. This does not sandbox GTK.

Build commands have a 30-second observation allowance and sampled 1 MiB stdout
limit, not a hard disk quota. Compiler stderr and all compositor/GTK diagnostic
output are discarded. The generated binary and bounded build observations stay
inside a newly allocated private `/tmp` directory, retained on success/failure
for inspection. No existing directory or user data is removed.

## Rust binding remains unresolved

The versioned `gdk4-wayland` 0.10.3 wrapper has a public proxy route, but its
private connection cache reads `Option<Connection>` after storing `Connection`.
Its foreign backend lifetime also requires separate close-time review. These
are source findings, not an executed crash or vulnerability demonstration. No
wrapper, dependency, qdata patch or private FFI was adopted. This C experiment
does not supply a safe Rust API. [Exact wrapper source](https://github.com/gtk-rs/gtk4-rs/blob/0.10.3/gdk4-wayland/src/wayland_display.rs),
[feature/dependency manifest](https://github.com/gtk-rs/gtk4-rs/blob/0.10.3/gdk4-wayland/Cargo.toml).

For executed versions and scope see [testing evidence](../../docs/TESTING.md#gtk-owned-display-connection-observation-2026-09-10).
Safe binding/lifetime review, independently authorized compositor provenance
and versioned attachment/readiness integration remain required work. No
production gate, platform requiredness or independent review status changes.
