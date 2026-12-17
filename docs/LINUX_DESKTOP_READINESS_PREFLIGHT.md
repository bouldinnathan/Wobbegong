# Linux desktop serious-candidate readiness preflight

[`linux_desktop_readiness_preflight.py`](../scripts/linux_desktop_readiness_preflight.py)
is a deterministic, read-only prerequisite report for the Linux-only
[ADR 0013](adrs/0013-linux-desktop-client-and-ffi-strategy.md) comparison. It
does not build or run a candidate, collect a timing or resource sample, select
a framework, install or download anything, or establish Linux support.

Run it from any directory without allowing Python bytecode writes:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 \
  scripts/linux_desktop_readiness_preflight.py
```

The command emits exactly one canonical JSON line. Exit status is `0` only
when every prerequisite group passes, `1` when evidence is absent, and `2`
when an argument is supplied. Unknown exceptions produce a content-free
`preflight.internal_error` failure and status `1`.

## What it checks

- Git resolves this exact repository, `HEAD` is a valid commit in the reported
  object format, at least one file is tracked, no assume-unchanged or
  skip-worktree index entry is present, and the complete worktree including
  untracked files and submodules is clean.
- The GTK4/gtk-rs control and each ADR-0013 serious-candidate path have their
  direct executable and system-library prerequisites. Required Rust framework
  crates must be pinned by exact name, version, registry source, and checksum
  in `Cargo.lock`. A local cache passes only when the exact versioned `.crate`
  archive is in the locked source's Cargo cache and matches the locked SHA-256.
  A vendored package passes only when the
  repository Cargo configuration actually replaces crates.io with that
  bounded directory, its name/version manifest matches, and every file plus
  package checksum matches `.cargo-checksum.json`. A different cached or
  vendored version cannot pass. The aggregate candidate prerequisite gate
  requires GTK plus at least three serious paths, matching the measurement
  predeclaration's structural minimum. This still does not prove that any
  candidate source exists or builds.
- Qt readiness requires the executable named `qmake6` and accepts only a
  `qmake6 -query QT_VERSION` result whose major version is six. A generic
  `qmake` is reported but never executed or accepted as a substitute.
- The display subprocess imports GTK and GDK with isolated Python settings and
  requires `Gtk.init_check()` plus a non-null `Gdk.Display.get_default()`.
  `DISPLAY`, `WAYLAND_DISPLAY`, and desktop-name environment variables alone
  cannot pass it.
- A read-only `org.freedesktop.DBus.ListNames` call must succeed on the actual
  session bus. Accessibility also requires the already-running
  `org.a11y.Bus` name, an AT-SPI bus launcher, Orca, and Accerciser. The probe
  does not address or activate the accessibility service.
- Debian (`dpkg-buildpackage`, `dpkg-deb`, `reprotest`), Arch (`makepkg`,
  `pacman`, `repro`), and common metadata/signing/ELF tools must all be
  available. Presence is a prerequisite, not package lifecycle or
  reproducibility evidence.

The only executed programs are bounded local Git and `pkg-config` queries,
the isolated GTK/GDK display check, `qmake6`'s version query, and the read-only
session-bus name observation. Child output, runtime, environment,
and process lifetime are bounded. The probe invokes no package manager action,
network client, framework downloader, compiler, build, test workload, or
performance instrument.

## Reading the result

Top-level `ready: true` means only that this machine has the checked
prerequisites for beginning the controlled Linux candidate work. The report
always records both independent moratoria as `active`, reports that no network
or later-platform probe ran and no performance measurement was collected, and
lists explicit nonclaims including framework selection, candidate runtime,
collection readiness, production security, and Linux support.

This preflight cannot replace the separately reviewed, committed
collection-ready predeclaration, the complete common vertical slice, displayed
Orca/AT-SPI sessions with disabled users, native portal/keyring/media tests,
reproducible package lifecycle campaigns, or the follow-up framework-selection
ADR.

Run its adversarial regression suite with:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest \
  scripts/test_linux_desktop_readiness_preflight.py -v
```
