# Experimental GTK portal backend recipe

This offline recipe stages xdg-desktop-portal-gtk 1.15.3 with the pinned Ubuntu
appchooser patch and Wobbegong lifecycle changes. All 122 resulting source files
are pinned. Changes cover caller ownership, ordered admission, request teardown,
shutdown admission closure, active-request disposal, safe screensaver arguments,
and guarded process-wide font cleanup. Original upstream LGPL and Debian
copyright notices are retained unchanged.

```sh
python3 packaging/linux-gtk-portal-backend/build.py \
  --archive /path/to/xdg-desktop-portal-gtk_1.15.3.orig.tar.xz \
  --output target/gtk-portal-staging --sanitize
```

The output directory must not exist. `--prepare-only` stages source without
compiling. No downloads, installation, service or portal selection changes occur.
Build dependencies include Meson, Ninja, a C compiler, pkg-config, gettext,
GTK 3, GIO, libportal and xdg-desktop-portal development files. Wallpaper,
settings, appchooser and lockdown are disabled; warnings are errors. Receipts
record sources, recipe files, commands and executable digest. Inspect `built:
true` before using an artifact.

This candidate requires separately pinned private Pango and Glycin libraries
(retained in historical commit `81ae5732726c629c5c43f396bbec87e46d3bf696`).
Their terminal seals establish that Fontconfig owners drained before `FcFini`.
Missing seals or held owners cause fixed refusal and exit 3 without global
cleanup. Keep libraries in an isolated task-owned directory; do not replace
system libraries or select this backend as the desktop default. Integration
tests verify actual mapped library hashes.

Fresh backend `fb5cba86` and fresh private libraries passed caller/adversarial
controls, queued frontend cancellation, select/dismiss/select, and normal exit
with zero, eight and two active dialogs. Queued shutdown settles all 17 callbacks.
The healthy observer records one `FcFini`; missing-seal and held-owner controls
record zero. Healthy normal exits are ASAN/UB/LSan-clean. Deliberate refusal
cases check ASAN/UB with LSan disabled because they intentionally retain owners.
Prior stock-library Fontconfig leak evidence remains historical.

This is experimental packaging, not release readiness. Reproducing sources does
not guarantee identical binaries or transfer old runtime evidence to a new
executable. Intermittent Rust Controller dismissal and full shared-trace
acceptance remain unresolved. These controls do not establish file transfer,
human admission or production authorization.
