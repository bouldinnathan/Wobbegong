# Private Flutter AT-SPI dependency

This offline recipe reconstructs the AT-SPI 2.62.1 source used by the Flutter
candidate's same-process socket geometry fix. It does not install system
libraries or select a desktop accessibility service.

Supply `at-spi2-core-2.62.1.tar.xz` from the URL in `at-spi2-core.json`.
The recipe verifies its SHA-256, every original file, file mode, patch digest,
and all 500 patched source files. Only `atk-adaptor/adaptors/socket-adaptor.c`
changes. Existing output, links, special files, duplicate members and unexpected
source files are refused. No download or patch fuzz is permitted.

```sh
python3 packaging/linux-flutter-atspi/prepare.py at-spi2-core \
  --archive-dir /path/to/archives --output target/flutter-atspi
python3 packaging/linux-flutter-atspi/build.py at-spi2-core \
  --output target/flutter-atspi
python3 packaging/linux-flutter-atspi/test_prepare.py
```

Building requires Python with Meson, Ninja, a C compiler, pkg-config, and the
GLib/GObject/GIO, D-Bus and X11 development dependencies selected by upstream.
Meson uses `--wrap-mode=nodownload`. Each build phase has a 180-second limit;
compiler subprocesses run in a recorded process group. Inspect `build-result.json`
and independently verify terminal process identities after execution. Keep failed
logs and receipts. Source reconstruction is exact; byte-identical compilation
across build environments is not promised.

The patch dispatches same-connection socket geometry queries directly through
the registered ATK object, retaining it during the callback. Missing or invalid
local sockets are refused; remote calls retain the upstream path. The original
diagnostic build passed local/remote/lifetime controls, but those results do not
admit newly built binaries. Each new artifact needs its own runtime checks.

The upstream project declares LGPL-2.1-or-later. Its unchanged `COPYING` is
retained in `licenses/`, and all source notices remain in the reconstructed tree.
Keep the archive, patch, recipe, complete corresponding sources and notices with
the library artifacts. This directory does not establish licensing completeness
for the Flutter application or its other dependencies.

`bundle.py` assembles a new bundle from a pinned candidate and the verified
dependency build and the pinned font assets prepared by
`packaging/linux-emoji-fonts/prepare.py`. It copies the three libraries under their runtime SONAMEs,
alongside the original archive, all 500 patched source files, recipe, notices
and build receipts. It does not hardlink or modify the admitted inputs.

```sh
python3 packaging/linux-flutter-atspi/bundle.py \
  --candidate /path/to/flutter/release/bundle \
  --candidate-manifest /path/to/candidate-manifest.json \
  --prepared target/flutter-atspi \
  --archive /path/to/archives/at-spi2-core-2.62.1.tar.xz \
  --font-assets /path/to/prepared-emoji-font-assets \
  --output target/flutter-bundle
target/flutter-bundle/run-wobbegong-flutter
python3 packaging/linux-flutter-atspi/test_bundle.py
```

The launcher resolves its own directory, sets the library path and the bundled
`FONTCONFIG_FILE` for the application, and refuses startup if any required private
library, font, font configuration or font notice is missing. The font configuration
includes the host configuration for other fonts. It preserves
arguments and permits library replacement; the recorded receipt describes the
admitted bytes, rather than imposing a runtime hash lock. The bundle remains
dependent on the host's other GTK, GLib, graphics and C runtime libraries.

Seventeen packaging controls pass, including font input tampering, symlink and
unexpected-file refusal, missing-font refusal and relocated launcher environment.
The font assets retain the upstream revision, hashes and OFL notice. The earlier
526-file bundle results below predate font integration; the new combined bundle
requires fresh native checks.

The earlier real 526-file bundle passes relocated
ELF loader resolution, all three missing-library refusals, and a basic ABI smoke
test with an independently built ATK replacement. Those checks do not establish
general compatibility of arbitrary replacement libraries. The exact packaged
candidate also passes the full 720p/100% keyboard/workspace/privacy/close/restart
workflow through the relocated launcher, with all 12 focused controls visibly
corroborated and terminal cleanup verified. The packaged 1080p/200% workflow
and all 12 focus checks also pass. Earlier 125% restart timeouts remain recorded.
A bounded focus-event observer, retaining the original full-tree activation
checks and deadlines, completes a fresh 125% workflow in 72.3 seconds; all 12
focus captures pass and terminal cleanup is verified. These single-campaign
results are not reliability qualification. Other candidate requirements and
the complete package review remain open.
No release or production acceptance is granted here.
