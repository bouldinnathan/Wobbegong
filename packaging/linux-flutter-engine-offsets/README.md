# Flutter Linux accessibility offset correction

Flutter semantics uses UTF-16 code-unit offsets. ATK uses Unicode character
offsets. The pinned engine passes selection offsets through unchanged, so the
normal candidate reports 128 characters but selection end/caret 255 for 127 emoji
plus one ASCII character. The retained native failures are
`E.STEP09.FLUTTER.INPUT.LONG.V1.20261027` and
`E.STEP09.FLUTTER.INPUT.LONG.V2.20261027`.

`offsets.patch` stores character offsets in the accessible text node, converts
incoming semantics and outgoing selection actions, and emits character-based
caret signals. It rejects split-surrogate and out-of-range offsets. The editable
text methods preserve character positions while sending UTF-16 selections to
Flutter; insertion also converts ATK byte lengths to GTK character lengths.
A uniquely named Pango cleanup alias avoids a duplicate definition with newer
Pango headers. The original-source negative control uses that same alias.

Prepare the one-file overlay from a matching engine `src` directory:

```sh
python3 packaging/linux-flutter-engine-offsets/prepare.py \
  --source-root /path/to/flutter/engine/src \
  --output target/flutter-engine-offset-overlay
```

The command checks original, patch, license and output hashes, refuses an existing
output, and leaves the source checkout unchanged. It does not download, build,
install, or modify the current application. Keep the Flutter BSD notice with the
overlay and any resulting engine artifact.

Run the offline preparation controls with the original pinned source file:

```sh
python3 packaging/linux-flutter-engine-offsets/test_prepare.py \
  --source-file /path/to/flutter/engine/src/flutter/shell/platform/linux/fl_accessible_text_field.cc \
  --scratch-root target
```

The complete patched text-field implementation passes 23 controls and the
128-character regression probe with real GTK/ATK, GObject signals and the Flutter
codec under ASan/UBSan. Only the parent/action sink is mocked. All 24 objects
finalize. The original implementation still produces 255 and fails the same
probe. Evidence is retained under
`target/step09-shared-trace-20261025/flutter-engine-offset-v1`.
`regression_controls.cc` retains those controls. It includes the prepared
`patched-v2.cc`, or the alias-only `baseline-compatible.cc` with `BASELINE`
defined. The fixture compiles with the engine's `FLUTTER_LINUX_COMPILATION`
define, exact engine headers, GTK pkg-config flags and the pinned Flutter codec
library. It does not substitute a mock codec, text buffer or ATK interface.

This is source-overlay and native-unit evidence. A complete engine dependency
closure, full engine build/tests, package integration and fresh native candidate
workflows remain required. The installed SDK and normal `db170b5b` executable are
unchanged and retain their failed selection evidence. Emoji font coverage is a
separate unresolved packaging requirement.
