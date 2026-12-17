#!/usr/bin/env python3
"""Stage the synthetic candidate in a new, explicitly supplied XDG data root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re

APP_ID = "org.wobbegong.GtkRustCandidate"


def stage(root: Path, binary: Path) -> dict:
    binary = binary.resolve(strict=True)
    # Desktop Exec and D-Bus service Exec are separate grammars. Restrict this
    # private staging helper to literal safe paths, never interpolate shell syntax.
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(binary)):
        raise ValueError("unsupported executable path")
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("candidate executable unavailable")
    if root.exists() or root.is_symlink():
        raise ValueError("staging root must be new")
    contents = {
        f"applications/{APP_ID}.desktop": (
            "[Desktop Entry]\nType=Application\nName=Wobbegong synthetic candidate\n"
            f"Exec={binary} -- %u\nTerminal=false\nNoDisplay=true\n"
            "DBusActivatable=false\nMimeType=x-scheme-handler/wobbegong-spike;\n"
        ),
        f"dbus-1/services/{APP_ID}.service": (
            f"[D-BUS Service]\nName={APP_ID}\nExec={binary}\n"
        ),
        "applications/mimeapps.list": (
            "[Default Applications]\n"
            f"x-scheme-handler/wobbegong-spike={APP_ID}.desktop;\n"
        ),
    }
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, text in contents.items():
        path = root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8") as output:
            output.write(text)
    return {
        "scope": "synthetic private XDG registration, not host installation",
        "application_id": APP_ID,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "files": {
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in contents
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--binary", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = stage(args.root, args.binary)
    except (OSError, ValueError):
        parser.exit(1, "Synthetic desktop staging refused.\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
