#!/usr/bin/env python3
"""Check the ordinary profile renderer's resolved Cargo feature boundary."""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RENDERER = "wobbegong-secure-client-gtk-control"
SESSION = "wobbegong-secure-client-session"
CLIENT_PACKAGES = frozenset({
    RENDERER, SESSION, "wobbegong-secure-client-age",
    "wobbegong-secure-client-channel", "wobbegong-secure-client-contract",
})
RENDERER_FEATURES = frozenset({
    "linux-gtk-control-evidence", "linux-gtk-profile-client",
    "linux-gtk-profile-evidence", "linux-gtk-renderer-startup-evidence",
})
SESSION_FEATURES = frozenset({
    "linux-child-owner-evidence", "linux-client-artifact-evidence",
    "linux-client-view-evidence", "linux-gui-peer-evidence",
    "linux-protocol-owner-evidence", "linux-renderer-startup-evidence",
    "linux-request-client-evidence", "linux-retained-storage-evidence",
})


class BoundaryError(ValueError):
    """Fixed error: never echo arbitrary Cargo output."""


def inspect_graph(output: str) -> dict[str, list[str]]:
    packages: dict[str, set[str]] = {}
    for line in output.splitlines():
        if not line:
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9_-]+) v[^|\r\n]+\|([^|\r\n]*?)(?: \(\*\))?", line
        )
        if match is None:
            raise BoundaryError("profile-renderer-boundary-invalid")
        name, encoded = match.groups()
        features = set(encoded.split(",")) if encoded else set()
        if any(not re.fullmatch(r"[A-Za-z0-9_+.-]+", item) for item in features):
            raise BoundaryError("profile-renderer-boundary-invalid")
        if name.startswith("wobbegong-"):
            packages.setdefault(name, set()).update(features)
    if (set(packages) != CLIENT_PACKAGES
            or packages.get(RENDERER) != RENDERER_FEATURES
            or packages.get(SESSION) != SESSION_FEATURES):
        raise BoundaryError("profile-renderer-boundary-invalid")
    return {name: sorted(features) for name, features in sorted(packages.items())}


def main() -> int:
    command = [
        "cargo", "tree", "--locked", "--offline", "-p", RENDERER,
        "--no-default-features", "--features", "linux-gtk-profile-client",
        "--edges", "normal,build", "--prefix", "none", "--format", "{p}|{f}",
    ]
    try:
        result = subprocess.run(command, cwd=ROOT, capture_output=True,
                                text=True, timeout=60, check=True)
        packages = inspect_graph(result.stdout)
    except (OSError, subprocess.SubprocessError, UnicodeError, BoundaryError):
        print(json.dumps({"passed": False, "error": "profile-renderer-boundary-invalid"}))
        return 1
    print(json.dumps({
        "passed": True, "packages": packages,
        "scope": "Cargo normal/build feature graph for ordinary profile client only; "
                 "not trusted prompts, workspace-all-features, runtime or production acceptance.",
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
