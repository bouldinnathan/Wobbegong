#!/usr/bin/env python3
"""Offline identity checks for vendored crates that carry WOBBEGONG_PATCH.json.

Each record pins the upstream crates.io archive and lists every original,
modified and added file. This check proves the vendored tree is exactly that:
unmodified files still match upstream bytes, changed files match the recorded
patched bytes, the modified list is truthful, and nothing else is present. It does not review the patches.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
RECORD = "WOBBEGONG_PATCH.json"
# Upstream archive SHA-256 values, compared against crates.io on 2026-11-11.
VENDORED = {
    "third_party/libcrux-platform-0.0.4": (
        "libcrux-platform", "0.0.4",
        "8bf8bee8c35d34867a3762d6ee7b74e8523a882855c3cfce30484e9554342206"),
    "third_party/openmls_basic_credential-0.6.0": (
        "openmls_basic_credential", "0.6.0",
        "dbd3f0c3422e7c7a8496f042b547b0c28d0793f8ba97feb401966e58196a1e40"),
    "third_party/openmls_rust_crypto-0.6.0": (
        "openmls_rust_crypto", "0.6.0",
        "36bf3fe824ead6e81d22f49a9cd7feffca3494979fac14c1248e19516e3625f1"),
}
MAX_FILE_BYTES = 4 * 1024 * 1024


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def digest(path: Path) -> str:
    require(path.is_file() and not path.is_symlink(), f"not a regular file: {path.name}")
    require(path.stat().st_size <= MAX_FILE_BYTES, f"file too large: {path.name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_one(root: Path, vendor: str) -> dict[str, object]:
    name, version, archive = VENDORED[vendor]
    base = root / vendor
    require(base.is_dir() and not base.is_symlink(), f"{vendor}: missing vendored crate")
    record = json.loads((base / RECORD).read_text(encoding="utf-8"))
    upstream = record["upstream"]
    require(record["schema_version"] == 1, f"{vendor}: unknown record schema")
    require((upstream["name"], upstream["version"], upstream["archive_sha256"])
            == (name, version, archive), f"{vendor}: upstream identity differs from the pinned archive")
    original = upstream["original_file_sha256"]
    delta = record["file_delta"]
    modified, added, omitted = (set(delta[key]) for key in ("modified", "added", "omitted"))
    patched = record["patched_file_sha256"]
    require(modified <= set(original) and omitted <= set(original)
            and not added & set(original) and not modified & omitted,
            f"{vendor}: inconsistent file delta")
    # patched_file_sha256 is the complete post-patch manifest, not just the delta.
    require(set(patched) == (set(original) - omitted) | added,
            f"{vendor}: patched manifest does not match upstream files plus the delta")
    require(all((patched[path] == original[path]) == (path not in modified)
                for path in set(original) - omitted),
            f"{vendor}: modified list disagrees with the recorded hashes")
    observed = set()
    for current, directories, files in os.walk(base):
        require(not any((Path(current) / d).is_symlink() for d in directories),
                f"{vendor}: symlinked directory")
        for file in files:
            observed.add((Path(current) / file).relative_to(base).as_posix())
    require(observed == set(patched) | {RECORD},
            f"{vendor}: unexpected or missing files: {sorted(observed ^ (set(patched) | {RECORD}))[:5]}")
    for path, value in patched.items():
        require(digest(base / path) == value, f"{vendor}: {path} differs from its recorded bytes")
    return {"vendor": vendor, "unmodified": len(patched) - len(modified | added),
            "patched": sorted(modified | added)}


def validate(root: Path = ROOT) -> list[dict[str, object]]:
    return [validate_one(root, vendor) for vendor in sorted(VENDORED)]


def main() -> int:
    try:
        results = validate()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Vendored patch record refused: {error}")
        return 1
    for result in results:
        print(f"{result['vendor']}: {result['unmodified']} upstream files unchanged, "
              f"{len(result['patched'])} recorded patched files match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
