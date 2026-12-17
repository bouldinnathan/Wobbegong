#!/usr/bin/env python3
"""Validate the bounded Linux desktop license/source-evidence inventory.

The inventory is deliberately conclusion-neutral.  This validator confirms
repository facts, shape, bounds, and fail-closed policy markers; it does not
decide license compatibility or authorize distribution.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, Final


ROOT: Final = Path(__file__).resolve(strict=True).parent.parent
CANONICAL_INVENTORY: Final = (
    ROOT / "licensing/linux-desktop/inventory.v1.json"
)
SCHEMA: Final = "org.wobbegong.linux-desktop-license-inventory/v1"

MAX_INPUT_BYTES: Final = 256 * 1024
MAX_DEPTH: Final = 16
MAX_NODES: Final = 8_192
MAX_STRING_BYTES: Final = 8_192
MAX_ARRAY_ITEMS: Final = 512
MAX_OBJECT_MEMBERS: Final = 64
MAX_TOML_BYTES: Final = 256 * 1024

TOP_LEVEL_KEYS: Final = {
    "artifacts",
    "dependencies",
    "limitations",
    "policy_gaps",
    "schema",
    "scope",
    "workspace_packages",
}
SCOPE: Final = {
    "crypto_economic_moratorium": "active",
    "distribution_authorized": False,
    "inventory_kind": "source-evidence-only",
    "later_platform_work": False,
    "legal_compatibility_conclusion": False,
    "package_publication": False,
    "platform": "linux-desktop-only",
    "public_release": False,
    "workload_safety_moratorium": "active",
}
LIMITATIONS: Final = (
    "external-license-strings-are-metadata-observations-not-verified-full-texts",
    "no-compatibility-conclusion",
    "no-distribution-authorization",
    "no-provenance-signature-or-reproducibility-evidence",
    "not-a-complete-sbom",
    "system-transitive-dependency-closure-incomplete",
)

POLICY_GAPS: Final = {
    "asset-branding-license-policy": ("LICENSE_POLICY.md",),
    "client-license-policy": (
        "LICENSE_POLICY.md",
        "clients/linux-gtk4-spike/README.md",
        "clients/linux-qt6-qml-spike/README.md",
    ),
    "contribution-dco-cla-policy": (
        "CONTRIBUTING.md",
        "LICENSE_POLICY.md",
    ),
    "outbound-project-license-policy": ("LICENSE_POLICY.md",),
    "root-license-text": ("LICENSE_POLICY.md",),
    "spec-schema-test-vector-license-policy": ("LICENSE_POLICY.md",),
    "staging-distribution-authorization": (
        "LICENSE_POLICY.md",
        "packaging/linux-spike-staging/README.md",
    ),
    "third-party-notice-process": ("LICENSE_POLICY.md",),
    "trademark-conformance-policy": (
        "GOVERNANCE.md",
        "LICENSE_POLICY.md",
    ),
}

ARTIFACTS: Final = {
    "client-core-api": {
        "evidence": (
            "crates/client-core-api/Cargo.toml",
            "crates/client-core-api/README.md",
        ),
        "kind": "rust-library",
        "license_manifest": "crates/client-core-api/Cargo.toml",
        "path": "crates/client-core-api",
        "path_kind": "directory",
    },
    "client-core-stdio-host": {
        "evidence": (
            "crates/client-core-stdio-host/Cargo.toml",
            "crates/client-core-stdio-host/README.md",
        ),
        "kind": "rust-binary",
        "license_manifest": "crates/client-core-stdio-host/Cargo.toml",
        "path": "crates/client-core-stdio-host",
        "path_kind": "directory",
    },
    "linux-desktop-spike-fixture": {
        "evidence": (
            "clients/linux-desktop-spike-fixture/README.md",
            "clients/linux-desktop-spike-fixture/fixture.v1.json",
            "clients/linux-desktop-spike-fixture/fixture.v2.json",
            "clients/linux-desktop-spike-fixture/fixture.v3.json",
        ),
        "kind": "python-test-fixture",
        "license_manifest": None,
        "path": "clients/linux-desktop-spike-fixture",
        "path_kind": "directory",
    },
    "linux-gtk4-spike": {
        "evidence": (
            "clients/linux-gtk4-spike/README.md",
            "clients/linux-gtk4-spike/wobbegong-linux-spike",
        ),
        "kind": "python-gtk-shell",
        "license_manifest": None,
        "path": "clients/linux-gtk4-spike",
        "path_kind": "directory",
    },
    "linux-qt6-qml-spike": {
        "evidence": (
            "clients/linux-qt6-qml-spike/README.md",
            "clients/linux-qt6-qml-spike/app/app.pro",
        ),
        "kind": "cpp-qt-qml-preprobe",
        "license_manifest": None,
        "path": "clients/linux-qt6-qml-spike",
        "path_kind": "directory",
    },
    "linux-spike-staging": {
        "evidence": (
            "packaging/linux-spike-staging/README.md",
            "packaging/linux-spike-staging/stage.py",
        ),
        "kind": "internal-staging-fixture",
        "license_manifest": None,
        "path": "packaging/linux-spike-staging",
        "path_kind": "directory",
    },
}

EXTERNAL_LICENSE_OBSERVATIONS: Final = {
    ("bitflags", "2.13.2"): "MIT OR Apache-2.0",
    ("errno", "0.3.14"): "MIT OR Apache-2.0",
    ("itoa", "1.0.18"): "MIT OR Apache-2.0",
    ("libc", "0.2.183"): "MIT OR Apache-2.0",
    ("linux-raw-sys", "0.12.1"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("memchr", "2.8.0"): "Unlicense OR MIT",
    ("proc-macro2", "1.0.106"): "MIT OR Apache-2.0",
    ("quote", "1.0.45"): "MIT OR Apache-2.0",
    ("rustix", "1.1.6"): "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
    ("serde", "1.0.228"): "MIT OR Apache-2.0",
    ("serde_core", "1.0.228"): "MIT OR Apache-2.0",
    ("serde_derive", "1.0.228"): "MIT OR Apache-2.0",
    ("serde_json", "1.0.150"): "MIT OR Apache-2.0",
    ("syn", "2.0.117"): "MIT OR Apache-2.0",
    ("unicode-ident", "1.0.24"): "(MIT OR Apache-2.0) AND Unicode-3.0",
    ("windows-link", "0.2.1"): "MIT OR Apache-2.0",
    ("windows-sys", "0.61.2"): "MIT OR Apache-2.0",
    ("zmij", "1.0.21"): "MIT",
}
REGISTRY_SOURCE: Final = "registry+https://github.com/rust-lang/crates.io-index"

SYSTEM_DEPENDENCIES: Final = {
    "system-gcc": {
        "evidence": ("clients/linux-qt6-qml-spike/README.md",),
        "marker": "GCC 16.1.1",
        "name": "GCC",
        "source": "host-observation",
        "version": "16.1.1",
    },
    "system-glib-gio": {
        "evidence": ("clients/linux-gtk4-spike/README.md",),
        "marker": "GLib/GIO 2.88.2",
        "name": "GLib/GIO",
        "source": "host-observation",
        "version": "2.88.2",
    },
    "system-gnu-make": {
        "evidence": ("clients/linux-qt6-qml-spike/README.md",),
        "marker": "GNU Make 4.4.1",
        "name": "GNU Make",
        "source": "host-observation",
        "version": "4.4.1",
    },
    "system-gtk": {
        "evidence": ("clients/linux-gtk4-spike/README.md",),
        "marker": "GTK 4.22.4",
        "name": "GTK",
        "source": "host-observation",
        "version": "4.22.4",
    },
    "system-linux-kernel-exec-memfd": {
        "evidence": ("clients/linux-qt6-qml-spike/README.md",),
        "marker": "requires Linux 6.3 or newer",
        "name": "Linux MFD_EXEC/F_SEAL_EXEC runtime",
        "source": "runtime-requirement",
        "version": "6.3-or-newer",
    },
    "system-pygobject": {
        "evidence": ("clients/linux-gtk4-spike/README.md",),
        "marker": "PyGObject 3.56.3",
        "name": "PyGObject",
        "source": "host-observation",
        "version": "3.56.3",
    },
    "system-python": {
        "evidence": ("clients/linux-gtk4-spike/README.md",),
        "marker": "Python 3.14.6",
        "name": "Python",
        "source": "host-observation",
        "version": "3.14.6",
    },
    "system-qmake": {
        "evidence": ("clients/linux-qt6-qml-spike/README.md",),
        "marker": "qmake 3.1",
        "name": "qmake",
        "source": "host-observation",
        "version": "3.1",
    },
    "system-qt": {
        "evidence": (
            "clients/linux-qt6-qml-spike/README.md",
            "clients/linux-qt6-qml-spike/app/app.pro",
        ),
        "marker": "Qt 6.11.1",
        "name": "Qt Core/GUI/QML/Quick/Quick Controls 2",
        "source": "host-observation",
        "version": "6.11.1",
    },
}

ROOT_LICENSE_CANDIDATES: Final = (
    "COPYING",
    "LICENSE",
    "LICENSE.md",
    "LICENSE.txt",
    "NOTICE",
    "NOTICE.md",
)


class InventoryInputError(ValueError):
    """A bounded, content-free inventory parsing error."""


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InventoryInputError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_number(raw: str) -> object:
    raise InventoryInputError(f"JSON numbers are not allowed ({len(raw)} bytes)")


def _check_bounds(value: object) -> None:
    nodes = 0
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            raise InventoryInputError("JSON node limit exceeded")
        if depth > MAX_DEPTH:
            raise InventoryInputError("JSON nesting limit exceeded")
        if current is None or type(current) is bool:
            continue
        if type(current) is str:
            if len(current.encode("utf-8")) > MAX_STRING_BYTES:
                raise InventoryInputError("JSON string limit exceeded")
            continue
        if type(current) is list:
            if len(current) > MAX_ARRAY_ITEMS:
                raise InventoryInputError("JSON array limit exceeded")
            stack.extend((item, depth + 1) for item in current)
            continue
        if type(current) is dict:
            if len(current) > MAX_OBJECT_MEMBERS:
                raise InventoryInputError("JSON object-member limit exceeded")
            for key, item in current.items():
                if type(key) is not str:
                    raise InventoryInputError("JSON object keys must be strings")
                stack.append((key, depth + 1))
                stack.append((item, depth + 1))
            continue
        raise InventoryInputError("unsupported JSON scalar type")


def _parse(raw: bytes) -> tuple[dict[str, object] | None, list[str]]:
    if len(raw) > MAX_INPUT_BYTES:
        return None, [f"inventory exceeds {MAX_INPUT_BYTES}-byte limit"]
    try:
        source = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None, ["inventory is not valid UTF-8"]
    if source.startswith("\ufeff"):
        return None, ["inventory must not start with a UTF-8 BOM"]
    try:
        value = json.loads(
            source,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_number,
            parse_float=_reject_number,
            parse_int=_reject_number,
        )
        _check_bounds(value)
    except (json.JSONDecodeError, InventoryInputError, RecursionError) as error:
        return None, [f"invalid inventory JSON: {error}"]
    if type(value) is not dict:
        return None, ["inventory root must be an object"]
    return value, []


def _canonical_bytes(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )


def _keys(
    value: object, expected: set[str], label: str, errors: list[str]
) -> Mapping[str, object] | None:
    if type(value) is not dict:
        errors.append(f"{label} must be an object")
        return None
    mapping = value
    assert isinstance(mapping, dict)
    actual = set(mapping)
    if actual != expected:
        errors.append(
            f"{label} fields differ (missing={sorted(expected - actual)}, "
            f"extra={sorted(actual - expected)})"
        )
    return mapping


def _sequence(value: object, label: str, errors: list[str]) -> list[object] | None:
    if type(value) is not list:
        errors.append(f"{label} must be an array")
        return None
    return value


def _string(value: object, label: str, errors: list[str]) -> str | None:
    if type(value) is not str or not value:
        errors.append(f"{label} must be a nonempty string")
        return None
    return value


def _repo_path(
    root: Path,
    value: object,
    label: str,
    errors: list[str],
    *,
    kind: str,
) -> Path | None:
    raw = _string(value, label, errors)
    if raw is None:
        return None
    if "\\" in raw or "\x00" in raw:
        errors.append(f"{label} must use a safe repository-relative POSIX path")
        return None
    pure = PurePosixPath(raw)
    if pure.is_absolute() or str(pure) != raw or not pure.parts:
        errors.append(f"{label} must be a normalized repository-relative POSIX path")
        return None
    if any(part in {"", ".", ".."} for part in pure.parts):
        errors.append(f"{label} contains a forbidden path component")
        return None

    current = root
    for part in pure.parts:
        current = current / part
        try:
            metadata = os.lstat(current)
        except OSError:
            errors.append(f"{label} does not name an existing repository path")
            return None
        if stat.S_ISLNK(metadata.st_mode):
            errors.append(f"{label} must not traverse or name a symlink")
            return None
    mode = os.lstat(current).st_mode
    if kind == "file" and not stat.S_ISREG(mode):
        errors.append(f"{label} must name a regular file")
        return None
    if kind == "directory" and not stat.S_ISDIR(mode):
        errors.append(f"{label} must name a directory")
        return None
    return current


def _evidence_paths(
    root: Path,
    value: object,
    label: str,
    errors: list[str],
    *,
    expected: Sequence[str] | None = None,
) -> tuple[str, ...]:
    sequence = _sequence(value, label, errors)
    if sequence is None:
        return ()
    paths: list[str] = []
    for index, item in enumerate(sequence):
        path = _string(item, f"{label}[{index}]", errors)
        if path is not None:
            paths.append(path)
            _repo_path(root, path, f"{label}[{index}]", errors, kind="file")
    if paths != sorted(set(paths)):
        errors.append(f"{label} must be sorted and contain no duplicates")
    if expected is not None and tuple(paths) != tuple(expected):
        errors.append(f"{label} does not match the bounded evidence set")
    return tuple(paths)


def _read_toml(path: Path, label: str, errors: list[str]) -> dict[str, object] | None:
    try:
        raw = path.read_bytes()
    except OSError:
        errors.append(f"unable to read {label}")
        return None
    if len(raw) > MAX_TOML_BYTES:
        errors.append(f"{label} exceeds the TOML size limit")
        return None
    try:
        value = tomllib.loads(raw.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        errors.append(f"{label} is not bounded valid UTF-8 TOML")
        return None
    return value


def _license_block(
    value: object,
    label: str,
    errors: list[str],
    *,
    status: str,
    expression: str | None,
    source: str,
) -> None:
    block = _keys(value, {"expression", "source", "status"}, label, errors)
    if block is None:
        return
    if block.get("status") != status:
        errors.append(f"{label}.status must be {status!r}")
    if block.get("expression") != expression:
        errors.append(f"{label}.expression does not match its source evidence")
    if block.get("source") != source:
        errors.append(f"{label}.source does not match its source evidence")


def _validate_scope(value: object, errors: list[str]) -> None:
    scope = _keys(value, set(SCOPE), "scope", errors)
    if scope is None:
        return
    for key, expected in SCOPE.items():
        if scope.get(key) != expected or type(scope.get(key)) is not type(expected):
            errors.append(f"scope.{key} must be exactly {expected!r}")


def _validate_policy_gaps(root: Path, value: object, errors: list[str]) -> None:
    records = _sequence(value, "policy_gaps", errors)
    if records is None:
        return
    ids: list[str] = []
    for index, item in enumerate(records):
        label = f"policy_gaps[{index}]"
        record = _keys(item, {"evidence", "id", "status"}, label, errors)
        if record is None:
            continue
        identifier = _string(record.get("id"), f"{label}.id", errors)
        if identifier is None:
            continue
        ids.append(identifier)
        expected = POLICY_GAPS.get(identifier)
        if expected is None:
            errors.append(f"{label}.id is outside the bounded policy-gap set")
            continue
        if record.get("status") != "unresolved":
            errors.append(f"{label}.status must remain 'unresolved'")
        _evidence_paths(
            root,
            record.get("evidence"),
            f"{label}.evidence",
            errors,
            expected=expected,
        )
    if ids != sorted(set(ids)):
        errors.append("policy_gaps must be sorted by unique id")
    if set(ids) != set(POLICY_GAPS):
        errors.append("policy_gaps does not contain the complete unresolved set")


def _manifest_package(
    root: Path, manifest_path: str, errors: list[str]
) -> tuple[dict[str, object], dict[str, object]] | None:
    path = _repo_path(root, manifest_path, manifest_path, errors, kind="file")
    if path is None:
        return None
    manifest = _read_toml(path, manifest_path, errors)
    if manifest is None:
        return None
    package = manifest.get("package")
    if type(package) is not dict:
        errors.append(f"{manifest_path} must contain [package]")
        return None
    return manifest, package


def _resolved_package_version(
    package: Mapping[str, object], workspace_version: object
) -> object:
    value = package.get("version")
    if type(value) is dict and value == {"workspace": True}:
        return workspace_version
    return value


def _validate_workspace_packages(
    root: Path, value: object, errors: list[str]
) -> dict[str, tuple[str, str | None]]:
    root_manifest = _read_toml(root / "Cargo.toml", "Cargo.toml", errors)
    if root_manifest is None:
        return {}
    workspace = root_manifest.get("workspace")
    if type(workspace) is not dict:
        errors.append("Cargo.toml must contain [workspace]")
        return {}
    members = workspace.get("members")
    if type(members) is not list or not members or any(type(item) is not str for item in members):
        errors.append("Cargo.toml workspace.members must be a nonempty string array")
        return {}
    if members != sorted(set(members)):
        errors.append("Cargo.toml workspace.members must remain sorted and unique")
    workspace_package = workspace.get("package")
    workspace_version = (
        workspace_package.get("version")
        if type(workspace_package) is dict
        else None
    )

    expected_by_name: dict[str, tuple[str, str, str | None]] = {}
    for member in members:
        assert isinstance(member, str)
        manifest_path = f"{member}/Cargo.toml"
        parsed = _manifest_package(root, manifest_path, errors)
        if parsed is None:
            continue
        _manifest, package = parsed
        name = package.get("name")
        version = _resolved_package_version(package, workspace_version)
        license_expression = package.get("license")
        if type(name) is not str or not name:
            errors.append(f"{manifest_path} package.name must be a nonempty string")
            continue
        if type(version) is not str or not version:
            errors.append(f"{manifest_path} package.version must resolve to a string")
            continue
        if license_expression is not None and (
            type(license_expression) is not str or not license_expression
        ):
            errors.append(f"{manifest_path} package.license must be absent or nonempty")
            continue
        if package.get("publish") is not False:
            errors.append(f"{manifest_path} package.publish must remain false")
        if name in expected_by_name:
            errors.append(f"duplicate workspace package name {name!r}")
        expected_by_name[name] = (manifest_path, version, license_expression)

    records = _sequence(value, "workspace_packages", errors)
    if records is None:
        return {}
    seen: list[str] = []
    result: dict[str, tuple[str, str | None]] = {}
    for index, item in enumerate(records):
        label = f"workspace_packages[{index}]"
        record = _keys(
            item,
            {"license", "manifest", "name", "publish", "version"},
            label,
            errors,
        )
        if record is None:
            continue
        name = _string(record.get("name"), f"{label}.name", errors)
        if name is None:
            continue
        seen.append(name)
        expected = expected_by_name.get(name)
        if expected is None:
            errors.append(f"{label}.name is not a current workspace package")
            continue
        manifest_path, version, expression = expected
        if record.get("manifest") != manifest_path:
            errors.append(f"{label}.manifest does not match Cargo.toml")
        if record.get("version") != version:
            errors.append(f"{label}.version does not match its manifest")
        if record.get("publish") is not False:
            errors.append(f"{label}.publish must remain false")
        if expression is None:
            _license_block(
                record.get("license"),
                f"{label}.license",
                errors,
                status="unknown_in_repository",
                expression=None,
                source=manifest_path,
            )
        else:
            _license_block(
                record.get("license"),
                f"{label}.license",
                errors,
                status="declared_in_manifest",
                expression=expression,
                source=manifest_path,
            )
        result[name] = (manifest_path, expression)

    if seen != sorted(set(seen)):
        errors.append("workspace_packages must be sorted by unique name")
    if set(seen) != set(expected_by_name):
        errors.append("workspace_packages does not exactly match Cargo.toml members")
    return result


def _validate_artifacts(
    root: Path,
    value: object,
    workspace: Mapping[str, tuple[str, str | None]],
    errors: list[str],
) -> None:
    records = _sequence(value, "artifacts", errors)
    if records is None:
        return
    ids: list[str] = []
    for index, item in enumerate(records):
        label = f"artifacts[{index}]"
        record = _keys(
            item,
            {
                "distribution_authorized",
                "evidence",
                "id",
                "installable",
                "kind",
                "license",
                "path",
                "path_kind",
                "public_release",
                "signed",
            },
            label,
            errors,
        )
        if record is None:
            continue
        identifier = _string(record.get("id"), f"{label}.id", errors)
        if identifier is None:
            continue
        ids.append(identifier)
        expected = ARTIFACTS.get(identifier)
        if expected is None:
            errors.append(f"{label}.id is outside the bounded Linux artifact set")
            continue
        for field in ("distribution_authorized", "installable", "public_release", "signed"):
            if record.get(field) is not False:
                errors.append(f"{label}.{field} must remain false")
        for field in ("kind", "path", "path_kind"):
            if record.get(field) != expected[field]:
                errors.append(f"{label}.{field} does not match the bounded artifact")
        _repo_path(
            root,
            record.get("path"),
            f"{label}.path",
            errors,
            kind=str(expected["path_kind"]),
        )
        _evidence_paths(
            root,
            record.get("evidence"),
            f"{label}.evidence",
            errors,
            expected=expected["evidence"],
        )
        manifest_path = expected["license_manifest"]
        if manifest_path is None:
            _license_block(
                record.get("license"),
                f"{label}.license",
                errors,
                status="unknown_in_repository",
                expression=None,
                source="LICENSE_POLICY.md",
            )
        else:
            package_match = next(
                (entry for entry in workspace.values() if entry[0] == manifest_path),
                None,
            )
            if package_match is None:
                errors.append(f"{label}.license manifest is absent from workspace inventory")
            else:
                expression = package_match[1]
                if expression is None:
                    errors.append(f"{label}.license manifest has no declared expression")
                else:
                    _license_block(
                        record.get("license"),
                        f"{label}.license",
                        errors,
                        status="declared_in_manifest",
                        expression=expression,
                        source=manifest_path,
                    )
    if ids != sorted(set(ids)):
        errors.append("artifacts must be sorted by unique id")
    if set(ids) != set(ARTIFACTS):
        errors.append("artifacts does not contain the complete bounded Linux set")


def _lock_dependency_identity(raw: object) -> tuple[str, str | None] | None:
    if type(raw) is not str or not raw:
        return None
    parts = raw.split(" ")
    if len(parts) == 1:
        return (parts[0], None)
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", parts[1]):
        return None
    return (parts[0], parts[1])


def _host_registry_closure(
    root: Path, errors: list[str]
) -> dict[str, tuple[str, str, str]]:
    lock = _read_toml(root / "Cargo.lock", "Cargo.lock", errors)
    if lock is None:
        return {}
    packages = lock.get("package")
    if type(packages) is not list:
        errors.append("Cargo.lock must contain [[package]] records")
        return {}
    by_name: dict[str, list[Mapping[str, object]]] = {}
    for package in packages:
        if type(package) is not dict or type(package.get("name")) is not str:
            errors.append("Cargo.lock contains a malformed package record")
            continue
        by_name.setdefault(str(package["name"]), []).append(package)
    host = by_name.get("wobbegong-client-core-stdio-host", [])
    if len(host) != 1:
        errors.append("Cargo.lock must contain exactly one client core host package")
        return {}

    pending: list[tuple[str, str | None]] = [
        ("wobbegong-client-core-stdio-host", None)
    ]
    visited: set[tuple[str, str]] = set()
    registry: dict[str, tuple[str, str, str]] = {}
    while pending:
        name, requested_version = pending.pop()
        candidates = by_name.get(name, [])
        if requested_version is not None:
            candidates = [
                candidate
                for candidate in candidates
                if candidate.get("version") == requested_version
            ]
        if len(candidates) != 1:
            requested = (
                name if requested_version is None else f"{name} {requested_version}"
            )
            errors.append(
                f"Cargo.lock dependency {requested!r} is absent or ambiguous"
            )
            continue
        package = candidates[0]
        package_version = package.get("version")
        if type(package_version) is not str or not package_version:
            errors.append(f"Cargo.lock package {name!r} has no version")
            continue
        identity = (name, package_version)
        if identity in visited:
            continue
        visited.add(identity)
        source = package.get("source")
        if source is not None:
            version = package_version
            checksum = package.get("checksum")
            if not all(type(item) is str and item for item in (version, source, checksum)):
                errors.append(f"Cargo.lock registry package {name!r} is incomplete")
            else:
                if name in registry and registry[name][0] != version:
                    errors.append(
                        f"client host closure contains multiple versions of {name!r}"
                    )
                registry[name] = (str(version), str(source), str(checksum))
        dependencies = package.get("dependencies", [])
        if type(dependencies) is not list:
            errors.append(f"Cargo.lock package {name!r} dependencies must be an array")
            continue
        for dependency in dependencies:
            dependency_identity = _lock_dependency_identity(dependency)
            if dependency_identity is None:
                errors.append(f"Cargo.lock package {name!r} has malformed dependency identity")
            else:
                pending.append(dependency_identity)

    visited_names = {name for name, _version in visited}
    if "wobbegong-client-core-api" not in visited_names:
        errors.append("client host Cargo.lock closure must include client-core-api")
    unexpected_internal = sorted(
        name
        for name in visited_names
        if name.startswith("wobbegong-")
        and name not in {"wobbegong-client-core-api", "wobbegong-client-core-stdio-host"}
    )
    if unexpected_internal:
        errors.append(f"client host closure contains unexpected internal packages: {unexpected_internal}")
    return registry


def _validate_dependencies(root: Path, value: object, errors: list[str]) -> None:
    closure = _host_registry_closure(root, errors)
    records = _sequence(value, "dependencies", errors)
    if records is None:
        return
    ids: list[str] = []
    seen_cargo: set[str] = set()
    for index, item in enumerate(records):
        label = f"dependencies[{index}]"
        record = _keys(
            item,
            {"checksum", "evidence", "id", "license", "name", "source", "version"},
            label,
            errors,
        )
        if record is None:
            continue
        identifier = _string(record.get("id"), f"{label}.id", errors)
        if identifier is None:
            continue
        ids.append(identifier)
        if identifier.startswith("cargo-"):
            name = _string(record.get("name"), f"{label}.name", errors)
            if name is None:
                continue
            expected_id = "cargo-" + name.replace("_", "-")
            if identifier != expected_id:
                errors.append(f"{label}.id does not match its Cargo package name")
            seen_cargo.add(name)
            locked = closure.get(name)
            if locked is None:
                errors.append(f"{label} is not in the client host Cargo.lock closure")
                continue
            version, source, checksum = locked
            if record.get("version") != version:
                errors.append(f"{label}.version does not match Cargo.lock")
            if record.get("source") != source or source != REGISTRY_SOURCE:
                errors.append(f"{label}.source does not match the allowed Cargo.lock source")
            if record.get("checksum") != checksum:
                errors.append(f"{label}.checksum does not match Cargo.lock")
            _evidence_paths(
                root,
                record.get("evidence"),
                f"{label}.evidence",
                errors,
                expected=("Cargo.lock",),
            )
            expression = EXTERNAL_LICENSE_OBSERVATIONS.get((name, version))
            if expression is None:
                errors.append(
                    f"{label} lacks a refreshed external manifest license observation"
                )
            else:
                _license_block(
                    record.get("license"),
                    f"{label}.license",
                    errors,
                    status="declared_in_external_metadata",
                    expression=expression,
                    source=f"external-package-manifest-observation:{name}@{version}",
                )
        else:
            expected = SYSTEM_DEPENDENCIES.get(identifier)
            if expected is None:
                errors.append(f"{label}.id is outside the bounded dependency set")
                continue
            for field in ("name", "source", "version"):
                if record.get(field) != expected[field]:
                    errors.append(f"{label}.{field} does not match its observation")
            if record.get("checksum") is not None:
                errors.append(f"{label}.checksum must be null for a system observation")
            paths = _evidence_paths(
                root,
                record.get("evidence"),
                f"{label}.evidence",
                errors,
                expected=expected["evidence"],
            )
            marker = str(expected["marker"])
            if paths:
                if not any(marker in (root / path).read_text(encoding="utf-8") for path in paths):
                    errors.append(f"{label}.version marker is absent from its evidence")
            _license_block(
                record.get("license"),
                f"{label}.license",
                errors,
                status="unknown_in_repository",
                expression=None,
                source="LICENSE_POLICY.md",
            )
    if ids != sorted(set(ids)):
        errors.append("dependencies must be sorted by unique id")
    if seen_cargo != set(closure):
        errors.append("Cargo dependency records do not exactly match the host lock closure")
    expected_ids = {
        "cargo-" + name.replace("_", "-") for name in closure
    } | set(SYSTEM_DEPENDENCIES)
    if set(ids) != expected_ids:
        errors.append("dependencies does not contain the complete bounded dependency set")


def _validate_staging_source(root: Path, errors: list[str]) -> None:
    try:
        source = (root / "packaging/linux-spike-staging/stage.py").read_text(
            encoding="utf-8"
        )
    except OSError:
        errors.append("unable to read staging policy source")
        return
    markers = (
        '"crypto_economic_moratorium": "active"',
        '"distribution_authorized": False',
        '"distro_package": False',
        '"installable_client": False',
        '"license_policy": "unresolved"',
        '"public_release": False',
        '"signed": False',
        '"workload_safety_moratorium": "active"',
    )
    for marker in markers:
        if marker not in source:
            errors.append("staging policy source no longer proves a required fail-closed marker")


def validate_inventory_bytes(
    raw: bytes, *, root: Path = ROOT, require_canonical: bool = True
) -> list[str]:
    """Return all structural/evidence errors for one bounded inventory."""

    value, errors = _parse(raw)
    if value is None:
        return errors
    if require_canonical and raw != _canonical_bytes(value):
        errors.append("inventory must use canonical sorted two-space JSON with one final newline")
    top = _keys(value, TOP_LEVEL_KEYS, "inventory", errors)
    if top is None:
        return errors
    if top.get("schema") != SCHEMA:
        errors.append(f"schema must be exactly {SCHEMA!r}")
    _validate_scope(top.get("scope"), errors)

    limitations = _sequence(top.get("limitations"), "limitations", errors)
    if limitations is not None and tuple(limitations) != LIMITATIONS:
        errors.append("limitations must retain the exact conclusion-neutral nonclaim set")

    _validate_policy_gaps(root, top.get("policy_gaps"), errors)
    workspace = _validate_workspace_packages(root, top.get("workspace_packages"), errors)
    _validate_artifacts(root, top.get("artifacts"), workspace, errors)
    _validate_dependencies(root, top.get("dependencies"), errors)
    _validate_staging_source(root, errors)

    for candidate in ROOT_LICENSE_CANDIDATES:
        if os.path.lexists(root / candidate):
            errors.append(
                f"root license/notice candidate {candidate!r} exists; refresh the unresolved inventory"
            )
    return errors


def validate_inventory(source: str | bytes, *, root: Path = ROOT) -> list[str]:
    """Test-friendly wrapper that still enforces canonical bytes."""

    raw = source.encode("utf-8") if isinstance(source, str) else source
    return validate_inventory_bytes(raw, root=root)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="validate the Linux desktop license/source-evidence inventory"
    )
    parser.add_argument(
        "inventory",
        nargs="?",
        type=Path,
        default=CANONICAL_INVENTORY,
        help="inventory path (default: canonical repository inventory)",
    )
    args = parser.parse_args(argv)
    try:
        raw = args.inventory.read_bytes()
    except OSError as error:
        print(f"license inventory validation failed: unable to read input: {error}", file=sys.stderr)
        return 1
    errors = validate_inventory_bytes(raw)
    if errors:
        for error in errors:
            print(f"license inventory validation failed: {error}", file=sys.stderr)
        return 1
    print("Linux desktop license/source-evidence inventory: valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
