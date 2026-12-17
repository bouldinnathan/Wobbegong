#!/usr/bin/python3 -I
"""Build and verify an ephemeral INTERNAL-ONLY Linux spike DESTDIR fixture.

This module deliberately emits no distro package, archive, license metadata,
signature, update metadata, AppStream record, or platform-support evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Final


MANIFEST_NAME: Final = "INTERNAL-ONLY.manifest.json"
MANIFEST_SCHEMA: Final = "org.wobbegong.internal-linux-stage-manifest/v1"
DESKTOP_NAME: Final = "org.wobbegong.WobbegongLinuxSpike.desktop"
CORE_HOST_NAME: Final = "wobbegong-client-core-host"
LAUNCHER_NAME: Final = "wobbegong-linux-spike"
PACKAGE_NAME: Final = "wobbegong_linux_spike"
MAX_HOST_BYTES: Final = 128 * 1024 * 1024
MAX_SOURCE_BYTES: Final = 2 * 1024 * 1024
MAX_MANIFEST_BYTES: Final = 2 * 1024 * 1024
COPY_CHUNK_BYTES: Final = 128 * 1024

PYTHON_MODULES: Final = (
    "__init__.py",
    "__main__.py",
    "application.py",
    "controller.py",
    "controller_v3.py",
    "core_session.py",
    "core_session_v3.py",
    "fake_session.py",
    "fake_session_v3.py",
    "model.py",
    "model_v3.py",
)

POLICY: Final[dict[str, object]] = {
    "accessibility_or_device_evidence": False,
    "appstream_metadata_present": False,
    "artifact_scope": "ephemeral-internal-only-fhs-destdir-test-fixture",
    "crypto_economic_moratorium": "active",
    "distribution_authorized": False,
    "experimental_linux_spike": True,
    "distro_package": False,
    "framework_selected": False,
    "installable_client": False,
    "later_platform_artifact": False,
    "license_policy": "unresolved",
    "linux_desktop_supported": False,
    "local_only": True,
    "native_product_integration": False,
    "network_io_available": False,
    "package_manager_lifecycle_evidence": False,
    "platform_supported": False,
    "product_client": False,
    "public_release": False,
    "real_identity_content_jobs_or_value": False,
    "reproducible_build_evidence": False,
    "signed": False,
    "stable_projection": False,
    "workload_safety_moratorium": "active",
}

_SCRIPT_PATH: Final = Path(__file__).resolve(strict=True)
STAGING_SOURCE_DIR: Final = _SCRIPT_PATH.parent
WORKSPACE_ROOT: Final = STAGING_SOURCE_DIR.parent.parent
CLIENT_SOURCE_DIR: Final = WORKSPACE_ROOT / "clients" / "linux-gtk4-spike"
PYTHON_SOURCE_DIR: Final = CLIENT_SOURCE_DIR / PACKAGE_NAME

_DIRECTORY_PATHS: Final = (
    ".",
    "usr",
    "usr/bin",
    "usr/lib",
    "usr/lib/wobbegong",
    f"usr/lib/wobbegong/{PACKAGE_NAME}",
    "usr/share",
    "usr/share/applications",
)


class StagingError(RuntimeError):
    """A bounded, content-free staging or verification failure."""


@dataclass(frozen=True, slots=True)
class SourceFile:
    """One explicitly allowlisted source-to-stage projection."""

    source: Path
    destination: str
    mode: int
    maximum_bytes: int
    require_elf: bool = False


def _mode_text(mode: int) -> str:
    return f"{stat.S_IMODE(mode):04o}"


def _is_within(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return path != parent


def _allowed_destination_roots() -> tuple[Path, Path]:
    return (Path("/tmp").resolve(strict=True), (WORKSPACE_ROOT / "target").resolve())


def _validate_destination(path_value: str | os.PathLike[str], *, must_exist: bool) -> Path:
    raw = os.fspath(path_value)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise StagingError("the destination must be a nonempty absolute path")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise StagingError("the destination must be an absolute path")

    resolved = candidate.resolve(strict=False)
    if candidate != resolved:
        raise StagingError(
            "the destination must be canonical and contain no symlink or '..' component"
        )
    if not any(_is_within(resolved, root) for root in _allowed_destination_roots()):
        raise StagingError("the destination must be below /tmp or the workspace target directory")

    exists_or_link = os.path.lexists(resolved)
    if must_exist:
        if not exists_or_link:
            raise StagingError("the staging destination does not exist")
        metadata = os.lstat(resolved)
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise StagingError("the staging destination must be a real directory")
    elif exists_or_link:
        raise StagingError("the staging destination must not already exist")
    else:
        parent = resolved.parent
        try:
            parent_metadata = os.lstat(parent)
        except FileNotFoundError as error:
            raise StagingError("the destination's immediate parent must already exist") from error
        if not stat.S_ISDIR(parent_metadata.st_mode) or stat.S_ISLNK(parent_metadata.st_mode):
            raise StagingError("the destination's immediate parent must be a real directory")
    return resolved


def _validate_core_host(path_value: str | os.PathLike[str]) -> Path:
    raw = os.fspath(path_value)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise StagingError("the core-host input must be a nonempty absolute path")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise StagingError("the core-host input must be an absolute path")
    try:
        resolved = candidate.resolve(strict=True)
        metadata = os.lstat(candidate)
    except (FileNotFoundError, OSError) as error:
        raise StagingError("the core-host input is unavailable") from error
    if candidate != resolved or stat.S_ISLNK(metadata.st_mode):
        raise StagingError("the core-host input must be a canonical non-symlink path")
    if not stat.S_ISREG(metadata.st_mode):
        raise StagingError("the core-host input must be a regular file")
    if not metadata.st_mode & 0o111:
        raise StagingError("the core-host input must be executable")
    if metadata.st_size < 64 or metadata.st_size > MAX_HOST_BYTES:
        raise StagingError("the core-host input has an invalid size")

    descriptor = _open_source(resolved, MAX_HOST_BYTES)
    try:
        header = os.read(descriptor, 20)
    finally:
        os.close(descriptor)
    byte_order = "little" if len(header) >= 6 and header[5] == 1 else "big"
    object_type = int.from_bytes(header[16:18], byte_order) if len(header) >= 20 else 0
    machine = int.from_bytes(header[18:20], byte_order) if len(header) >= 20 else 0
    if (
        len(header) < 20
        or header[:4] != b"\x7fELF"
        or header[4] not in (1, 2)
        or header[5] not in (1, 2)
        or header[6] != 1
        or object_type not in (2, 3)
        or machine == 0
    ):
        raise StagingError("the core-host input is not a supported ELF executable")
    return resolved


def _source_files(core_host: Path) -> tuple[SourceFile, ...]:
    files = [
        SourceFile(
            CLIENT_SOURCE_DIR / LAUNCHER_NAME,
            f"usr/lib/wobbegong/{LAUNCHER_NAME}",
            0o755,
            MAX_SOURCE_BYTES,
        ),
        SourceFile(
            core_host,
            f"usr/lib/wobbegong/{CORE_HOST_NAME}",
            0o755,
            MAX_HOST_BYTES,
            require_elf=True,
        ),
        SourceFile(
            STAGING_SOURCE_DIR / DESKTOP_NAME,
            f"usr/share/applications/{DESKTOP_NAME}",
            0o644,
            MAX_SOURCE_BYTES,
        ),
    ]
    files.extend(
        SourceFile(
            PYTHON_SOURCE_DIR / module,
            f"usr/lib/wobbegong/{PACKAGE_NAME}/{module}",
            0o644,
            MAX_SOURCE_BYTES,
        )
        for module in PYTHON_MODULES
    )
    return tuple(files)


def _open_source(source: Path, maximum_bytes: int) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as error:
        raise StagingError("an allowlisted source file is unavailable") from error
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise StagingError("an allowlisted source is not a regular file")
        if metadata.st_size < 1 or metadata.st_size > maximum_bytes:
            raise StagingError("an allowlisted source has an invalid size")
    except Exception:
        os.close(descriptor)
        raise
    return descriptor


def _digest_source(source: Path, maximum_bytes: int) -> tuple[int, str]:
    descriptor = _open_source(source, maximum_bytes)
    digest = hashlib.sha256()
    total = 0
    try:
        before = os.fstat(descriptor)
        while True:
            chunk = os.read(descriptor, COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > maximum_bytes:
                raise StagingError("an allowlisted source exceeded its size bound")
            digest.update(chunk)
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    if (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
    ) or total != before.st_size:
        raise StagingError("an allowlisted source changed while it was read")
    return total, digest.hexdigest()


def _copy_source(specification: SourceFile, destination_root: Path) -> dict[str, object]:
    source_descriptor = _open_source(specification.source, specification.maximum_bytes)
    destination = destination_root / PurePosixPath(specification.destination)
    destination_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        destination_descriptor = os.open(destination, destination_flags, specification.mode)
    except OSError as error:
        os.close(source_descriptor)
        raise StagingError("an allowlisted destination could not be created") from error

    digest = hashlib.sha256()
    total = 0
    try:
        before = os.fstat(source_descriptor)
        while True:
            chunk = os.read(source_descriptor, COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > specification.maximum_bytes:
                raise StagingError("an allowlisted source exceeded its size bound")
            digest.update(chunk)
            view = memoryview(chunk)
            while view:
                written = os.write(destination_descriptor, view)
                if written <= 0:
                    raise StagingError("an allowlisted destination write failed")
                view = view[written:]
        after = os.fstat(source_descriptor)
        if (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ) or total != before.st_size:
            raise StagingError("an allowlisted source changed while it was copied")
        os.fchmod(destination_descriptor, specification.mode)
        os.fsync(destination_descriptor)
    finally:
        os.close(source_descriptor)
        os.close(destination_descriptor)

    return {
        "mode": _mode_text(specification.mode),
        "path": specification.destination,
        "sha256": digest.hexdigest(),
        "size": total,
        "type": "file",
    }


def _directory_entry(path: str) -> dict[str, object]:
    return {"mode": "0755", "path": path, "type": "directory"}


def _symlink_entry() -> dict[str, object]:
    return {
        "mode": "0777",
        "path": f"usr/bin/{LAUNCHER_NAME}",
        "target": f"../lib/wobbegong/{LAUNCHER_NAME}",
        "type": "symlink",
    }


def _canonical_manifest(entries: Sequence[Mapping[str, object]]) -> bytes:
    document = {
        "entries": list(sorted(entries, key=lambda entry: str(entry["path"]))),
        "policy": POLICY,
        "schema": MANIFEST_SCHEMA,
    }
    return (
        json.dumps(document, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode("utf-8")


def _write_manifest(destination_root: Path, entries: Sequence[Mapping[str, object]]) -> None:
    payload = _canonical_manifest(entries)
    if len(payload) > MAX_MANIFEST_BYTES:
        raise StagingError("the canonical manifest exceeded its size bound")
    path = destination_root / MANIFEST_NAME
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as error:
        raise StagingError("the canonical manifest could not be created") from error
    try:
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise StagingError("the canonical manifest write failed")
            view = view[written:]
        os.fchmod(descriptor, 0o644)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _expected_entries(core_host: Path) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = [_directory_entry(path) for path in _DIRECTORY_PATHS]
    for specification in _source_files(core_host):
        size, digest = _digest_source(specification.source, specification.maximum_bytes)
        entries.append(
            {
                "mode": _mode_text(specification.mode),
                "path": specification.destination,
                "sha256": digest,
                "size": size,
                "type": "file",
            }
        )
    entries.append(_symlink_entry())
    return sorted(entries, key=lambda entry: str(entry["path"]))


def _scan_tree(root: Path) -> dict[str, os.stat_result]:
    discovered: dict[str, os.stat_result] = {".": os.lstat(root)}

    def visit(directory: Path, relative: PurePosixPath) -> None:
        try:
            children = sorted(os.scandir(directory), key=lambda child: child.name)
        except OSError as error:
            raise StagingError("the staging tree could not be enumerated") from error
        for child in children:
            child_relative = relative / child.name
            key = child_relative.as_posix()
            try:
                metadata = child.stat(follow_symlinks=False)
            except OSError as error:
                raise StagingError("a staged entry could not be inspected") from error
            discovered[key] = metadata
            if stat.S_ISDIR(metadata.st_mode):
                visit(Path(child.path), child_relative)

    visit(root, PurePosixPath())
    return discovered


def _load_manifest(path: Path) -> bytes:
    try:
        metadata = os.lstat(path)
    except OSError as error:
        raise StagingError("the canonical manifest is unavailable") from error
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise StagingError("the canonical manifest must be one regular file")
    if stat.S_IMODE(metadata.st_mode) != 0o644:
        raise StagingError("the canonical manifest has the wrong mode")
    if metadata.st_size < 1 or metadata.st_size > MAX_MANIFEST_BYTES:
        raise StagingError("the canonical manifest has an invalid size")
    descriptor = _open_source(path, MAX_MANIFEST_BYTES)
    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise StagingError("the canonical manifest exceeded its size bound")
            chunks.append(chunk)
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise StagingError("the canonical manifest contains a duplicate key")
        result[key] = value
    return result


def _verify_entry(root: Path, entry: Mapping[str, object], metadata: os.stat_result) -> None:
    expected_mode = int(str(entry["mode"]), 8)
    if stat.S_IMODE(metadata.st_mode) != expected_mode:
        raise StagingError("a staged entry has the wrong mode")

    entry_type = entry["type"]
    path = root if entry["path"] == "." else root / PurePosixPath(str(entry["path"]))
    if entry_type == "directory":
        if not stat.S_ISDIR(metadata.st_mode):
            raise StagingError("a staged directory has the wrong type")
        return
    if entry_type == "symlink":
        if not stat.S_ISLNK(metadata.st_mode):
            raise StagingError("the staged launcher link has the wrong type")
        try:
            target = os.readlink(path)
        except OSError as error:
            raise StagingError("the staged launcher link could not be read") from error
        if target != entry["target"] or os.path.isabs(target):
            raise StagingError("the staged launcher link has the wrong target")
        resolved_target = (path.parent / target).resolve(strict=False)
        if not _is_within(resolved_target, root):
            raise StagingError("the staged launcher link escapes the destination")
        return
    if entry_type != "file" or not stat.S_ISREG(metadata.st_mode):
        raise StagingError("a staged file has the wrong type")
    if metadata.st_nlink != 1:
        raise StagingError("a staged file must not be hard-linked")
    if metadata.st_size != entry["size"]:
        raise StagingError("a staged file has the wrong size")
    size, digest = _digest_source(path, max(MAX_HOST_BYTES, MAX_SOURCE_BYTES))
    if size != entry["size"] or digest != entry["sha256"]:
        raise StagingError("a staged file has the wrong digest")


def verify_stage(
    destination: str | os.PathLike[str], core_host_input: str | os.PathLike[str]
) -> dict[str, object]:
    """Verify exact layout, current-source equivalence, policy, modes, and hashes."""

    root = _validate_destination(destination, must_exist=True)
    core_host = _validate_core_host(core_host_input)
    expected_entries = _expected_entries(core_host)
    expected_manifest = _canonical_manifest(expected_entries)
    manifest_payload = _load_manifest(root / MANIFEST_NAME)
    try:
        parsed = json.loads(
            manifest_payload.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise StagingError("the canonical manifest is not strict UTF-8 JSON") from error
    if not isinstance(parsed, dict) or set(parsed) != {"entries", "policy", "schema"}:
        raise StagingError("the canonical manifest has the wrong top-level shape")
    if manifest_payload != expected_manifest:
        raise StagingError(
            "the canonical manifest does not match the exact internal policy and sources"
        )

    discovered = _scan_tree(root)
    expected_paths = {str(entry["path"]) for entry in expected_entries}
    expected_paths.add(MANIFEST_NAME)
    if set(discovered) != expected_paths:
        raise StagingError("the staging tree contains a missing or unexpected entry")
    for entry in expected_entries:
        _verify_entry(root, entry, discovered[str(entry["path"])])

    return parsed


def stage(
    destination: str | os.PathLike[str], core_host_input: str | os.PathLike[str]
) -> dict[str, object]:
    """Create one fresh exact staging tree and verify it before returning."""

    root = _validate_destination(destination, must_exist=False)
    core_host = _validate_core_host(core_host_input)
    specifications = _source_files(core_host)

    # Validate every input before creating the caller-provided destination.
    for specification in specifications:
        if specification.require_elf:
            _validate_core_host(specification.source)
        else:
            descriptor = _open_source(specification.source, specification.maximum_bytes)
            os.close(descriptor)

    try:
        os.mkdir(root, 0o755)
        os.chmod(root, 0o755)
        for relative in _DIRECTORY_PATHS[1:]:
            directory = root / PurePosixPath(relative)
            os.mkdir(directory, 0o755)
            os.chmod(directory, 0o755)
    except OSError as error:
        raise StagingError("the fresh staging directory layout could not be created") from error

    entries: list[dict[str, object]] = [_directory_entry(path) for path in _DIRECTORY_PATHS]
    for specification in specifications:
        entries.append(_copy_source(specification, root))

    link_entry = _symlink_entry()
    link_path = root / PurePosixPath(str(link_entry["path"]))
    try:
        os.symlink(str(link_entry["target"]), link_path)
    except OSError as error:
        raise StagingError("the relative launcher link could not be created") from error
    entries.append(link_entry)
    _write_manifest(root, entries)
    return verify_stage(root, core_host)


def _success_payload(command: str, destination: Path) -> str:
    return json.dumps(
        {
            "command": command,
            "crypto_economic_moratorium": "active",
            "destdir": str(destination),
            "distribution_authorized": False,
            "framework_selected": False,
            "installable_client": False,
            "internal_only": True,
            "platform_supported": False,
            "public_release": False,
            "signed": False,
            "workload_safety_moratorium": "active",
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    )


def main(arguments: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create or verify an ephemeral INTERNAL-ONLY Linux spike DESTDIR."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("stage", "verify"):
        command = subparsers.add_parser(name)
        command.add_argument("--destdir", required=True)
        command.add_argument("--core-host", required=True)
    parsed = parser.parse_args(arguments)
    try:
        if parsed.command == "stage":
            stage(parsed.destdir, parsed.core_host)
        else:
            verify_stage(parsed.destdir, parsed.core_host)
        destination = _validate_destination(parsed.destdir, must_exist=True)
    except StagingError as error:
        parser.exit(2, f"staging refused: {error}\n")
    print(_success_payload(parsed.command, destination))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
