#!/usr/bin/python3 -I
"""Build private, unsigned Wobbegong Local Linux installer fixtures.

The builder copies an exact bounded allowlist. It never invokes sudo, installs a
package, accesses the network, configures updates, or writes outside /tmp and
the ignored workspace target directory.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final


PACKAGE_NAME: Final = "wobbegong-local-prototype"
VERSION: Final = "0.1.0"
RELEASE: Final = "1"
FULL_VERSION: Final = f"{VERSION}-{RELEASE}"
MAX_SOURCE_BYTES: Final = 2 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES: Final = 16 * 1024 * 1024
MAX_ARTIFACT_BYTES: Final = 64 * 1024 * 1024
COPY_CHUNK_BYTES: Final = 128 * 1024

_SCRIPT = Path(__file__).resolve(strict=True)
PACKAGE_SOURCE_DIR: Final = _SCRIPT.parent
WORKSPACE_ROOT: Final = PACKAGE_SOURCE_DIR.parent.parent
CLIENT_SOURCE_DIR: Final = WORKSPACE_ROOT / "clients" / "wobbegong-local"
DEFAULT_OUTPUT_BASE: Final = WORKSPACE_ROOT / "target" / PACKAGE_NAME

PYTHON_MODULES: Final = (
    "__init__.py",
    "__main__.py",
    "demo.py",
    "headless.py",
    "models.py",
    "server.py",
    "store.py",
    "supervisor.py",
    "updater.py",
)
WEB_ASSETS: Final = (
    "app.js",
    "demo-state.js",
    "index.html",
    "session.js",
    "styles.css",
)


class PackagingError(RuntimeError):
    """A bounded packaging input, output, or native-builder failure."""


@dataclass(frozen=True, slots=True)
class PayloadFile:
    data: bytes
    mode: int
    origin: str


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return path != parent


def _ensure_default_output_base() -> None:
    current = WORKSPACE_ROOT
    for component in ("target", PACKAGE_NAME):
        current = current / component
        try:
            metadata = os.lstat(current)
        except FileNotFoundError:
            os.mkdir(current, 0o755)
            metadata = os.lstat(current)
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise PackagingError("the default output parent must be a real directory")


def _validate_output(path_value: str | os.PathLike[str]) -> Path:
    raw = os.fspath(path_value)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise PackagingError("the output directory must be a nonempty absolute path")
    candidate = Path(raw)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise PackagingError("the output directory must be canonical and absolute")
    resolved = candidate.resolve(strict=False)
    if candidate != resolved:
        raise PackagingError("the output directory may not contain symlinks or aliases")
    target_candidate = WORKSPACE_ROOT / "target"
    try:
        target_metadata = os.lstat(target_candidate)
    except FileNotFoundError:
        target_root = WORKSPACE_ROOT.resolve(strict=True) / "target"
    else:
        if not stat.S_ISDIR(target_metadata.st_mode) or stat.S_ISLNK(target_metadata.st_mode):
            raise PackagingError("the workspace target path must be a real directory")
        target_root = target_candidate.resolve(strict=True)
    temporary_root = Path("/tmp").resolve(strict=True)
    if not (_inside(resolved, target_root) or _inside(resolved, temporary_root)):
        raise PackagingError("the output directory must be below target/ or /tmp")
    if os.path.lexists(resolved):
        raise PackagingError("the output directory already exists")
    try:
        parent_metadata = os.lstat(resolved.parent)
    except FileNotFoundError as error:
        raise PackagingError("the output directory's immediate parent must exist") from error
    if not stat.S_ISDIR(parent_metadata.st_mode) or stat.S_ISLNK(parent_metadata.st_mode):
        raise PackagingError("the output parent must be a real directory")
    os.mkdir(resolved, 0o755)
    return resolved


def _read_source(relative: str) -> bytes:
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        raise PackagingError("an internal source path is invalid")
    source = WORKSPACE_ROOT.joinpath(*pure.parts)
    try:
        resolved = source.resolve(strict=True)
        metadata = os.lstat(source)
    except OSError as error:
        raise PackagingError(f"allowlisted source is unavailable: {relative}") from error
    if (
        resolved != source
        or stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
    ):
        raise PackagingError(f"allowlisted source must be a unique regular file: {relative}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as error:
        raise PackagingError(f"allowlisted source could not be opened: {relative}") from error
    chunks: list[bytes] = []
    total = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise PackagingError(f"allowlisted source is not a unique regular file: {relative}")
        if before.st_size < 1 or before.st_size > MAX_SOURCE_BYTES:
            raise PackagingError(f"allowlisted source has an invalid size: {relative}")
        while True:
            chunk = os.read(descriptor, COPY_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SOURCE_BYTES:
                raise PackagingError(f"allowlisted source exceeds its bound: {relative}")
            chunks.append(chunk)
        after = os.fstat(descriptor)
        identity_before = (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mtime_ns,
            before.st_ctime_ns,
        )
        identity_after = (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        )
        if identity_before != identity_after or total != before.st_size:
            raise PackagingError(f"allowlisted source changed while read: {relative}")
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def _system_wrapper(launcher: str) -> bytes:
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        f'exec /usr/bin/python3 -I -B /usr/lib/{PACKAGE_NAME}/{launcher} "$@"\n'
    ).encode("ascii")


def _portable_wrapper(launcher: str) -> bytes:
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        "case $0 in */*) _wb_bin=${0%/*} ;; *) _wb_bin=. ;; esac\n"
        '_wb_bin=$(CDPATH= cd -P -- "$_wb_bin" && pwd)\n'
        '_wb_prefix=${_wb_bin%/bin}\n'
        f'exec /usr/bin/python3 -I -B "$_wb_prefix/lib/{PACKAGE_NAME}/{launcher}" "$@"\n'
    ).encode("ascii")


def _payload_files(*, portable: bool) -> dict[str, PayloadFile]:
    prefix = "" if portable else "usr/"
    lib = f"{prefix}lib/{PACKAGE_NAME}"
    docs = f"{prefix}share/doc/{PACKAGE_NAME}"
    files: dict[str, PayloadFile] = {}

    def add(path: str, data: bytes, mode: int, origin: str) -> None:
        pure = PurePosixPath(path)
        if pure.is_absolute() or ".." in pure.parts or path in files:
            raise PackagingError("the internal payload map is invalid")
        files[path] = PayloadFile(data=data, mode=mode, origin=origin)

    wrapper = _portable_wrapper if portable else _system_wrapper
    add(f"{prefix}bin/wobbegong-local", wrapper("wobbegong-local"), 0o755, "generated")
    add(
        f"{prefix}bin/wobbegong-headless",
        wrapper("wobbegong-headless"),
        0o755,
        "generated",
    )
    for launcher in ("wobbegong-local", "wobbegong-headless"):
        relative = f"clients/wobbegong-local/{launcher}"
        add(f"{lib}/{launcher}", _read_source(relative), 0o755, relative)
    for module in PYTHON_MODULES:
        relative = f"clients/wobbegong-local/wobbegong_local/{module}"
        add(f"{lib}/wobbegong_local/{module}", _read_source(relative), 0o644, relative)
    for asset in WEB_ASSETS:
        relative = f"clients/wobbegong-local/web/{asset}"
        add(f"{lib}/web/{asset}", _read_source(relative), 0o644, relative)
    documentation = (
        ("clients/wobbegong-local/README.md", "README.md"),
        ("LICENSE_POLICY.md", "LICENSE_POLICY.md"),
        ("packaging/wobbegong-local-linux/PACKAGE_STATUS.md", "PACKAGE_STATUS.md"),
    )
    for relative, name in documentation:
        add(f"{docs}/{name}", _read_source(relative), 0o644, relative)
    if portable:
        marker = (
            "org.wobbegong.private-local-prototype-prefix/v1\n"
            f"package={PACKAGE_NAME}\nversion={FULL_VERSION}\n"
        ).encode("ascii")
        add(".wobbegong-local-prototype-root", marker, 0o644, "generated")

    total = sum(len(item.data) for item in files.values())
    if total > MAX_TOTAL_SOURCE_BYTES:
        raise PackagingError("the exact payload exceeds its aggregate bound")
    manifest_path = f"{docs}/PAYLOAD-MANIFEST.v1.json"
    manifest = {
        "artifact_scope": "private-internal-plaintext-prototype",
        "automatic_update_activation": False,
        "distribution_authorized": False,
        "end_to_end_encryption": False,
        "format": "org.wobbegong.private-payload-manifest/v1",
        "layout": "portable-user-prefix" if portable else "fhs-system",
        "license_policy": "unresolved",
        "package": PACKAGE_NAME,
        "public_release": False,
        "remote_delivery": False,
        "service_installed": False,
        "shared_compute": False,
        "version": FULL_VERSION,
        "files": [
            {
                "mode": f"{item.mode:04o}",
                "origin": item.origin,
                "path": path,
                "sha256": hashlib.sha256(item.data).hexdigest(),
                "size": len(item.data),
            }
            for path, item in sorted(files.items())
        ],
    }
    manifest_data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    add(manifest_path, manifest_data, 0o644, "generated")
    return files


def _safe_write(path: Path, data: bytes, mode: int) -> None:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(path, flags, mode)
    try:
        os.fchmod(descriptor, mode)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise PackagingError("a generated file could not be written")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _build_payload(root: Path, *, portable: bool) -> dict[str, PayloadFile]:
    if os.path.lexists(root):
        raise PackagingError("the payload destination already exists")
    files = _payload_files(portable=portable)
    os.mkdir(root, 0o755)
    directories: set[PurePosixPath] = set()
    for relative in files:
        parent = PurePosixPath(relative).parent
        while parent != PurePosixPath("."):
            directories.add(parent)
            parent = parent.parent
    for relative in sorted(directories, key=lambda item: (len(item.parts), item.parts)):
        os.mkdir(root.joinpath(*relative.parts), 0o755)
    for relative, item in sorted(files.items()):
        _safe_write(root.joinpath(*PurePosixPath(relative).parts), item.data, item.mode)
    for relative in sorted(directories, key=lambda item: (-len(item.parts), item.parts)):
        _fsync_directory(root.joinpath(*relative.parts))
    _fsync_directory(root)
    verify_payload(root, portable=portable)
    return files


def verify_payload(
    root: Path,
    *,
    portable: bool,
    expected: dict[str, PayloadFile] | None = None,
) -> None:
    expected = expected if expected is not None else _payload_files(portable=portable)
    expected_directories: set[str] = set()
    for relative in expected:
        parent = PurePosixPath(relative).parent
        while parent != PurePosixPath("."):
            expected_directories.add(parent.as_posix())
            parent = parent.parent
    actual_files: set[str] = set()
    actual_directories: set[str] = set()
    for directory, names, filenames in os.walk(root, topdown=True, followlinks=False):
        directory_path = Path(directory)
        metadata = os.lstat(directory_path)
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise PackagingError("the staged tree contains a non-directory component")
        if stat.S_IMODE(metadata.st_mode) != 0o755:
            raise PackagingError("the staged tree contains an unexpected directory mode")
        relative_directory = directory_path.relative_to(root)
        if relative_directory != Path("."):
            actual_directories.add(relative_directory.as_posix())
        names.sort()
        filenames.sort()
        for name in names:
            child_metadata = os.lstat(directory_path / name)
            if not stat.S_ISDIR(child_metadata.st_mode) or stat.S_ISLNK(child_metadata.st_mode):
                raise PackagingError("the staged tree contains a non-directory component")
        for filename in filenames:
            path = directory_path / filename
            relative = path.relative_to(root).as_posix()
            file_metadata = os.lstat(path)
            if (
                not stat.S_ISREG(file_metadata.st_mode)
                or stat.S_ISLNK(file_metadata.st_mode)
                or file_metadata.st_nlink != 1
            ):
                raise PackagingError("the staged tree contains a non-unique regular file")
            actual_files.add(relative)
            item = expected.get(relative)
            if item is None:
                raise PackagingError("the staged tree contains an unexpected file")
            if stat.S_IMODE(file_metadata.st_mode) != item.mode:
                raise PackagingError("the staged tree contains an unexpected file mode")
            if path.read_bytes() != item.data:
                raise PackagingError("the staged tree contains changed file content")
    if actual_files != set(expected) or actual_directories != expected_directories:
        raise PackagingError("the staged payload layout is incomplete or contains extras")


def _render_template(relative: str, replacements: dict[str, str]) -> bytes:
    template = _read_source(f"packaging/wobbegong-local-linux/{relative}").decode("utf-8")
    for marker, value in replacements.items():
        template = template.replace(f"@{marker}@", value)
    if "@" in template:
        raise PackagingError("a packaging template contains an unresolved marker")
    return template.encode("utf-8")


def _tar_tree(source: Path, destination: Path, top_name: str) -> None:
    if os.path.lexists(destination):
        raise PackagingError("a generated archive destination already exists")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(destination, flags, 0o644)
    raw = os.fdopen(descriptor, "wb", closefd=True)
    try:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
                root_info = tarfile.TarInfo(top_name)
                root_info.type = tarfile.DIRTYPE
                root_info.mode = 0o755
                root_info.uid = root_info.gid = 0
                root_info.uname = root_info.gname = "root"
                root_info.mtime = 0
                archive.addfile(root_info)
                paths = sorted(source.rglob("*"), key=lambda item: item.relative_to(source).as_posix())
                for path in paths:
                    relative = path.relative_to(source).as_posix()
                    metadata = os.lstat(path)
                    info = tarfile.TarInfo(f"{top_name}/{relative}")
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    info.mtime = 0
                    info.mode = stat.S_IMODE(metadata.st_mode)
                    if stat.S_ISDIR(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode):
                        info.type = tarfile.DIRTYPE
                        archive.addfile(info)
                    elif (
                        stat.S_ISREG(metadata.st_mode)
                        and not stat.S_ISLNK(metadata.st_mode)
                        and metadata.st_nlink == 1
                    ):
                        data = path.read_bytes()
                        info.size = len(data)
                        import io

                        archive.addfile(info, io.BytesIO(data))
                    else:
                        raise PackagingError("a generated archive input is not a unique regular file")
        raw.flush()
        os.fsync(raw.fileno())
    finally:
        raw.close()
    if destination.stat().st_size > MAX_ARTIFACT_BYTES:
        raise PackagingError("a generated archive exceeds its size bound")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(COPY_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _installed_size(root: Path) -> str:
    total = sum(path.stat().st_size for path in root.rglob("*") if path.is_file())
    return str(max(1, (total + 1023) // 1024))


def _write_debian_control(root: Path) -> None:
    control_dir = root / "DEBIAN"
    os.mkdir(control_dir, 0o755)
    control = _render_template(
        "debian/control.in",
        {"FULL_VERSION": FULL_VERSION, "INSTALLED_SIZE": _installed_size(root)},
    )
    _safe_write(control_dir / "control", control, 0o644)
    _fsync_directory(control_dir)


def _source_archive(stage_root: Path, destination: Path) -> None:
    _tar_tree(stage_root, destination, f"{PACKAGE_NAME}-{VERSION}")


def _rpm_spec(source_name: str) -> bytes:
    return _render_template(
        "rpm/wobbegong-local-prototype.spec.in",
        {"VERSION": VERSION, "RELEASE": RELEASE, "SOURCE_ARCHIVE": source_name},
    )


def _arch_recipe(source_name: str, source_digest: str) -> bytes:
    return _render_template(
        "arch/PKGBUILD.in",
        {
            "VERSION": VERSION,
            "RELEASE": RELEASE,
            "SOURCE_ARCHIVE": source_name,
            "SOURCE_SHA256": source_digest,
        },
    )


def _bundle_install_script() -> bytes:
    return _render_template(
        "portable/install.sh.in",
        {"PACKAGE": PACKAGE_NAME, "FULL_VERSION": FULL_VERSION},
    )


def _bundle_uninstall_script(installed_files: list[str]) -> bytes:
    directories: set[PurePosixPath] = set()
    for relative in installed_files:
        parent = PurePosixPath(relative).parent
        while parent != PurePosixPath("."):
            directories.add(parent)
            parent = parent.parent
    expected_entries = [*(f"d {item.as_posix()}" for item in directories)]
    expected_entries.extend(f"f {item}" for item in installed_files)
    removal_directories = sorted(
        (item.as_posix() for item in directories),
        key=lambda item: (-len(PurePosixPath(item).parts), item),
    )
    return _render_template(
        "portable/uninstall.sh.in",
        {
            "PACKAGE": PACKAGE_NAME,
            "FULL_VERSION": FULL_VERSION,
            "INSTALLED_ENTRIES": "\n".join(sorted(expected_entries)),
            "INSTALLED_FILES": "\n".join(
                path for path in installed_files if path != ".wobbegong-local-prototype-root"
            ),
            "INSTALLED_DIRECTORIES": "\n".join(removal_directories),
        },
    )


def _create_portable_archive(output: Path) -> Path:
    archive_name = f"{PACKAGE_NAME}-{FULL_VERSION}-portable.tar.gz"
    archive_path = output / archive_name
    with tempfile.TemporaryDirectory(prefix=".portable-", dir=output) as temporary:
        bundle = Path(temporary) / f"{PACKAGE_NAME}-{FULL_VERSION}"
        os.mkdir(bundle, 0o755)
        payload = bundle / "payload"
        payload_files = _build_payload(payload, portable=True)
        installed_files = sorted(payload_files)
        _safe_write(bundle / "install.sh", _bundle_install_script(), 0o755)
        _safe_write(
            bundle / "uninstall.sh",
            _bundle_uninstall_script(installed_files),
            0o755,
        )
        _safe_write(
            bundle / "verify_installed.py",
            _read_source("packaging/wobbegong-local-linux/verify_installed.py"),
            0o755,
        )
        _safe_write(
            bundle / "PACKAGE_STATUS.md",
            _read_source("packaging/wobbegong-local-linux/PACKAGE_STATUS.md"),
            0o644,
        )
        bundle_files = [
            "FILES",
            "MANIFEST.sha256",
            "PACKAGE_STATUS.md",
            "install.sh",
            "uninstall.sh",
            "verify_installed.py",
            *(f"payload/{path}" for path in installed_files),
        ]
        bundle_directories = {
            "payload",
            *(
                f"payload/{path.relative_to(payload).as_posix()}"
                for path in payload.rglob("*")
                if path.is_dir()
            ),
        }
        bundle_entries = [*(f"d {path}" for path in bundle_directories)]
        bundle_entries.extend(f"f {path}" for path in bundle_files)
        _safe_write(
            bundle / "FILES",
            "".join(f"{entry}\n" for entry in sorted(bundle_entries)).encode("utf-8"),
            0o644,
        )
        checksummed = sorted(
            path for path in bundle.rglob("*") if path.is_file()
        )
        checksum_lines = []
        for path in checksummed:
            relative = path.relative_to(bundle).as_posix()
            checksum_lines.append(f"{_sha256(path)}  {relative}\n")
        _safe_write(bundle / "MANIFEST.sha256", "".join(checksum_lines).encode("ascii"), 0o644)
        _tar_tree(bundle, archive_path, bundle.name)
    return archive_path


def _copy_generated(source: Path, destination: Path, mode: int = 0o644) -> None:
    metadata = os.lstat(source)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_size < 1
        or metadata.st_size > MAX_ARTIFACT_BYTES
    ):
        raise PackagingError("a generated build input is invalid")
    _safe_write(destination, source.read_bytes(), mode)


def prepare(output: Path) -> None:
    payload = output / "payload-root"
    _build_payload(payload, portable=False)
    source_name = f"{PACKAGE_NAME}-{VERSION}.tar.gz"
    source_archive = output / source_name
    _source_archive(payload, source_archive)

    debian_root = output / "debian-root"
    _build_payload(debian_root, portable=False)
    _write_debian_control(debian_root)

    rpm_top = output / "rpm-build"
    for relative in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
        (rpm_top / relative).mkdir(parents=True, exist_ok=False)
    _copy_generated(source_archive, rpm_top / "SOURCES" / source_name)
    spec_name = f"{PACKAGE_NAME}.spec"
    _safe_write(rpm_top / "SPECS" / spec_name, _rpm_spec(source_name), 0o644)

    arch = output / "arch-build"
    os.mkdir(arch, 0o755)
    _copy_generated(source_archive, arch / source_name)
    _safe_write(arch / "PKGBUILD", _arch_recipe(source_name, _sha256(source_archive)), 0o644)
    _create_portable_archive(output)

    commands = f"""INTERNAL-ONLY native build inputs; no command installs a package.

From this directory:
  dpkg-deb --build --root-owner-group debian-root {PACKAGE_NAME}_{FULL_VERSION}_all.deb
  rpmbuild -bb rpm-build/SPECS/{spec_name} --define \"_topdir $PWD/rpm-build\" --define \"_build_id_links none\" --define \"_buildhost wobbegong-private-builder.invalid\"
  (cd arch-build && makepkg --cleanbuild --force --nodeps --noconfirm)

The builders do not authorize distribution. Inspect each artifact before a
separate administrator chooses whether to install it on a disposable host.
"""
    _safe_write(output / "BUILD_COMMANDS.txt", commands.encode("utf-8"), 0o644)


def _trusted_builder(path: str) -> str:
    candidate = Path(path)
    try:
        resolved = candidate.resolve(strict=True)
        metadata = resolved.stat()
    except OSError as error:
        raise PackagingError(f"required native builder is unavailable: {path}") from error
    parent_metadata = resolved.parent.stat()
    # Root-owned /usr is mapped to the overflow uid in some unprivileged
    # containers. In both cases the fixed system path and its parent must be
    # non-writable by the invoking user/group.
    if (
        not stat.S_ISREG(metadata.st_mode)
        or not metadata.st_mode & 0o111
        or metadata.st_uid not in (0, 65_534)
        or stat.S_IMODE(metadata.st_mode) & 0o022
        or not stat.S_ISDIR(parent_metadata.st_mode)
        or stat.S_IMODE(parent_metadata.st_mode) & 0o022
    ):
        raise PackagingError(f"required native builder is not trusted: {path}")
    return os.fspath(resolved)


def _native_environment(work: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    home = work / ".builder-home"
    temporary = work / ".builder-tmp"
    for directory in (home, temporary):
        if not directory.exists():
            os.mkdir(directory, 0o700)
    environment = {
        "HOME": os.fspath(home),
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "SOURCE_DATE_EPOCH": "1",
        "TMPDIR": os.fspath(temporary),
        "TZ": "UTC",
    }
    if extra is not None:
        environment.update(extra)
    return environment


def _run_native(command: list[str], *, cwd: Path, environment: dict[str, str]) -> bytes:
    try:
        result = subprocess.run(
            command,
            cwd=cwd,
            env=environment,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=180,
        )
    except subprocess.TimeoutExpired as error:
        raise PackagingError("the native package builder timed out; output state is uncertain") from error
    if result.returncode != 0:
        raise PackagingError(f"the native package builder exited with status {result.returncode}")
    if len(result.stdout) > 16 * 1024 * 1024:
        raise PackagingError("the native package builder emitted oversized output")
    return result.stdout


def _validate_artifact(path: Path) -> None:
    try:
        metadata = os.lstat(path)
    except OSError as error:
        raise PackagingError("the native builder did not produce its exact artifact") from error
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_nlink != 1
        or metadata.st_size < 1
        or metadata.st_size > MAX_ARTIFACT_BYTES
        or stat.S_IMODE(metadata.st_mode) & 0o6022
    ):
        raise PackagingError("the native artifact is not a bounded unprivileged regular file")


def _expected_directories(expected: dict[str, PayloadFile]) -> set[str]:
    directories: set[str] = set()
    for relative in expected:
        parent = PurePosixPath(relative).parent
        while parent != PurePosixPath("."):
            directories.add(parent.as_posix())
            parent = parent.parent
    return directories


def _inspect_deb(
    artifact: Path,
    *,
    builder: str,
    expected: dict[str, PayloadFile],
    expected_control: bytes,
    work: Path,
    environment: dict[str, str],
) -> None:
    _validate_artifact(artifact)
    extracted = work / "inspected-data"
    control = work / "inspected-control"
    os.mkdir(extracted, 0o755)
    _run_native(
        [builder, "--extract", os.fspath(artifact), os.fspath(extracted)],
        cwd=work,
        environment=environment,
    )
    verify_payload(extracted, portable=False, expected=expected)
    _run_native(
        [builder, "--control", os.fspath(artifact), os.fspath(control)],
        cwd=work,
        environment=environment,
    )
    control_entries = list(control.iterdir())
    if len(control_entries) != 1 or control_entries[0].name != "control":
        raise PackagingError("the Debian artifact contains an install hook or unexpected control file")
    control_path = control_entries[0]
    metadata = os.lstat(control_path)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_ISLNK(metadata.st_mode)
        or metadata.st_nlink != 1
        or control_path.read_bytes() != expected_control
    ):
        raise PackagingError("the Debian artifact control metadata changed")


def _inspect_rpm(
    artifact: Path,
    *,
    expected: dict[str, PayloadFile],
    work: Path,
    environment: dict[str, str],
) -> None:
    _validate_artifact(artifact)
    rpm = _trusted_builder("/usr/bin/rpm")
    metadata_format = "%{NAME}\\n%{VERSION}\\n%{RELEASE}\\n%{ARCH}\\n%{BUILDHOST}\\n%{FILEDIGESTALGO}\\n%{LICENSE}\\n"
    metadata = _run_native(
        [rpm, "-qp", "--qf", metadata_format, os.fspath(artifact)],
        cwd=work,
        environment=environment,
    ).decode("utf-8")
    if metadata.splitlines() != [
        PACKAGE_NAME,
        VERSION,
        RELEASE,
        "noarch",
        "wobbegong-private-builder.invalid",
        "8",
        "NOASSERTION",
    ]:
        raise PackagingError("the RPM artifact identity or digest profile changed")
    requirements = _run_native(
        [rpm, "-qp", "--requires", os.fspath(artifact)],
        cwd=work,
        environment=environment,
    ).decode("utf-8").splitlines()
    allowed_runtime_requirements = {"python3 >= 3.10", "/bin/sh", "/usr/bin/env"}
    ordinary_requirements = [
        requirement for requirement in requirements if not requirement.startswith("rpmlib(")
    ]
    if (
        ordinary_requirements.count("python3 >= 3.10") != 1
        or len(ordinary_requirements) != len(set(ordinary_requirements))
        or not set(ordinary_requirements) <= allowed_runtime_requirements
    ):
        raise PackagingError("the RPM artifact dependency metadata changed")
    empty_relations = (
        "--conflicts",
        "--obsoletes",
        "--recommends",
        "--suggests",
        "--supplements",
        "--enhances",
    )
    for option in empty_relations:
        if _run_native(
            [rpm, "-qp", option, os.fspath(artifact)],
            cwd=work,
            environment=environment,
        ).strip():
            raise PackagingError("the RPM artifact contains an unexpected package relation")
    provides = _run_native(
        [rpm, "-qp", "--provides", os.fspath(artifact)],
        cwd=work,
        environment=environment,
    ).decode("utf-8").splitlines()
    if provides != [f"{PACKAGE_NAME} = {FULL_VERSION}"]:
        raise PackagingError("the RPM artifact provides unexpected package identities")
    for option in ("--scripts", "--triggers"):
        output = _run_native(
            [rpm, "-qp", option, os.fspath(artifact)],
            cwd=work,
            environment=environment,
        )
        if output.strip():
            raise PackagingError("the RPM artifact contains a script or trigger")
    caps = _run_native(
        [rpm, "-qp", "--qf", "[%{FILENAMES}\\t%{FILECAPS}\\n]", os.fspath(artifact)],
        cwd=work,
        environment=environment,
    ).decode("utf-8")
    for line in caps.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or fields[1] not in ("", "(none)"):
            raise PackagingError("the RPM artifact contains a file capability")

    query = "[%{FILENAMES}\\t%{FILESIZES}\\t%{FILEMODES:octal}\\t%{FILEUSERNAME}\\t%{FILEGROUPNAME}\\t%{FILEDIGESTS}\\t%{FILELINKTOS}\\n]"
    listing = _run_native(
        [rpm, "-qp", "--qf", query, os.fspath(artifact)],
        cwd=work,
        environment=environment,
    ).decode("utf-8")
    expected_files = {f"/{path}": item for path, item in expected.items()}
    expected_directories = {
        f"/usr/lib/{PACKAGE_NAME}",
        f"/usr/lib/{PACKAGE_NAME}/wobbegong_local",
        f"/usr/lib/{PACKAGE_NAME}/web",
        f"/usr/share/doc/{PACKAGE_NAME}",
    }
    seen_files: set[str] = set()
    seen_directories: set[str] = set()
    for line in listing.splitlines():
        fields = line.split("\t")
        if len(fields) != 7:
            raise PackagingError("the RPM artifact file metadata is malformed")
        path, size_text, mode_text, owner, group, digest, link = fields
        try:
            size = int(size_text)
            mode = int(mode_text, 8)
        except ValueError as error:
            raise PackagingError("the RPM artifact file metadata is malformed") from error
        if owner != "root" or group != "root" or link:
            raise PackagingError("the RPM artifact ownership or link metadata changed")
        if path in expected_files:
            item = expected_files[path]
            if (
                path in seen_files
                or not stat.S_ISREG(mode)
                or stat.S_IMODE(mode) != item.mode
                or stat.S_IMODE(mode) & 0o6022
                or size != len(item.data)
                or digest != hashlib.sha256(item.data).hexdigest()
            ):
                raise PackagingError("the RPM artifact contains a changed payload file")
            seen_files.add(path)
        elif path in expected_directories:
            if (
                path in seen_directories
                or not stat.S_ISDIR(mode)
                or stat.S_IMODE(mode) != 0o755
            ):
                raise PackagingError("the RPM artifact contains a changed payload directory")
            seen_directories.add(path)
        else:
            raise PackagingError("the RPM artifact contains an unexpected path")
    if seen_files != set(expected_files) or seen_directories != expected_directories:
        raise PackagingError("the RPM artifact payload is incomplete")


def _parse_mtree(data: bytes) -> dict[str, dict[str, str]]:
    try:
        lines = gzip.decompress(data).decode("utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise PackagingError("the Arch artifact mtree is invalid") from error
    defaults: dict[str, str] = {}
    records: dict[str, dict[str, str]] = {}
    for line in lines:
        if not line or line.startswith("#"):
            continue
        parts = shlex.split(line)
        if not parts:
            continue
        if parts[0] == "/set":
            for field in parts[1:]:
                key, separator, value = field.partition("=")
                if not separator:
                    raise PackagingError("the Arch artifact mtree defaults are invalid")
                defaults[key] = value
            continue
        path = parts[0]
        if not path.startswith("./") or path in records:
            raise PackagingError("the Arch artifact mtree path is invalid")
        values = defaults.copy()
        for field in parts[1:]:
            key, separator, value = field.partition("=")
            if not separator:
                raise PackagingError("the Arch artifact mtree record is invalid")
            values[key] = value
        records[path[2:]] = values
    return records


def _inspect_arch(
    artifact: Path,
    *,
    expected: dict[str, PayloadFile],
    work: Path,
    environment: dict[str, str],
) -> None:
    _validate_artifact(artifact)
    bsdtar = _trusted_builder("/usr/bin/bsdtar")
    listing = _run_native(
        [bsdtar, "-tf", os.fspath(artifact)],
        cwd=work,
        environment=environment,
    ).decode("utf-8")
    members = listing.splitlines()
    normalized = [member[:-1] if member.endswith("/") else member for member in members]
    expected_files = set(expected)
    expected_directories = _expected_directories(expected)
    expected_members = expected_files | expected_directories | {".BUILDINFO", ".MTREE", ".PKGINFO"}
    if len(normalized) != len(set(normalized)) or set(normalized) != expected_members:
        raise PackagingError("the Arch artifact contains missing or unexpected archive members")
    for member in normalized:
        pure = PurePosixPath(member)
        if pure.is_absolute() or ".." in pure.parts or not pure.parts:
            raise PackagingError("the Arch artifact contains an unsafe archive path")

    pkginfo = _run_native(
        [bsdtar, "-xOf", os.fspath(artifact), ".PKGINFO"],
        cwd=work,
        environment=environment,
    )
    try:
        pkginfo_lines = pkginfo.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise PackagingError("the Arch artifact package metadata is invalid") from error
    pkginfo_fields: dict[str, list[str]] = {}
    for line in pkginfo_lines:
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition(" = ")
        if not separator or not key:
            raise PackagingError("the Arch artifact package metadata is malformed")
        pkginfo_fields.setdefault(key, []).append(value)
    if set(pkginfo_fields) != {
        "arch",
        "builddate",
        "depend",
        "license",
        "packager",
        "pkgbase",
        "pkgdesc",
        "pkgname",
        "pkgver",
        "size",
        "url",
        "xdata",
    }:
        raise PackagingError("the Arch artifact contains unexpected package metadata")
    exact_pkginfo = {
        "arch": ["any"],
        "depend": ["python>=3.10"],
        "license": ["NOASSERTION"],
        "pkgbase": [PACKAGE_NAME],
        "pkgdesc": ["INTERNAL-ONLY loopback plaintext communication prototype"],
        "pkgname": [PACKAGE_NAME],
        "pkgver": [FULL_VERSION],
        "url": [""],
        "xdata": ["pkgtype=pkg"],
    }
    if any(pkginfo_fields.get(key) != value for key, value in exact_pkginfo.items()):
        raise PackagingError("the Arch artifact package metadata changed")
    if (
        len(pkginfo_fields["builddate"]) != 1
        or not pkginfo_fields["builddate"][0].isdigit()
        or len(pkginfo_fields["size"]) != 1
        or not pkginfo_fields["size"][0].isdigit()
        or len(pkginfo_fields["packager"]) != 1
        or not 1 <= len(pkginfo_fields["packager"][0]) <= 256
    ):
        raise PackagingError("the Arch artifact contains invalid generated metadata")
    buildinfo = _run_native(
        [bsdtar, "-xOf", os.fspath(artifact), ".BUILDINFO"],
        cwd=work,
        environment=environment,
    )
    private_paths = {os.fsencode(WORKSPACE_ROOT), os.fsencode(Path.home())}
    if any(path and path in buildinfo for path in private_paths):
        raise PackagingError("the Arch artifact leaked a private build path")
    mtree = _parse_mtree(
        _run_native(
            [bsdtar, "-xOf", os.fspath(artifact), ".MTREE"],
            cwd=work,
            environment=environment,
        )
    )
    expected_mtree = expected_files | expected_directories | {".BUILDINFO", ".PKGINFO"}
    if set(mtree) != expected_mtree:
        raise PackagingError("the Arch artifact mtree file set changed")
    for path in expected_directories:
        values = mtree[path]
        if (
            values.get("type") != "dir"
            or values.get("uid") != "0"
            or values.get("gid") != "0"
            or int(values.get("mode", "0"), 8) != 0o755
        ):
            raise PackagingError("the Arch artifact directory metadata changed")
    for path, item in expected.items():
        values = mtree[path]
        if (
            values.get("type", "file") != "file"
            or values.get("uid") != "0"
            or values.get("gid") != "0"
            or int(values.get("mode", "0"), 8) != item.mode
            or int(values.get("size", "-1")) != len(item.data)
            or values.get("sha256digest") != hashlib.sha256(item.data).hexdigest()
        ):
            raise PackagingError("the Arch artifact payload metadata changed")
    extracted = work / "inspected-data"
    os.mkdir(extracted, 0o755)
    _run_native(
        [bsdtar, "-xf", os.fspath(artifact), "-C", os.fspath(extracted), "usr"],
        cwd=work,
        environment=environment,
    )
    verify_payload(extracted, portable=False, expected=expected)


def build_deb(output: Path) -> Path:
    builder = _trusted_builder("/usr/bin/dpkg-deb")
    artifact = output / f"{PACKAGE_NAME}_{FULL_VERSION}_all.deb"
    with tempfile.TemporaryDirectory(prefix=".deb-", dir=output) as temporary:
        work = Path(temporary)
        environment = _native_environment(work)
        root = work / "root"
        expected = _build_payload(root, portable=False)
        _write_debian_control(root)
        expected_control = (root / "DEBIAN" / "control").read_bytes()
        _run_native(
            [builder, "--build", "--root-owner-group", os.fspath(root), os.fspath(artifact)],
            cwd=output,
            environment=environment,
        )
        _inspect_deb(
            artifact,
            builder=builder,
            expected=expected,
            expected_control=expected_control,
            work=work,
            environment=environment,
        )
    return artifact


def build_rpm(output: Path) -> Path:
    builder = _trusted_builder("/usr/bin/rpmbuild")
    artifact = output / f"{PACKAGE_NAME}-{VERSION}-{RELEASE}.noarch.rpm"
    with tempfile.TemporaryDirectory(prefix=".rpm-", dir=output) as temporary:
        work = Path(temporary)
        environment = _native_environment(work)
        top = work / "rpmbuild"
        for relative in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
            (top / relative).mkdir(parents=True, exist_ok=False)
        payload = work / "payload"
        expected = _build_payload(payload, portable=False)
        source_name = f"{PACKAGE_NAME}-{VERSION}.tar.gz"
        source = top / "SOURCES" / source_name
        _source_archive(payload, source)
        spec = top / "SPECS" / f"{PACKAGE_NAME}.spec"
        _safe_write(spec, _rpm_spec(source_name), 0o644)
        _run_native(
            [
                builder,
                "-bb",
                os.fspath(spec),
                "--define",
                f"_topdir {top}",
                "--define",
                "_build_id_links none",
                "--define",
                "_buildhost wobbegong-private-builder.invalid",
            ],
            cwd=work,
            environment=environment,
        )
        built = top / "RPMS" / "noarch" / artifact.name
        _validate_artifact(built)
        _copy_generated(built, artifact)
        _inspect_rpm(artifact, expected=expected, work=work, environment=environment)
    return artifact


def build_arch(output: Path) -> Path:
    builder = _trusted_builder("/usr/bin/makepkg")
    artifact = output / f"{PACKAGE_NAME}-{FULL_VERSION}-any.pkg.tar.zst"
    # makepkg records startdir/builddir in .BUILDINFO. Keep private checkout and
    # user-home paths out of that metadata by building below the system temp
    # directory rather than below the requested artifact directory.
    with tempfile.TemporaryDirectory(prefix="wobbegong-arch-build-", dir="/tmp") as temporary:
        work = Path(temporary)
        payload = work / "payload"
        expected = _build_payload(payload, portable=False)
        source_name = f"{PACKAGE_NAME}-{VERSION}.tar.gz"
        source = work / source_name
        _source_archive(payload, source)
        _safe_write(work / "PKGBUILD", _arch_recipe(source_name, _sha256(source)), 0o644)
        environment = _native_environment(
            work,
            {
                "BUILDDIR": os.fspath(work / "build"),
                "PKGDEST": os.fspath(output),
                "SRCDEST": os.fspath(work),
            },
        )
        _run_native(
            [builder, "--cleanbuild", "--force", "--nodeps", "--noconfirm"],
            cwd=work,
            environment=environment,
        )
        _inspect_arch(artifact, expected=expected, work=work, environment=environment)
    return artifact


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build private Wobbegong Local Linux installer fixtures.",
    )
    parser.add_argument(
        "kind",
        choices=("stage", "prepare", "portable", "deb", "rpm", "arch"),
        help="artifact or native build-input kind",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="fresh absolute directory below target/ or /tmp",
    )
    return parser


def main(arguments: list[str] | None = None) -> int:
    parsed = _parser().parse_args(arguments)
    try:
        _ensure_default_output_base()
        selected = parsed.output_dir or (DEFAULT_OUTPUT_BASE / parsed.kind)
        output = _validate_output(selected)
        if parsed.kind == "stage":
            _build_payload(output / "root", portable=False)
            result = output / "root"
        elif parsed.kind == "prepare":
            prepare(output)
            result = output
        elif parsed.kind == "portable":
            result = _create_portable_archive(output)
        elif parsed.kind == "deb":
            result = build_deb(output)
        elif parsed.kind == "rpm":
            result = build_rpm(output)
        else:
            result = build_arch(output)
        print(result)
        return 0
    except (OSError, PackagingError, UnicodeError) as error:
        print(f"Wobbegong package build failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
