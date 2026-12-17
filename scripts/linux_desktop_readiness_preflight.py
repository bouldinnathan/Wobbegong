#!/usr/bin/env python3
"""Read-only ADR-0013 Linux serious-candidate readiness preflight.

This probe reports local prerequisites.  It does not build a candidate, collect
measurements, select a framework, install dependencies, or establish support.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass
from typing import Final, Protocol


sys.dont_write_bytecode = True

CONTRACT_ID: Final = "org.wobbegong.linux-desktop-readiness-preflight/v1"
CLASSIFICATION: Final = "experimental_linux_desktop_readiness_preflight"
REPOSITORY_ROOT: Final = Path(__file__).resolve().parent.parent
COMMAND_TIMEOUT_SECONDS: Final = 8.0
MAX_COMMAND_OUTPUT_BYTES: Final = 256 * 1024
MAX_LOCK_BYTES: Final = 2 * 1024 * 1024
MAX_CARGO_CONFIG_BYTES: Final = 256 * 1024
MAX_CARGO_CHECKSUM_BYTES: Final = 4 * 1024 * 1024
MAX_CRATE_ARCHIVE_BYTES: Final = 256 * 1024 * 1024
MAX_VENDOR_FILES: Final = 65_536
SHA1_RE: Final = re.compile(rb"^[0-9a-f]{40}\n?$")
SHA256_RE: Final = re.compile(rb"^[0-9a-f]{64}\n?$")
CRATE_NAME_RE: Final = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
CRATE_VERSION_RE: Final = re.compile(r"^[A-Za-z0-9.+_-]{1,128}$")
CHECKSUM_RE: Final = re.compile(r"^[0-9a-f]{64}$")
CRATES_IO_SOURCES: Final = frozenset(
    {
        "registry+https://github.com/rust-lang/crates.io-index",
        "registry+sparse+https://index.crates.io/",
    }
)
REGISTRY_CACHE_PREFIXES: Final[dict[str, tuple[str, ...]]] = {
    "registry+https://github.com/rust-lang/crates.io-index": (
        "github.com-",
        "index.crates.io-",
    ),
    "registry+sparse+https://index.crates.io/": ("index.crates.io-",),
}
MAX_REGISTRY_CACHE_DIRECTORIES: Final = 32
MAX_REGISTRY_CACHE_ROOT_ENTRIES: Final = 256

NONCLAIMS: Final = [
    "candidate_build_or_runtime",
    "collection_ready_predeclaration",
    "framework_selection",
    "later_platform_evidence",
    "linux_platform_support",
    "performance_measurement",
    "production_security_result",
]

DISPLAY_PROBE = r"""
import json
import sys

result = {"default_display": False, "gtk_import": False, "gtk_init": False}
try:
    import gi
    gi.require_version("Gdk", "4.0")
    gi.require_version("Gtk", "4.0")
    from gi.repository import Gdk, Gtk
    result["gtk_import"] = True
    result["gtk_init"] = bool(Gtk.init_check())
    result["default_display"] = Gdk.Display.get_default() is not None
except Exception:
    pass
print(json.dumps(result, separators=(",", ":"), sort_keys=True))
sys.exit(0 if all(result.values()) else 1)
""".strip()


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Bounded result from one allowlisted, noninteractive command."""

    launched: bool
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


@dataclass(frozen=True, slots=True)
class DependencyState:
    """Whether one Rust dependency is pinned and locally readable offline."""

    locked: bool
    cached: bool


@dataclass(frozen=True, slots=True)
class LockedDependency:
    """Exact registry package identity frozen by Cargo.lock."""

    name: str
    version: str
    source: str
    checksum: str


@dataclass(frozen=True, slots=True)
class CandidateSpec:
    """Direct tool/dependency prerequisites for one ADR-0013 path."""

    role: str
    tools: tuple[str, ...]
    pkg_config: tuple[str, ...]
    rust_dependencies: tuple[str, ...]
    requires_qmake6: bool = False
    rust_lockfile: str = "Cargo.lock"
    unresolved_rust_dependencies: tuple[str, ...] = ()


CANDIDATES: Final[dict[str, CandidateSpec]] = {
    "flutter_generated_bridge": CandidateSpec(
        role="serious_candidate",
        tools=(
            "cargo",
            "cargo-expand",
            "clang",
            "cmake",
            "dart",
            "flutter",
            "flutter_rust_bridge_codegen",
            "ninja",
            "pkg-config",
            "rustc",
        ),
        pkg_config=("gtk+-3.0",),
        rust_dependencies=("flutter_rust_bridge",),
        rust_lockfile="clients/linux-flutter-candidate/bridge/Cargo.lock",
        # The generator is an installed CLI, not a bridge runtime dependency.
        # Its original locked/cached prerequisite stays unmet until a separate
        # generator pin/provenance is declared. Tool presence is not that proof.
        unresolved_rust_dependencies=("flutter_rust_bridge_codegen",),
    ),
    "gtk4_gtk_rs": CandidateSpec(
        role="gtk_control",
        tools=("cargo", "pkg-config", "rustc"),
        pkg_config=("gtk4",),
        rust_dependencies=("gio", "glib", "gtk4"),
    ),
    "native_kmp_compose": CandidateSpec(
        role="serious_candidate",
        tools=("cargo", "gradle", "java", "javac", "kotlinc", "rustc"),
        pkg_config=(),
        rust_dependencies=("uniffi", "uniffi_bindgen"),
    ),
    "qt_quick_cxx_qt": CandidateSpec(
        role="serious_candidate",
        tools=(
            "c++",
            "cargo",
            "cmake",
            "ninja",
            "pkg-config",
            "qmake6",
            "rustc",
        ),
        pkg_config=("Qt6Core", "Qt6Gui", "Qt6Qml", "Qt6Quick"),
        rust_dependencies=("cxx-qt", "cxx-qt-build"),
        requires_qmake6=True,
    ),
    "slint_rust": CandidateSpec(
        role="serious_candidate",
        tools=("cargo", "cmake", "ninja", "pkg-config", "rustc"),
        pkg_config=(),
        rust_dependencies=("slint",),
        rust_lockfile="clients/linux-slint-rust-candidate/Cargo.lock",
    ),
    "tauri2": CandidateSpec(
        role="serious_candidate",
        tools=("cargo", "node", "npm", "pkg-config", "rustc"),
        pkg_config=("gtk+-3.0", "webkit2gtk-4.1"),
        rust_dependencies=("tauri", "tauri-build"),
        rust_lockfile="clients/linux-tauri-candidate/runtime/Cargo.lock",
    ),
}

DEBIAN_PACKAGING_TOOLS: Final = (
    "dpkg-buildpackage",
    "dpkg-deb",
    "reprotest",
)
ARCH_PACKAGING_TOOLS: Final = ("makepkg", "pacman", "repro")
COMMON_PACKAGING_TOOLS: Final = (
    "appstreamcli",
    "desktop-file-validate",
    "gpg",
    "readelf",
)
ACCESSIBILITY_TOOLS: Final = ("accerciser", "orca")
AT_SPI_LAUNCHERS: Final = (
    "/usr/lib/at-spi-bus-launcher",
    "/usr/libexec/at-spi-bus-launcher",
)


class Backend(Protocol):
    """Injectable read-only host interface used by the preflight and tests."""

    def tool_present(self, name: str) -> bool: ...

    def run_tool(
        self, name: str, arguments: tuple[str, ...], environment: str
    ) -> CommandResult: ...

    def pkg_config_present(self, module: str) -> bool: ...

    def dependency_state(
        self, name: str, lockfile: str = "Cargo.lock"
    ) -> DependencyState: ...

    def any_regular_executable(self, paths: tuple[str, ...]) -> bool: ...


class SystemBackend:
    """Bounded implementation that performs only local read-only probes."""

    def __init__(
        self,
        repository_root: Path,
        *,
        cargo_roots: tuple[Path, ...] | None = None,
    ):
        self._repository_root = repository_root
        self._tools: dict[str, str | None] = {}
        self._cargo_root_override = cargo_roots
        self._lock_packages_cache: dict[
            str, dict[str, tuple[LockedDependency, ...]]
        ] = {}
        self._configured_vendor = self._read_configured_vendor()

    def _read_lock_packages(
        self, lockfile: str
    ) -> dict[str, tuple[LockedDependency, ...]]:
        relative = self._safe_relative_file(lockfile)
        if relative is None:
            return {}
        lock = self._repository_root.joinpath(*relative.parts)
        try:
            root = self._repository_root.resolve(strict=True)
            parent = root
            for part in relative.parts[:-1]:
                parent = parent / part
                parent_metadata = parent.lstat()
                if stat.S_ISLNK(parent_metadata.st_mode) or not stat.S_ISDIR(
                    parent_metadata.st_mode
                ):
                    return {}
            resolved_lock = lock.resolve(strict=True)
            resolved_lock.relative_to(root)
            metadata = lock.lstat()
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISREG(metadata.st_mode)
                or not 0 < metadata.st_size <= MAX_LOCK_BYTES
            ):
                return {}
            with lock.open("rb") as stream:
                document = tomllib.load(stream)
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            return {}
        packages: dict[str, list[LockedDependency]] = {}
        raw_packages = document.get("package")
        if not isinstance(raw_packages, list):
            return {}
        for package in raw_packages:
            if not isinstance(package, dict):
                return {}
            name = package.get("name")
            version = package.get("version")
            source = package.get("source")
            checksum = package.get("checksum")
            if (
                isinstance(name, str)
                and CRATE_NAME_RE.fullmatch(name) is not None
                and isinstance(version, str)
                and CRATE_VERSION_RE.fullmatch(version) is not None
                and isinstance(source, str)
                and source.startswith("registry+")
                and isinstance(checksum, str)
                and CHECKSUM_RE.fullmatch(checksum) is not None
            ):
                packages.setdefault(name, []).append(
                    LockedDependency(name, version, source, checksum)
                )
        return {
            name: tuple(
                sorted(
                    identities,
                    key=lambda item: (item.version, item.source, item.checksum),
                )
            )
            for name, identities in packages.items()
        }

    @staticmethod
    def _bounded_toml(path: Path, maximum_bytes: int) -> dict[str, object] | None:
        try:
            metadata = path.lstat()
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISREG(metadata.st_mode)
                or not 0 < metadata.st_size <= maximum_bytes
            ):
                return None
            with path.open("rb") as stream:
                value = tomllib.load(stream)
        except (OSError, tomllib.TOMLDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def _read_configured_vendor(self) -> Path | None:
        cargo_directory = self._repository_root / ".cargo"
        candidates = (
            cargo_directory / "config.toml",
            cargo_directory / "config",
        )
        present = [path for path in candidates if path.exists()]
        if len(present) != 1:
            return None
        document = self._bounded_toml(present[0], MAX_CARGO_CONFIG_BYTES)
        if document is None:
            return None
        sources = document.get("source")
        if not isinstance(sources, dict):
            return None
        current = "crates-io"
        visited: set[str] = set()
        for _ in range(8):
            if current in visited:
                return None
            visited.add(current)
            specification = sources.get(current)
            if not isinstance(specification, dict):
                return None
            directory = specification.get("directory")
            replacement = specification.get("replace-with")
            if isinstance(directory, str) and replacement is None:
                if not directory or "\x00" in directory or "\\" in directory:
                    return None
                pure = PurePosixPath(directory)
                if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
                    return None
                candidate = self._repository_root.joinpath(*pure.parts)
                try:
                    resolved_root = self._repository_root.resolve(strict=True)
                    resolved = candidate.resolve(strict=True)
                    resolved.relative_to(resolved_root)
                    metadata = candidate.lstat()
                except (OSError, ValueError):
                    return None
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                    return None
                return resolved
            if (
                directory is not None
                or not isinstance(replacement, str)
                or not replacement
                or replacement not in sources
            ):
                return None
            current = replacement
        return None

    def _resolve_tool(self, name: str) -> str | None:
        if name in self._tools:
            return self._tools[name]
        if name == "python3":
            raw = sys.executable
        else:
            raw = shutil.which(name)
        if not raw:
            self._tools[name] = None
            return None
        try:
            path = Path(raw).resolve(strict=True)
            metadata = path.stat()
        except OSError:
            self._tools[name] = None
            return None
        resolved = (
            str(path)
            if stat.S_ISREG(metadata.st_mode) and os.access(path, os.X_OK)
            else None
        )
        self._tools[name] = resolved
        return resolved

    def tool_present(self, name: str) -> bool:
        return self._resolve_tool(name) is not None

    @staticmethod
    def _environment(profile: str) -> dict[str, str]:
        environment = {
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": os.environ.get("PATH") or os.defpath,
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if profile == "git":
            environment.update(
                {
                    "GIT_ATTR_NOSYSTEM": "1",
                    "GIT_CONFIG_COUNT": "0",
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_SYSTEM": os.devnull,
                    "GIT_DISCOVERY_ACROSS_FILESYSTEM": "0",
                    "GIT_LITERAL_PATHSPECS": "1",
                    "GIT_NO_LAZY_FETCH": "1",
                    "GIT_NO_REPLACE_OBJECTS": "1",
                    "GIT_OPTIONAL_LOCKS": "0",
                    "GIT_PAGER": "cat",
                    "GIT_TERMINAL_PROMPT": "0",
                }
            )
        elif profile in {"display", "session"}:
            allowed = (
                "DBUS_SESSION_BUS_ADDRESS",
                "DISPLAY",
                "WAYLAND_DISPLAY",
                "XAUTHORITY",
                "XDG_RUNTIME_DIR",
            )
            for key in allowed:
                value = os.environ.get(key)
                if value:
                    environment[key] = value
        return environment

    @staticmethod
    def _kill(process: subprocess.Popen[bytes]) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
        try:
            process.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            try:
                process.kill()
            except OSError:
                pass

    def run_tool(
        self, name: str, arguments: tuple[str, ...], environment: str
    ) -> CommandResult:
        executable = self._resolve_tool(name)
        if executable is None:
            return CommandResult(False, 127)
        command = [executable, *arguments]
        try:
            process = subprocess.Popen(
                command,
                cwd=self._repository_root,
                env=self._environment(environment),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                start_new_session=True,
            )
        except OSError:
            return CommandResult(False, 127)
        if process.stdout is None or process.stderr is None:
            self._kill(process)
            return CommandResult(False, 127)

        stdout_output = bytearray()
        stderr_output = bytearray()
        output_size = 0
        selector = selectors.DefaultSelector()
        deadline = time.monotonic() + COMMAND_TIMEOUT_SECONDS
        failed = False
        try:
            for stream, output in (
                (process.stdout, stdout_output),
                (process.stderr, stderr_output),
            ):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream.fileno(), selectors.EVENT_READ, output)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    failed = True
                    break
                events = selector.select(remaining)
                if not events:
                    failed = True
                    break
                for key, _ in events:
                    try:
                        chunk = os.read(key.fd, 16 * 1024)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    if output_size + len(chunk) > MAX_COMMAND_OUTPUT_BYTES:
                        failed = True
                        break
                    key.data.extend(chunk)
                    output_size += len(chunk)
                if failed:
                    break
            if failed:
                self._kill(process)
                return CommandResult(True, 124)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._kill(process)
                return CommandResult(True, 124)
            try:
                returncode = process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                self._kill(process)
                return CommandResult(True, 124)
            return CommandResult(
                True, returncode, bytes(stdout_output), bytes(stderr_output)
            )
        except (OSError, ValueError):
            self._kill(process)
            return CommandResult(True, 125)
        finally:
            selector.close()
            process.stdout.close()
            process.stderr.close()

    def pkg_config_present(self, module: str) -> bool:
        result = self.run_tool("pkg-config", ("--exists", module), "minimal")
        return (
            result.launched
            and result.returncode == 0
            and not result.stdout
            and not result.stderr
        )

    def _cargo_roots(self) -> tuple[Path, ...]:
        if self._cargo_root_override is not None:
            return self._cargo_root_override
        values: list[Path] = []
        cargo_home = os.environ.get("CARGO_HOME")
        if cargo_home and os.path.isabs(cargo_home):
            values.append(Path(cargo_home))
        try:
            values.append(Path.home() / ".cargo")
        except RuntimeError:
            pass
        values.append(Path("/usr/share/cargo"))
        unique: list[Path] = []
        for value in values:
            if value not in unique:
                unique.append(value)
        return tuple(unique)

    @staticmethod
    def _sha256_file(path: Path, maximum_bytes: int) -> str | None:
        try:
            metadata = path.lstat()
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISREG(metadata.st_mode)
                or not 0 < metadata.st_size <= maximum_bytes
            ):
                return None
            digest = hashlib.sha256()
            total = 0
            with path.open("rb") as stream:
                while True:
                    chunk = stream.read(128 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > maximum_bytes:
                        return None
                    digest.update(chunk)
            after = path.lstat()
            if (
                total != metadata.st_size
                or metadata.st_dev != after.st_dev
                or metadata.st_ino != after.st_ino
                or metadata.st_size != after.st_size
                or metadata.st_mtime_ns != after.st_mtime_ns
            ):
                return None
        except OSError:
            return None
        return digest.hexdigest()

    @staticmethod
    def _strict_json_file(path: Path, maximum_bytes: int) -> dict[str, object] | None:
        try:
            metadata = path.lstat()
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISREG(metadata.st_mode)
                or not 0 < metadata.st_size <= maximum_bytes
            ):
                return None
            payload = path.read_bytes()
            if len(payload) != metadata.st_size:
                return None

            def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
                value: dict[str, object] = {}
                for key, item in items:
                    if key in value:
                        raise ValueError("duplicate key")
                    value[key] = item
                return value

            decoded = json.loads(
                payload.decode("utf-8", "strict"),
                object_pairs_hook=pairs,
                parse_constant=lambda _value: (_ for _ in ()).throw(
                    ValueError("non-finite number")
                ),
            )
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError):
            return None
        return decoded if isinstance(decoded, dict) else None

    @staticmethod
    def _safe_relative_file(value: str) -> PurePosixPath | None:
        if not value or "\x00" in value or "\\" in value:
            return None
        path = PurePosixPath(value)
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            return None
        return path

    def _verified_directory_package(
        self, root: Path, identity: LockedDependency
    ) -> bool:
        package = root / f"{identity.name}-{identity.version}"
        try:
            resolved_root = root.resolve(strict=True)
            resolved_package = package.resolve(strict=True)
            resolved_package.relative_to(resolved_root)
            package_metadata = package.lstat()
        except (OSError, ValueError):
            return False
        if stat.S_ISLNK(package_metadata.st_mode) or not stat.S_ISDIR(
            package_metadata.st_mode
        ):
            return False

        manifest = self._bounded_toml(package / "Cargo.toml", MAX_CARGO_CONFIG_BYTES)
        if manifest is None:
            return False
        manifest_package = manifest.get("package")
        if (
            not isinstance(manifest_package, dict)
            or manifest_package.get("name") != identity.name
            or manifest_package.get("version") != identity.version
        ):
            return False

        checksum_path = package / ".cargo-checksum.json"
        checksum = self._strict_json_file(checksum_path, MAX_CARGO_CHECKSUM_BYTES)
        if checksum is None or checksum.get("package") != identity.checksum:
            return False
        files = checksum.get("files")
        if not isinstance(files, dict) or not files:
            return False

        declared: set[PurePosixPath] = set()
        for raw_path, expected in files.items():
            if (
                not isinstance(raw_path, str)
                or not isinstance(expected, str)
                or CHECKSUM_RE.fullmatch(expected) is None
            ):
                return False
            relative = self._safe_relative_file(raw_path)
            if relative is None or relative in declared:
                return False
            declared.add(relative)
            candidate = package.joinpath(*relative.parts)
            try:
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(resolved_package)
            except (OSError, ValueError):
                return False
            if self._sha256_file(candidate, MAX_CRATE_ARCHIVE_BYTES) != expected:
                return False

        observed: set[PurePosixPath] = set()
        try:
            for index, candidate in enumerate(package.rglob("*")):
                if index >= MAX_VENDOR_FILES:
                    return False
                metadata = candidate.lstat()
                if stat.S_ISLNK(metadata.st_mode):
                    return False
                if stat.S_ISREG(metadata.st_mode):
                    relative = PurePosixPath(candidate.relative_to(package).as_posix())
                    if relative != PurePosixPath(".cargo-checksum.json"):
                        observed.add(relative)
                elif not stat.S_ISDIR(metadata.st_mode):
                    return False
        except OSError:
            return False
        return observed == declared

    def _verified_registry_archive(
        self, root: Path, identity: LockedDependency
    ) -> bool:
        prefixes = REGISTRY_CACHE_PREFIXES.get(identity.source)
        if prefixes is None:
            return False
        cache_root = root / "registry" / "cache"
        try:
            metadata = cache_root.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            return False
        archive_name = f"{identity.name}-{identity.version}.crate"
        directories: list[Path] = []
        try:
            with os.scandir(cache_root) as entries:
                for index, entry in enumerate(entries):
                    if index >= MAX_REGISTRY_CACHE_ROOT_ENTRIES:
                        return False
                    if not entry.name.startswith(prefixes):
                        continue
                    if len(directories) >= MAX_REGISTRY_CACHE_DIRECTORIES:
                        return False
                    try:
                        entry_metadata = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISDIR(entry_metadata.st_mode):
                        directories.append(Path(entry.path))
        except OSError:
            return False
        return any(
            self._sha256_file(cache / archive_name, MAX_CRATE_ARCHIVE_BYTES)
            == identity.checksum
            for cache in directories
        )

    def _identity_cached(self, identity: LockedDependency) -> bool:
        if any(
            self._verified_registry_archive(root, identity)
            for root in self._cargo_roots()
        ):
            return True
        return (
            identity.source in CRATES_IO_SOURCES
            and self._configured_vendor is not None
            and self._verified_directory_package(self._configured_vendor, identity)
        )

    def dependency_state(
        self, name: str, lockfile: str = "Cargo.lock"
    ) -> DependencyState:
        if lockfile not in self._lock_packages_cache:
            self._lock_packages_cache[lockfile] = self._read_lock_packages(lockfile)
        identities = self._lock_packages_cache[lockfile].get(name, ())
        locked = bool(identities)
        cached = locked and all(
            self._identity_cached(identity) for identity in identities
        )
        return DependencyState(locked=locked, cached=cached)

    def any_regular_executable(self, paths: tuple[str, ...]) -> bool:
        for raw in paths:
            try:
                path = Path(raw)
                metadata = path.stat()
            except OSError:
                continue
            if stat.S_ISREG(metadata.st_mode) and os.access(path, os.X_OK):
                return True
        return False


def _successful(result: CommandResult) -> bool:
    return result.launched and result.returncode == 0


def _git_check(backend: Backend, repository_root: Path) -> dict[str, object]:
    checks = {
        "clean_worktree": False,
        "head_is_commit": False,
        "head_object_id_valid": False,
        "hidden_index_entries_absent": False,
        "object_format_supported": False,
        "repository_root_exact": False,
        "tracked_files_present": False,
    }
    if not backend.tool_present("git"):
        return {"checks": checks, "passed": False}

    def git(*arguments: str) -> CommandResult:
        return backend.run_tool(
            "git",
            (
                "--no-pager",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "core.untrackedCache=false",
                "-C",
                str(repository_root),
                *arguments,
            ),
            "git",
        )

    root = git("rev-parse", "--show-toplevel")
    if _successful(root):
        expected = os.fsencode(str(repository_root.resolve())) + b"\n"
        checks["repository_root_exact"] = root.stdout == expected

    object_format = git("rev-parse", "--show-object-format")
    format_value = object_format.stdout.strip() if _successful(object_format) else b""
    checks["object_format_supported"] = format_value in {b"sha1", b"sha256"}

    head = git("rev-parse", "--verify", "HEAD")
    if _successful(head):
        expression = SHA1_RE if format_value == b"sha1" else SHA256_RE
        checks["head_object_id_valid"] = expression.fullmatch(head.stdout) is not None

    object_kind = git("cat-file", "-t", "HEAD")
    checks["head_is_commit"] = _successful(object_kind) and object_kind.stdout == b"commit\n"

    tracked = git("ls-files", "-z")
    checks["tracked_files_present"] = (
        _successful(tracked)
        and tracked.stdout.endswith(b"\0")
        and bool(tracked.stdout.rstrip(b"\0"))
    )

    index = git("ls-files", "-v", "-z")
    if _successful(index) and (not index.stdout or index.stdout.endswith(b"\0")):
        valid = True
        for entry in index.stdout.split(b"\0"):
            if not entry:
                continue
            if len(entry) < 3 or entry[1:2] != b" ":
                valid = False
                break
            tag = entry[0]
            if tag == ord("S") or ord("a") <= tag <= ord("z"):
                valid = False
                break
        checks["hidden_index_entries_absent"] = valid

    status = git(
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
        "--ignore-submodules=none",
    )
    checks["clean_worktree"] = _successful(status) and status.stdout == b""
    return {"checks": checks, "passed": all(checks.values())}


def _display_check(backend: Backend) -> dict[str, object]:
    fields = {"default_display": False, "gtk_import": False, "gtk_init": False}
    result = backend.run_tool(
        "python3", ("-I", "-B", "-c", DISPLAY_PROBE), "display"
    )
    if result.launched:
        try:
            decoded = json.loads(result.stdout.decode("utf-8", "strict"))
        except (UnicodeError, json.JSONDecodeError):
            decoded = None
        if (
            isinstance(decoded, dict)
            and set(decoded) == set(fields)
            and all(type(decoded[key]) is bool for key in fields)
        ):
            fields = {key: decoded[key] for key in sorted(fields)}
    passed = _successful(result) and all(fields.values())
    return {"checks": fields, "passed": passed}


def _session_and_accessibility_checks(
    backend: Backend,
) -> tuple[dict[str, object], dict[str, object]]:
    bus = backend.run_tool(
        "gdbus",
        (
            "call",
            "--session",
            "--dest",
            "org.freedesktop.DBus",
            "--object-path",
            "/org/freedesktop/DBus",
            "--method",
            "org.freedesktop.DBus.ListNames",
        ),
        "session",
    )
    session_passed = _successful(bus)
    session = {
        "checks": {
            "gdbus_present": backend.tool_present("gdbus"),
            "list_names_succeeded": session_passed,
        },
        "passed": session_passed,
    }

    # Inspect the existing bus-name list instead of addressing org.a11y.Bus
    # directly.  The latter could activate a service and would no longer be a
    # strictly observational preflight.
    at_spi_listed = session_passed and re.search(
        rb"(?<![A-Za-z0-9_.-])org\.a11y\.Bus(?![A-Za-z0-9_.-])", bus.stdout
    ) is not None
    tools = {name: backend.tool_present(name) for name in ACCESSIBILITY_TOOLS}
    checks: dict[str, bool] = {
        "at_spi_bus_name_present": at_spi_listed,
        "at_spi_launcher_present": backend.any_regular_executable(AT_SPI_LAUNCHERS),
        **tools,
    }
    accessibility = {
        "checks": checks,
        "passed": session_passed and all(checks.values()),
    }
    return session, accessibility


def _qmake6_check(backend: Backend) -> dict[str, bool]:
    qmake6_present = backend.tool_present("qmake6")
    result = (
        backend.run_tool("qmake6", ("-query", "QT_VERSION"), "minimal")
        if qmake6_present
        else CommandResult(False, 127)
    )
    version = result.stdout.strip() if _successful(result) else b""
    return {
        "generic_qmake_ignored": True,
        "generic_qmake_present": backend.tool_present("qmake"),
        "qmake6_present": qmake6_present,
        "qmake6_reports_qt6": bool(re.fullmatch(rb"6(?:\.[0-9]+){1,3}", version)),
    }


def _candidate_checks(backend: Backend) -> dict[str, object]:
    qmake = _qmake6_check(backend)
    candidates: dict[str, object] = {}
    serious_ready = 0
    for candidate_id in sorted(CANDIDATES):
        specification = CANDIDATES[candidate_id]
        tools = {name: backend.tool_present(name) for name in specification.tools}
        packages = {
            name: backend.pkg_config_present(name) for name in specification.pkg_config
        }
        dependencies: dict[str, dict[str, bool]] = {}
        for name in specification.rust_dependencies:
            state = backend.dependency_state(name, specification.rust_lockfile)
            dependencies[name] = {"cached": state.cached, "locked": state.locked}
        for name in specification.unresolved_rust_dependencies:
            dependencies[name] = {"cached": False, "locked": False}
        qmake_passed = not specification.requires_qmake6 or (
            qmake["qmake6_present"] and qmake["qmake6_reports_qt6"]
        )
        passed = (
            all(tools.values())
            and all(packages.values())
            and all(all(state.values()) for state in dependencies.values())
            and qmake_passed
        )
        candidate: dict[str, object] = {
            "passed": passed,
            "pkg_config": packages,
            "role": specification.role,
            "rust_lockfile": specification.rust_lockfile,
            "rust_dependencies": dependencies,
            "tools": tools,
        }
        if specification.requires_qmake6:
            candidate["qmake"] = qmake
        candidates[candidate_id] = candidate
        if specification.role == "serious_candidate" and passed:
            serious_ready += 1
    gtk_ready = bool(candidates["gtk4_gtk_rs"]["passed"])
    return {
        "candidates": candidates,
        "gtk_control_ready": gtk_ready,
        "passed": gtk_ready and serious_ready >= 3,
        "required_serious_candidate_count": 3,
        "serious_candidate_ready_count": serious_ready,
    }


def _tool_group(backend: Backend, names: tuple[str, ...]) -> dict[str, object]:
    tools = {name: backend.tool_present(name) for name in names}
    return {"passed": all(tools.values()), "tools": tools}


def _packaging_checks(backend: Backend) -> dict[str, object]:
    debian = _tool_group(backend, DEBIAN_PACKAGING_TOOLS)
    arch = _tool_group(backend, ARCH_PACKAGING_TOOLS)
    common = _tool_group(backend, COMMON_PACKAGING_TOOLS)
    return {
        "arch": arch,
        "common": common,
        "debian": debian,
        "passed": bool(arch["passed"] and common["passed"] and debian["passed"]),
    }


def run_preflight(backend: Backend, repository_root: Path) -> dict[str, object]:
    """Run all Linux-only readiness checks and return a deterministic report."""

    git = _git_check(backend, repository_root)
    candidates = _candidate_checks(backend)
    display = _display_check(backend)
    session_bus, accessibility = _session_and_accessibility_checks(backend)
    packaging = _packaging_checks(backend)
    checks = {
        "accessibility": accessibility,
        "candidates": candidates,
        "display": display,
        "git": git,
        "packaging": packaging,
        "session_bus": session_bus,
    }
    failure_ids = [
        identifier
        for identifier, passed in (
            ("accessibility.unavailable", bool(accessibility["passed"])),
            ("candidates.insufficient", bool(candidates["passed"])),
            ("display.unusable", bool(display["passed"])),
            ("git.clean_tracked_head_unavailable", bool(git["passed"])),
            ("packaging.incomplete", bool(packaging["passed"])),
            ("session_bus.unusable", bool(session_bus["passed"])),
        )
        if not passed
    ]
    ready = not failure_ids
    return {
        "checks": checks,
        "classification": CLASSIFICATION,
        "contract_id": CONTRACT_ID,
        "failures": sorted(failure_ids),
        "later_platform_probes_performed": False,
        "moratoria": {
            "crypto_economic": "active",
            "workload_safety": "active",
        },
        "network_access_attempted": False,
        "nonclaims": NONCLAIMS,
        "performance_measurements_collected": False,
        "platform": "linux_desktop",
        "ready": ready,
    }


def canonical_json(report: dict[str, object]) -> bytes:
    """Encode one canonical JSON line for machine consumption."""

    return (
        json.dumps(report, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        + "\n"
    ).encode("ascii")


def _internal_failure_report() -> dict[str, object]:
    return {
        "checks": {},
        "classification": CLASSIFICATION,
        "contract_id": CONTRACT_ID,
        "failures": ["preflight.internal_error"],
        "later_platform_probes_performed": False,
        "moratoria": {
            "crypto_economic": "active",
            "workload_safety": "active",
        },
        "network_access_attempted": False,
        "nonclaims": NONCLAIMS,
        "performance_measurements_collected": False,
        "platform": "linux_desktop",
        "ready": False,
    }


def main(arguments: list[str] | None = None) -> int:
    """Emit exactly one JSON report and fail closed when any gate is absent."""

    options = sys.argv[1:] if arguments is None else arguments
    if options:
        report = _internal_failure_report()
        report["failures"] = ["preflight.arguments_forbidden"]
        sys.stdout.buffer.write(canonical_json(report))
        return 2
    try:
        report = run_preflight(SystemBackend(REPOSITORY_ROOT), REPOSITORY_ROOT)
    except Exception:
        report = _internal_failure_report()
    sys.stdout.buffer.write(canonical_json(report))
    return 0 if report["ready"] is True else 1


if __name__ == "__main__":
    raise SystemExit(main())
