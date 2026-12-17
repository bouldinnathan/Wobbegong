"""Private same-user discovery for the loopback-only local client server.

The discovery record is deliberately not a network advertisement.  It contains
only a numeric IPv4 loopback authority plus non-secret process metadata.  A
process-lifetime OS lock is the single-instance authority; a PID in the JSON is
diagnostic only and is never used to decide whether an instance is alive.
"""

from __future__ import annotations

import errno
import json
import os
import secrets
import signal
import stat
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path, PurePath
from types import FrameType
from typing import Any

from .models import LocalClientError
from .server import LocalClientHttpServer, _default_state_path, _web_root
from .store import LocalClientStore


DISCOVERY_SCHEMA = "org.wobbegong.local-headless-discovery/v1"
LOOPBACK_HOST = "127.0.0.1"
MAX_DESCRIPTOR_BYTES = 4 * 1024
MAX_INSTANCE_ID_CHARS = 96
MAX_PID = 2**63 - 1
MAX_TIMESTAMP = 253_402_300_799
_DESCRIPTOR_KEYS = frozenset(
    {"schema", "host", "port", "pid", "started_at", "instance_id"}
)


class HeadlessError(RuntimeError):
    """Raised when the headless lifecycle or discovery boundary fails."""


class HeadlessAlreadyRunningError(HeadlessError):
    """Raised when another process owns the discovery lease."""


@dataclass(frozen=True, slots=True)
class HeadlessConfig:
    """Configuration for one loopback headless instance."""

    state_path: Path | None = None
    discovery_path: Path | None = None
    port: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise ValueError("headless port must be an integer")
        if not 0 <= self.port <= 65_535:
            raise ValueError("headless port must be between 0 and 65535")


@dataclass(frozen=True, slots=True)
class DiscoveryDescriptor:
    """Bounded, non-secret descriptor for one live same-user instance."""

    host: str
    port: int
    pid: int
    started_at: int
    instance_id: str

    @property
    def url(self) -> str:
        """Return the capability-free loopback navigation URL."""

        return f"http://{self.host}:{self.port}/"


def default_discovery_path(
    *,
    platform: str | None = None,
    environ: Mapping[str, str] | None = None,
    home: str | os.PathLike[str] | None = None,
) -> PurePath:
    """Return the platform-native descriptor path without filesystem writes."""

    state_path = _default_state_path(
        platform=platform,
        environ=environ,
        home=home,
    )
    return state_path.with_name("headless.json")


def _normalize_path(path: str | os.PathLike[str]) -> Path:
    try:
        supplied = Path(path).expanduser()
    except (TypeError, ValueError, RuntimeError, OSError) as error:
        raise HeadlessError("discovery path is invalid") from error
    if supplied.name in {"", ".", ".."}:
        raise HeadlessError("discovery path must name a file")
    try:
        parent = supplied.parent.resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as error:
        raise HeadlessError("discovery path could not be normalized") from error
    _reject_link_components(parent)
    return parent / supplied.name


def _is_link(metadata: os.stat_result) -> bool:
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attributes = getattr(metadata, "st_file_attributes", 0)
    return stat.S_ISLNK(metadata.st_mode) or bool(attributes & reparse_flag)


def _same_file(left: os.stat_result, right: os.stat_result) -> bool:
    try:
        return os.path.samestat(left, right)
    except (AttributeError, OSError):  # pragma: no cover - unusual stdlib port
        return (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)


def _reject_link_components(path: Path) -> None:
    """Reject every existing link/reparse component without resolving it."""

    pending: list[Path] = []
    current = path
    while current != current.parent:
        pending.append(current)
        current = current.parent
    pending.append(current)
    for component in reversed(pending):
        try:
            metadata = os.lstat(component)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise HeadlessError("discovery path could not be inspected") from error
        if _is_link(metadata):
            raise HeadlessError("discovery path must not contain links")
        if not stat.S_ISDIR(metadata.st_mode):
            raise HeadlessError("discovery parent must contain only directories")


def _check_directory(path: Path) -> None:
    try:
        metadata = os.lstat(path)
    except OSError as error:
        raise HeadlessError("discovery directory is unavailable") from error
    if _is_link(metadata) or not stat.S_ISDIR(metadata.st_mode):
        raise HeadlessError("discovery directory must be a real directory")
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise HeadlessError(
            "discovery directory must not be accessible to group or others"
        )


def _ensure_private_directory(path: Path) -> None:
    _reject_link_components(path)
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise HeadlessError("discovery directory could not be created") from error
    _reject_link_components(path)
    _check_directory(path)


def _check_regular(metadata: os.stat_result, *, private: bool) -> None:
    if _is_link(metadata) or not stat.S_ISREG(metadata.st_mode):
        raise HeadlessError("discovery artifact must be a regular non-link file")
    if private and os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise HeadlessError(
            "discovery artifact must not be accessible to group or others"
        )
    if os.name != "nt" and metadata.st_nlink != 1:
        raise HeadlessError("discovery artifact must not have hard-link aliases")


def _validate_distinct_artifacts(paths: tuple[Path, ...]) -> None:
    """Reject lexical, case/Unicode, final-link, and existing-identity aliases."""

    semantic_keys: set[tuple[str, str]] = set()
    existing: list[os.stat_result] = []
    for path in paths:
        parent_key = unicodedata.normalize(
            "NFC", os.path.normcase(os.fspath(path.parent))
        ).casefold()
        name_key = unicodedata.normalize(
            "NFC", os.path.normcase(path.name)
        ).casefold()
        key = (parent_key, name_key)
        if key in semantic_keys:
            raise HeadlessError("state and discovery artifacts must use distinct paths")
        semantic_keys.add(key)
        try:
            metadata = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise HeadlessError("state or discovery artifact is unavailable") from error
        _check_regular(metadata, private=True)
        existing.append(metadata)
    if any(_same_file(left, right) for left, right in combinations(existing, 2)):
        raise HeadlessError("state and discovery artifacts must use distinct files")


def _open_verified(
    path: Path,
    flags: int,
    *,
    mode: int | None = None,
    prior: os.stat_result | None = None,
) -> tuple[int, os.stat_result]:
    descriptor = -1
    open_flags = flags
    for flag_name in ("O_CLOEXEC", "O_NOINHERIT", "O_BINARY"):
        open_flags |= getattr(os, flag_name, 0)
    if os.name != "nt":
        open_flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        if mode is None:
            descriptor = os.open(path, open_flags)
        else:
            descriptor = os.open(path, open_flags, mode)
        os.set_inheritable(descriptor, False)
        opened = os.fstat(descriptor)
        current = os.lstat(path)
        _check_regular(opened, private=True)
        _check_regular(current, private=True)
        if not _same_file(opened, current):
            raise HeadlessError("discovery artifact changed while it was opened")
        if prior is not None and not _same_file(prior, opened):
            raise HeadlessError("discovery artifact changed while it was opened")
        return descriptor, opened
    except BaseException:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise


class _FileLease:
    """Non-blocking cross-process lease held by an open file descriptor."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._descriptor = -1
        self._backend: Any | None = None
        self._locked = False

    def acquire(self) -> bool:
        if self._descriptor >= 0:
            raise HeadlessError("discovery lease has already been opened")
        _ensure_private_directory(self.path.parent)
        try:
            try:
                prior = os.lstat(self.path)
            except FileNotFoundError:
                prior = None
            if prior is not None:
                _check_regular(prior, private=True)
            descriptor, opened = _open_verified(
                self.path,
                os.O_RDWR | os.O_CREAT,
                mode=0o600,
                prior=prior,
            )
        except HeadlessError:
            raise
        except OSError as error:
            raise HeadlessError("discovery lease is unavailable") from error
        self._descriptor = descriptor
        try:
            if os.name == "nt":
                import msvcrt

                self._backend = msvcrt
                if opened.st_size == 0:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    os.write(descriptor, b"\0")
                    os.fsync(descriptor)
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                self._backend = fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._locked = True
            return True
        except OSError as error:
            self.close()
            if error.errno in {
                errno.EACCES,
                errno.EAGAIN,
                getattr(errno, "EDEADLK", errno.EAGAIN),
            }:
                return False
            raise HeadlessError("discovery lease could not be acquired") from error
        except ImportError as error:  # pragma: no cover - broken interpreter
            self.close()
            raise HeadlessError("discovery locking is unavailable") from error

    def close(self) -> None:
        descriptor = self._descriptor
        backend = self._backend
        locked = self._locked
        self._descriptor = -1
        self._backend = None
        self._locked = False
        if descriptor < 0:
            return
        if locked and backend is not None:
            try:
                if os.name == "nt":
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    backend.locking(descriptor, backend.LK_UNLCK, 1)
                else:
                    backend.flock(descriptor, backend.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(descriptor)
        except OSError:
            pass


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    output: dict[str, object] = {}
    for key, value in pairs:
        if key in output:
            raise HeadlessError("discovery descriptor contains duplicate fields")
        output[key] = value
    return output


def _bounded_int(value: object, *, field: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise HeadlessError(f"discovery {field} must be an integer")
    if not minimum <= value <= maximum:
        raise HeadlessError(f"discovery {field} is outside its accepted bound")
    return value


def _validate_instance_id(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_INSTANCE_ID_CHARS:
        raise HeadlessError("discovery instance_id is invalid")
    if not value.isascii() or not all(
        character.isalnum() or character in "-_" for character in value
    ):
        raise HeadlessError("discovery instance_id is invalid")
    return value


def _parse_descriptor(raw: bytes) -> DiscoveryDescriptor:
    if not raw or len(raw) > MAX_DESCRIPTOR_BYTES:
        raise HeadlessError("discovery descriptor size is outside its accepted bound")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _value: (_ for _ in ()).throw(
                ValueError("non-standard JSON number")
            ),
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise HeadlessError("discovery descriptor is malformed") from error
    if not isinstance(value, dict) or set(value) != _DESCRIPTOR_KEYS:
        raise HeadlessError("discovery descriptor has missing or extra fields")
    if value["schema"] != DISCOVERY_SCHEMA:
        raise HeadlessError("discovery descriptor schema is unsupported")
    if value["host"] != LOOPBACK_HOST:
        raise HeadlessError("discovery descriptor must use numeric IPv4 loopback")
    return DiscoveryDescriptor(
        host=LOOPBACK_HOST,
        port=_bounded_int(value["port"], field="port", minimum=1, maximum=65_535),
        pid=_bounded_int(value["pid"], field="pid", minimum=1, maximum=MAX_PID),
        started_at=_bounded_int(
            value["started_at"],
            field="started_at",
            minimum=0,
            maximum=MAX_TIMESTAMP,
        ),
        instance_id=_validate_instance_id(value["instance_id"]),
    )


def _serialize_descriptor(descriptor: DiscoveryDescriptor) -> bytes:
    value = {
        "schema": DISCOVERY_SCHEMA,
        "host": descriptor.host,
        "port": descriptor.port,
        "pid": descriptor.pid,
        "started_at": descriptor.started_at,
        "instance_id": descriptor.instance_id,
    }
    raw = json.dumps(
        value,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    if len(raw) > MAX_DESCRIPTOR_BYTES:
        raise HeadlessError("discovery descriptor exceeds its size bound")
    return raw + b"\n"


def _sync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = -1
    try:
        descriptor = os.open(path, flags)
        os.fsync(descriptor)
    except OSError as error:
        raise HeadlessError("discovery directory could not be synchronized") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _read_descriptor(path: Path) -> DiscoveryDescriptor:
    try:
        prior = os.lstat(path)
        _check_regular(prior, private=True)
        if not 0 < prior.st_size <= MAX_DESCRIPTOR_BYTES:
            raise HeadlessError(
                "discovery descriptor size is outside its accepted bound"
            )
        descriptor, opened = _open_verified(
            path,
            os.O_RDONLY | getattr(os, "O_NONBLOCK", 0),
            prior=prior,
        )
        try:
            if not 0 < opened.st_size <= MAX_DESCRIPTOR_BYTES:
                raise HeadlessError(
                    "discovery descriptor size is outside its accepted bound"
                )
            chunks: list[bytes] = []
            remaining = MAX_DESCRIPTOR_BYTES + 1
            while remaining:
                chunk = os.read(descriptor, min(remaining, 64 * 1024))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(descriptor)
    except FileNotFoundError:
        raise
    except HeadlessError:
        raise
    except OSError as error:
        raise HeadlessError("discovery descriptor is unreadable") from error
    return _parse_descriptor(raw)
class DiscoveryRegistry:
    """Own and inspect the private per-user discovery descriptor."""

    def __init__(
        self,
        path: Path | None = None,
        *,
        platform: str | None = None,
        environ: Mapping[str, str] | None = None,
        home: str | os.PathLike[str] | None = None,
        clock: Callable[[], float] = time.time,
        pid: Callable[[], int] = os.getpid,
    ) -> None:
        selected = (
            default_discovery_path(platform=platform, environ=environ, home=home)
            if path is None
            else path
        )
        self.path = _normalize_path(os.fspath(selected))
        self.lock_path = self.path.with_name(f"{self.path.name}.lock")
        self._clock = clock
        self._pid = pid
        self._lease: _FileLease | None = None
        self._instance_id: str | None = None

    def discover(self) -> DiscoveryDescriptor | None:
        """Return the live descriptor, cleaning stale state under the OS lease."""

        probe = _FileLease(self.lock_path)
        if probe.acquire():
            try:
                self._remove_any_descriptor()
            finally:
                probe.close()
            return None
        try:
            return _read_descriptor(self.path)
        except FileNotFoundError:
            # The owner may be between lock acquisition and atomic publication.
            return None

    def acquire(self) -> None:
        """Acquire the single-instance authority without publishing yet."""

        if self._lease is not None:
            raise HeadlessError("discovery registry is already acquired")
        lease = _FileLease(self.lock_path)
        if not lease.acquire():
            raise HeadlessAlreadyRunningError(
                "another Wobbegong headless instance is already running"
            )
        self._lease = lease
        try:
            self._remove_any_descriptor()
        except BaseException:
            self._lease = None
            lease.close()
            raise

    def publish(self, *, host: str, port: int) -> DiscoveryDescriptor:
        """Atomically publish after the server has successfully bound."""

        if self._lease is None:
            raise HeadlessError("discovery registry is not acquired")
        if self._instance_id is not None:
            raise HeadlessError("discovery descriptor is already published")
        if host != LOOPBACK_HOST:
            raise HeadlessError("headless discovery may publish only 127.0.0.1")
        bounded_port = _bounded_int(port, field="port", minimum=1, maximum=65_535)
        pid = _bounded_int(self._pid(), field="pid", minimum=1, maximum=MAX_PID)
        observed_time = self._clock()
        if isinstance(observed_time, bool) or not isinstance(observed_time, (int, float)):
            raise HeadlessError("discovery clock returned an invalid timestamp")
        if observed_time != observed_time or observed_time in {float("inf"), float("-inf")}:
            raise HeadlessError("discovery clock returned an invalid timestamp")
        if not 0 <= observed_time <= MAX_TIMESTAMP:
            raise HeadlessError("discovery clock returned an invalid timestamp")
        started_at = int(observed_time)
        _bounded_int(
            started_at,
            field="started_at",
            minimum=0,
            maximum=MAX_TIMESTAMP,
        )
        instance_id = secrets.token_urlsafe(24)
        descriptor = DiscoveryDescriptor(
            host=LOOPBACK_HOST,
            port=bounded_port,
            pid=pid,
            started_at=started_at,
            instance_id=instance_id,
        )
        self._instance_id = instance_id
        self._atomic_publish(_serialize_descriptor(descriptor))
        return descriptor

    def release(self) -> None:
        """Remove our descriptor while still holding the lease, then unlock."""

        lease = self._lease
        if lease is None:
            return
        try:
            if self._instance_id is not None:
                try:
                    current = _read_descriptor(self.path)
                except FileNotFoundError:
                    current = None
                if current is not None and current.instance_id == self._instance_id:
                    self._remove_any_descriptor()
        finally:
            self._instance_id = None
            self._lease = None
            lease.close()

    def _remove_any_descriptor(self) -> None:
        try:
            metadata = os.lstat(self.path)
        except FileNotFoundError:
            return
        except OSError as error:
            raise HeadlessError("discovery descriptor could not be inspected") from error
        _check_regular(metadata, private=True)
        try:
            os.unlink(self.path)
            _sync_directory(self.path.parent)
        except OSError as error:
            raise HeadlessError("discovery descriptor could not be removed") from error

    def _atomic_publish(self, raw: bytes) -> None:
        _ensure_private_directory(self.path.parent)
        temporary_name: str | None = None
        descriptor = -1
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                dir=self.path.parent,
            )
            os.set_inheritable(descriptor, False)
            if os.name != "nt" and hasattr(os, "fchmod"):
                os.fchmod(descriptor, 0o600)
            written = 0
            while written < len(raw):
                count = os.write(descriptor, raw[written:])
                if count <= 0:
                    raise OSError("short descriptor write")
                written += count
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = -1
            temporary = Path(temporary_name)
            prior = os.lstat(temporary)
            _check_regular(prior, private=True)
            try:
                current = os.lstat(self.path)
            except FileNotFoundError:
                current = None
            if current is not None:
                _check_regular(current, private=True)
            os.replace(temporary, self.path)
            temporary_name = None
            _sync_directory(self.path.parent)
        except HeadlessError:
            raise
        except OSError as error:
            raise HeadlessError("discovery descriptor could not be published") from error
        finally:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name)
                except OSError:
                    pass


ServerFactory = Callable[
    [tuple[str, int], LocalClientStore, Path],
    LocalClientHttpServer,
]


class HeadlessInstance:
    """One bound loopback server plus its private discovery lifecycle."""

    def __init__(
        self,
        config: HeadlessConfig,
        *,
        server_factory: ServerFactory = LocalClientHttpServer,
    ) -> None:
        self.config = config
        self._server_factory = server_factory
        self.registry = DiscoveryRegistry(config.discovery_path)
        self.server: LocalClientHttpServer | None = None
        self.descriptor: DiscoveryDescriptor | None = None
        self._serving = False
        self._serving_thread: int | None = None

    def start(self) -> DiscoveryDescriptor:
        if self.server is not None:
            raise HeadlessError("headless instance has already started")
        server: LocalClientHttpServer | None = None
        try:
            selected_state = (
                self.config.state_path
                if self.config.state_path is not None
                else Path(os.fspath(_default_state_path()))
            )
            expanded_state = Path(selected_state).expanduser()
            state_path = LocalClientStore._normalize_path(expanded_state)
            store_lock_path = state_path.parent / f".{state_path.name}.lock"
            artifacts = (
                state_path,
                store_lock_path,
                self.registry.path,
                self.registry.lock_path,
            )
            _validate_distinct_artifacts(artifacts)
            self.registry.acquire()
            if state_path.exists():
                store = LocalClientStore(state_path)
            else:
                store = LocalClientStore.create_demo(state_path)
            server = self._server_factory(
                (LOOPBACK_HOST, self.config.port),
                store,
                _web_root(),
            )
            bound_host, bound_port = server.server_address[:2]
            descriptor = self.registry.publish(
                host=str(bound_host),
                port=int(bound_port),
            )
            self.server = server
            self.descriptor = descriptor
            return descriptor
        except BaseException:
            try:
                if server is not None:
                    server.server_close()
            finally:
                self.registry.release()
            raise

    def serve_forever(self) -> None:
        if self.server is None:
            raise HeadlessError("headless instance has not started")
        if self._serving:
            raise HeadlessError("headless instance is already serving")
        self._serving = True
        self._serving_thread = threading.get_ident()
        try:
            self.server.serve_forever(poll_interval=0.2)
        finally:
            self._serving = False
            self._serving_thread = None

    def request_stop(self) -> None:
        """Ask a serving instance to stop from another thread."""

        if self.server is not None and self._serving:
            if self._serving_thread == threading.get_ident():
                raise HeadlessError(
                    "the serving thread cannot synchronously stop itself"
                )
            self.server.shutdown()

    def close(self) -> None:
        server = self.server
        self.server = None
        self.descriptor = None
        try:
            if server is not None:
                if self._serving and self._serving_thread != threading.get_ident():
                    server.shutdown()
                server.server_close()
        finally:
            self.registry.release()

    def __enter__(self) -> HeadlessInstance:
        self.start()
        return self

    def __exit__(
        self,
        _exception_type: type[BaseException] | None,
        _exception: BaseException | None,
        _traceback: Any,
    ) -> None:
        self.close()


class _StopRequested(Exception):
    """Internal signal-to-cleanup control flow."""


def run_headless(
    config: HeadlessConfig,
    *,
    server_factory: ServerFactory = LocalClientHttpServer,
) -> int:
    """Run a discoverable loopback server until interrupted."""

    previous_sigterm: Any = None
    installed_sigterm = False

    def request_cleanup(_signal_number: int, _frame: FrameType | None) -> None:
        raise _StopRequested

    try:
        if hasattr(signal, "SIGTERM"):
            previous_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, request_cleanup)
            installed_sigterm = True
    except (ValueError, OSError):
        # Signal handlers can only be installed by the main thread.
        installed_sigterm = False

    try:
        with HeadlessInstance(config, server_factory=server_factory) as instance:
            descriptor = instance.descriptor
            if descriptor is None:  # pragma: no cover - defensive invariant
                raise HeadlessError("headless descriptor was not published")
            print(f"Wobbegong Headless is ready at {descriptor.url}", flush=True)
            print(
                "Discovery is same-user and loopback-only; message state remains plaintext.",
                flush=True,
            )
            try:
                instance.serve_forever()
            except (KeyboardInterrupt, _StopRequested):
                print("Stopping Wobbegong Headless.", flush=True)
        return 0
    except _StopRequested:
        return 0
    except (HeadlessError, LocalClientError, OSError, RuntimeError, ValueError) as error:
        print(f"Wobbegong Headless could not start: {error}", file=sys.stderr)
        return 1
    finally:
        if installed_sigterm:
            signal.signal(signal.SIGTERM, previous_sigterm)


def discover(path: Path | None = None) -> DiscoveryDescriptor | None:
    """Convenience same-user lookup used by launchers and local tools."""

    return DiscoveryRegistry(path).discover()


__all__ = [
    "DISCOVERY_SCHEMA",
    "DiscoveryDescriptor",
    "DiscoveryRegistry",
    "HeadlessAlreadyRunningError",
    "HeadlessConfig",
    "HeadlessError",
    "HeadlessInstance",
    "LOOPBACK_HOST",
    "default_discovery_path",
    "discover",
    "run_headless",
]
