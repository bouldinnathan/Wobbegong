"""Headless service supervisor with optional safe GitHub update staging.

This is a separate entry point from :mod:`wobbegong_local.server`.  Starting
the ordinary Discord-like local client therefore never enables outbound update
traffic.  When an explicit repository and exact ZIP asset are configured, a
background worker checks immutable GitHub releases and stages verified opaque
bytes; it has no activation or execution capability.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import FrameType
from typing import Any, Protocol

from .headless import (
    DiscoveryRegistry,
    HeadlessConfig,
    HeadlessError,
    HeadlessInstance,
)
from .models import LocalClientError
from .server import LocalClientHttpServer, _default_state_path, _parse_port
from .store import LocalClientStore
from .updater import (
    ActivationStatus,
    GitHubUpdater,
    LOCK_FILE,
    SCHEDULE_FILE,
    UpdateCheckResult,
    UpdateCheckStatus,
    UpdateError,
    UpdatePolicy,
)


LOCAL_SOURCE_VERSION = "0.1.0"
DEFAULT_UPDATE_POLL_SECONDS = 60.0
MAX_UPDATE_POLL_SECONDS = 300.0


class _Updater(Protocol):
    @property
    def activation_status(self) -> object:
        """Return the fail-closed activation decision."""

    def check_for_update(self, *, force: bool = False) -> UpdateCheckResult:
        """Check one scheduled release."""

    def download_and_stage(self, candidate: object) -> object:
        """Download and stage an opaque candidate."""

    def cancel(self) -> None:
        """Request cooperative shutdown of an in-flight operation."""


UpdaterFactory = Callable[[UpdatePolicy], _Updater]


@dataclass(frozen=True, slots=True)
class SupervisorConfig:
    """Configuration for the headless server and optional updater worker."""

    headless: HeadlessConfig
    update_policy: UpdatePolicy | None = None
    update_poll_seconds: float = DEFAULT_UPDATE_POLL_SECONDS

    def __post_init__(self) -> None:
        if not isinstance(self.headless, HeadlessConfig):
            raise ValueError("headless must be a HeadlessConfig")
        if self.update_policy is not None and not isinstance(
            self.update_policy, UpdatePolicy
        ):
            raise ValueError("update_policy must be an UpdatePolicy or None")
        if (
            isinstance(self.update_poll_seconds, bool)
            or not isinstance(self.update_poll_seconds, (int, float))
            or not 0 < self.update_poll_seconds <= MAX_UPDATE_POLL_SECONDS
        ):
            raise ValueError("update_poll_seconds is outside its accepted bound")
        if self.update_poll_seconds != self.update_poll_seconds:
            raise ValueError("update_poll_seconds is outside its accepted bound")


def default_update_state_directory() -> Path:
    """Return the platform-native private updater directory."""

    return Path(os.fspath(_default_state_path())).parent / "updates"


def _semantic_path_key(path: Path) -> tuple[str, ...]:
    return tuple(
        unicodedata.normalize("NFC", os.path.normcase(part)).casefold()
        for part in path.parts
    )


def _validate_component_isolation(config: SupervisorConfig) -> None:
    """Reject updater/client artifact aliases before either component mutates."""

    policy = config.update_policy
    if policy is None:
        return
    selected_state = (
        config.headless.state_path
        if config.headless.state_path is not None
        else Path(os.fspath(_default_state_path()))
    )
    state_path = LocalClientStore._normalize_path(selected_state)
    registry = DiscoveryRegistry(config.headless.discovery_path)
    client_artifacts = (
        state_path,
        state_path.parent / f".{state_path.name}.lock",
        registry.path,
        registry.lock_path,
    )
    update_root = Path(policy.state_directory).resolve(strict=False)
    update_artifacts = (
        update_root,
        update_root / LOCK_FILE,
        update_root / SCHEDULE_FILE,
        update_root / "staged",
    )
    client_keys = {_semantic_path_key(path) for path in client_artifacts}
    update_keys = {_semantic_path_key(path) for path in update_artifacts}
    if client_keys & update_keys:
        raise ValueError("updater and messaging artifacts must use distinct paths")
    update_root_key = _semantic_path_key(update_root)
    if any(
        _semantic_path_key(path)[: len(update_root_key)] == update_root_key
        for path in client_artifacts
    ):
        raise ValueError("messaging artifacts must not live in the updater directory")


class AutomaticUpdateWorker:
    """Periodic, stoppable update checker that can stage but never activate."""

    def __init__(
        self,
        updater: _Updater,
        *,
        poll_seconds: float = DEFAULT_UPDATE_POLL_SECONDS,
        clock_ms: Callable[[], int] | None = None,
        output: Callable[[str], None] | None = None,
        error_output: Callable[[str], None] | None = None,
    ) -> None:
        if (
            isinstance(poll_seconds, bool)
            or not isinstance(poll_seconds, (int, float))
            or not 0 < poll_seconds <= MAX_UPDATE_POLL_SECONDS
            or poll_seconds != poll_seconds
        ):
            raise ValueError("update poll interval is invalid")
        self._updater = updater
        self._poll_seconds = float(poll_seconds)
        self._clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._output = output or (lambda message: print(message, flush=True))
        self._error_output = error_output or (
            lambda message: print(message, file=sys.stderr, flush=True)
        )
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False

    def start(self) -> None:
        if self._started:
            raise RuntimeError("automatic updater has already started")
        self._started = True
        thread = threading.Thread(
            target=self._run,
            name="wobbegong-update-stager",
            daemon=False,
        )
        self._thread = thread
        thread.start()

    def stop(self, *, timeout: float | None = None) -> None:
        if timeout is None:
            policy = getattr(self._updater, "policy", None)
            request_timeout = getattr(policy, "request_timeout_seconds", 20.0)
            if (
                isinstance(request_timeout, bool)
                or not isinstance(request_timeout, (int, float))
                or not 0 < request_timeout <= 120
            ):
                request_timeout = 20.0
            timeout = float(request_timeout) + 5.0
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0 <= timeout <= 125
            or timeout != timeout
        ):
            raise ValueError("update stop timeout is invalid")
        self._stop.set()
        thread = self._thread
        cancel = getattr(self._updater, "cancel", None)
        cancel_failed = False
        if callable(cancel):
            try:
                cancel()
            except Exception:
                cancel_failed = True
        if thread is threading.current_thread():
            raise RuntimeError("automatic updater cannot join its own worker thread")
        if thread is not None:
            thread.join(timeout=timeout)
            if thread.is_alive():
                raise RuntimeError("automatic updater did not stop within its bound")
        self._thread = None
        if cancel_failed:
            raise RuntimeError("automatic updater cancellation failed")

    def run_once(self) -> UpdateCheckResult | None:
        """Run one iteration; exposed for deterministic socket-free tests."""

        try:
            result = self._updater.check_for_update()
            if result.status is UpdateCheckStatus.UPDATE_AVAILABLE:
                candidate = result.candidate
                if candidate is None:
                    raise RuntimeError("updater returned an empty update candidate")
                self._updater.download_and_stage(candidate)
                decision = self._updater.activation_status
                status = getattr(decision, "status", None)
                allowed = getattr(decision, "allowed", None)
                if status is not ActivationStatus.DISABLED_UNANCHORED or allowed is not False:
                    raise RuntimeError("updater activation boundary unexpectedly opened")
                version = getattr(candidate, "version", "unknown")
                self._output(
                    f"Wobbegong update {version} is staged; automatic activation is disabled."
                )
            return result
        except UpdateError as error:
            self._error_output(
                f"Wobbegong update check was deferred: {error.__class__.__name__}."
            )
            return None

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                result = self.run_once()
            except BaseException as error:
                self._error_output(
                    "Wobbegong automatic update staging stopped after an internal "
                    f"{error.__class__.__name__}."
                )
                return
            delay = self._poll_seconds
            if result is not None:
                now_ms = self._clock_ms()
                if isinstance(now_ms, int) and not isinstance(now_ms, bool):
                    due_seconds = max(1.0, (result.next_check_ms - now_ms) / 1_000)
                    delay = min(delay, due_seconds)
            self._stop.wait(delay)


class _SupervisorStop(Exception):
    """Internal signal-to-cleanup control flow."""


def run_supervised(
    config: SupervisorConfig,
    *,
    server_factory: Callable[..., LocalClientHttpServer] = LocalClientHttpServer,
    updater_factory: UpdaterFactory = GitHubUpdater,
) -> int:
    """Run the headless loopback server and optional update-staging worker."""

    previous_sigterm: Any = None
    installed_sigterm = False
    worker: AutomaticUpdateWorker | None = None

    def request_cleanup(_signal_number: int, _frame: FrameType | None) -> None:
        raise _SupervisorStop

    try:
        _validate_component_isolation(config)
    except (HeadlessError, LocalClientError, OSError, RuntimeError, ValueError) as error:
        print(f"Wobbegong Headless could not start: {error}", file=sys.stderr)
        return 1

    try:
        if hasattr(signal, "SIGTERM"):
            previous_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, request_cleanup)
            installed_sigterm = True
    except (ValueError, OSError):
        installed_sigterm = False

    status = 0
    try:
        with HeadlessInstance(config.headless, server_factory=server_factory) as instance:
            descriptor = instance.descriptor
            if descriptor is None:  # pragma: no cover - defensive invariant
                raise HeadlessError("headless descriptor was not published")
            print(f"Wobbegong Headless is ready at {descriptor.url}", flush=True)
            print(
                "Discovery is same-user and loopback-only; message state remains plaintext.",
                flush=True,
            )
            if config.update_policy is not None:
                updater = updater_factory(config.update_policy)
                decision = updater.activation_status
                if (
                    getattr(decision, "status", None)
                    is not ActivationStatus.DISABLED_UNANCHORED
                    or getattr(decision, "allowed", None) is not False
                ):
                    raise RuntimeError("updater activation boundary unexpectedly opened")
                worker = AutomaticUpdateWorker(
                    updater,
                    poll_seconds=config.update_poll_seconds,
                )
                worker.start()
                print(
                    "Automatic immutable-release checks are active; verified ZIPs are "
                    "staged but never executed.",
                    flush=True,
                )
            try:
                instance.serve_forever()
            except (KeyboardInterrupt, _SupervisorStop):
                print("Stopping Wobbegong Headless.", flush=True)
    except _SupervisorStop:
        pass
    except (HeadlessError, LocalClientError, OSError, RuntimeError, ValueError) as error:
        print(f"Wobbegong Headless could not start: {error}", file=sys.stderr)
        status = 1
    finally:
        try:
            if worker is not None:
                try:
                    worker.stop()
                except RuntimeError:
                    print(
                        "Wobbegong automatic update staging did not stop cleanly.",
                        file=sys.stderr,
                    )
                    status = 1
        finally:
            if installed_sigterm:
                signal.signal(signal.SIGTERM, previous_sigterm)
    return status


def _repository(value: str) -> tuple[str, str]:
    parts = value.split("/")
    if len(parts) != 2 or not all(parts):
        raise argparse.ArgumentTypeError("repository must be exactly OWNER/REPO")
    return parts[0], parts[1]


def _update_interval(value: str) -> int:
    try:
        seconds = int(value, 10)
    except ValueError as error:
        raise argparse.ArgumentTypeError("update interval must be an integer") from error
    if not 900 <= seconds <= 7 * 24 * 60 * 60:
        raise argparse.ArgumentTypeError(
            "update interval must be between 900 and 604800 seconds"
        )
    return seconds


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run or discover the loopback-only Wobbegong headless service.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    serve = subparsers.add_parser(
        "serve",
        help="run the discoverable headless server",
    )
    serve.add_argument(
        "--port",
        type=_parse_port,
        default=0,
        help="numeric IPv4 loopback port (default: choose an available port)",
    )
    serve.add_argument("--state", type=Path, default=None, help="local message state")
    serve.add_argument(
        "--discovery-file",
        type=Path,
        default=None,
        help="private same-user discovery descriptor",
    )
    serve.add_argument(
        "--update-repository",
        type=_repository,
        default=None,
        metavar="OWNER/REPO",
        help="explicit GitHub repository for automatic immutable-release checks",
    )
    serve.add_argument(
        "--update-asset",
        default=None,
        metavar="FILE.zip",
        help="exact release ZIP asset name",
    )
    serve.add_argument(
        "--current-version",
        default=LOCAL_SOURCE_VERSION,
        help=f"running source SemVer (default: {LOCAL_SOURCE_VERSION})",
    )
    serve.add_argument(
        "--update-directory",
        type=Path,
        default=None,
        help="private update schedule/staging directory",
    )
    serve.add_argument(
        "--update-interval",
        type=_update_interval,
        default=6 * 60 * 60,
        metavar="SECONDS",
        help="GitHub check interval, 900..604800 (default: 21600)",
    )
    lookup = subparsers.add_parser(
        "discover",
        help="print the live same-user loopback URL",
    )
    lookup.add_argument(
        "--discovery-file",
        type=Path,
        default=None,
        help="private same-user discovery descriptor",
    )
    return parser


def _serve_config(parsed: argparse.Namespace, parser: argparse.ArgumentParser) -> SupervisorConfig:
    if (parsed.update_repository is None) != (parsed.update_asset is None):
        parser.error("--update-repository and --update-asset must be used together")
    headless = HeadlessConfig(
        state_path=parsed.state,
        discovery_path=parsed.discovery_file,
        port=parsed.port,
    )
    policy = None
    if parsed.update_repository is not None:
        owner, repository = parsed.update_repository
        policy = UpdatePolicy(
            owner=owner,
            repository=repository,
            asset_name=parsed.update_asset,
            current_version=parsed.current_version,
            state_directory=(
                parsed.update_directory
                if parsed.update_directory is not None
                else default_update_state_directory()
            ),
            check_interval_ms=parsed.update_interval * 1_000,
        )
    return SupervisorConfig(headless=headless, update_policy=policy)


def main(arguments: list[str] | None = None) -> int:
    """CLI entry point for source-tree headless launchers."""

    parser = _parser()
    parsed = parser.parse_args(arguments)
    if parsed.command == "discover":
        try:
            descriptor = DiscoveryRegistry(parsed.discovery_file).discover()
        except HeadlessError as error:
            print(f"Wobbegong discovery failed: {error}", file=sys.stderr)
            return 1
        if descriptor is None:
            print("No live Wobbegong Headless instance was discovered.", file=sys.stderr)
            return 1
        print(descriptor.url)
        return 0
    try:
        config = _serve_config(parsed, parser)
    except (ValueError, UpdateError) as error:
        parser.error(str(error))
    return run_supervised(config)


__all__ = [
    "AutomaticUpdateWorker",
    "LOCAL_SOURCE_VERSION",
    "SupervisorConfig",
    "default_update_state_directory",
    "main",
    "run_supervised",
]


if __name__ == "__main__":
    raise SystemExit(main())
