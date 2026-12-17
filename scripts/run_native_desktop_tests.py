#!/usr/bin/env python3
"""Observe one operator-driven desktop event with disposable native custody.

Run only in a prepared, dedicated graphical test login. This runner never locks,
idles, suspends, resumes, unlocks or reconfigures the OS. It never uses a fixture
as native evidence and never enables production. Sleep notifications are not
independent proof of physical suspension or human reauthentication.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time


# Exact adjacent trusted source, including when the private child uses -I.
_SPEC = importlib.util.spec_from_file_location(
    "_wobbegong_desktop_custody_owner", Path(__file__).with_name("run_native_custody_tests.py")
)
assert _SPEC is not None and _SPEC.loader is not None
custody = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(custody)

ROOT = Path(__file__).resolve().parent.parent
CASES = ("application-idle", "session-lock", "os-idle", "sleep-cycle")
PREFIX = "integration_evidence::first_device::native_custody::lifecycle::logind::desktop_tests::"
PROBE = "native_desktop_startup_probe"
CASE_TEST = "native_desktop_custody_case"
CASE_MARKERS = (
    b"NATIVE_DESKTOP_CASE_READY", b"NATIVE_DESKTOP_CUSTODY_RELEASED",
    b"NATIVE_DESKTOP_EXPLICIT_UNLOCK_REQUIRED", b"NATIVE_DESKTOP_CASE_OK",
)
PROBE_MARKERS = (b"NATIVE_DESKTOP_STARTUP_OK",)
MAX_OUTPUT = 2 * 1024 * 1024
MAX_LINE = 4096
BUILD_LIMIT = 15 * 60
TEST_LIMIT = 11 * 60


def _fail(code: str) -> int:
    print(code, flush=True)
    return 1


def _command(test: str | None, offline: bool) -> list[str]:
    if test not in (None, PROBE, CASE_TEST):
        raise ValueError("invalid fixed desktop test")
    command = ["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint",
               "--features", "native-linux-integration-evidence", "--lib"]
    if offline:
        command.append("--offline")
    if test is None:
        command.append("--no-run")
    else:
        command.extend(["--", "--ignored", "--exact", PREFIX + test,
                        "--test-threads=1", "--nocapture"])
    return command


class _Markers:
    """Bounded exact-line/order oracle; never print arbitrary child output."""

    def __init__(self, expected: tuple[bytes, ...]):
        self.expected = expected
        self.index = 0
        self.total = 0
        self.pending = b""

    def feed(self, chunk: bytes) -> None:
        self.total += len(chunk)
        if self.total > MAX_OUTPUT:
            raise ValueError("desktop output limit")
        self.pending += chunk
        while b"\n" in self.pending:
            line, self.pending = self.pending.split(b"\n", 1)
            if len(line) > MAX_LINE:
                raise ValueError("desktop line limit")
            if line.startswith(b"NATIVE_DESKTOP_"):
                if self.index >= len(self.expected) or line != self.expected[self.index]:
                    raise ValueError("desktop marker order")
                self.index += 1
                if self.index < len(self.expected):
                    print(line.decode("ascii"), flush=True)
        if len(self.pending) > MAX_LINE:
            raise ValueError("desktop partial line limit")

    def complete(self) -> bool:
        # Marker lines must be newline-terminated; other trailing text is also
        # rejected so truncation cannot be mistaken for a complete transcript.
        return not self.pending and self.index == len(self.expected)


def _run_test(test: str, offline: bool, env: dict[str, str]) -> bool:
    expected = PROBE_MARKERS if test == PROBE else CASE_MARKERS
    oracle = _Markers(expected)
    deadline = time.monotonic() + (60 if test == PROBE else TEST_LIMIT)
    process = None
    try:
        process = subprocess.Popen(_command(test, offline), cwd=ROOT, env=env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
        assert process.stdout is not None
        with process.stdout, selectors.DefaultSelector() as selector:
            os.set_blocking(process.stdout.fileno(), False)
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                if time.monotonic() >= deadline:
                    return False
                if not selector.select(min(0.25, max(0, deadline - time.monotonic()))):
                    continue
                chunk = os.read(process.stdout.fileno(), 8192)
                if not chunk:
                    break
                oracle.feed(chunk)
        passed = process.wait(timeout=5) == 0 and oracle.complete()
        if passed:
            print(expected[-1].decode("ascii"), flush=True)
        return passed
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)


def _environment(root: Path, selected: str) -> dict[str, str]:
    if selected not in CASES:
        raise ValueError("invalid desktop case")
    env = custody._private_env(root, root / "tests")
    # Do not inherit fault/phase controls into either fixed desktop executable.
    for name in tuple(env):
        if name.startswith(("WOBBEGONG_RUN_", "WOBBEGONG_NATIVE_", "WOBBEGONG_SERVICE_CRASH_")):
            env.pop(name, None)
    env.update({"WOBBEGONG_RUN_NATIVE_DESKTOP_TEST": "1",
                "WOBBEGONG_NATIVE_DESKTOP_CASE": selected,
                "WOBBEGONG_NATIVE_TEST_ROOT": str(root / "tests")})
    return env


def _build(offline: bool) -> bool:
    """Bound and reap the owned build group without releasing its leader early."""
    process = subprocess.Popen(_command(None, offline), cwd=ROOT,
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        custody._wait_unreaped(process.pid, BUILD_LIMIT)
    finally:
        # No Popen.poll()/wait() before this signal: the unreaped leader still
        # reserves its PID/PGID. Never signal the operator's process group.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        result = process.wait(timeout=5)
    return result == 0


def _child(root: Path, selected: str, offline: bool) -> int:
    if selected not in CASES or not custody._validate_child_paths(
        root, root / "tests", root / "runtime", root / "private-marker"
    ):
        return _fail("NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED")
    if (os.environ.get("WOBBEGONG_RUN_NATIVE_DESKTOP_TEST") != "1"
            or os.environ.get("WOBBEGONG_NATIVE_DESKTOP_CASE") != selected
            or "WOBBEGONG_NATIVE_CUSTODY_FIXTURE" in os.environ):
        return _fail("NATIVE_DESKTOP_OPT_IN_REQUIRED")
    test_env = _environment(root, selected)
    # _validate_child_paths has already matched this exact runner-owned socket;
    # retain it after clearing ambient/fault flags again at the child boundary.
    test_env["DBUS_SESSION_BUS_ADDRESS"] = os.environ["DBUS_SESSION_BUS_ADDRESS"]
    # The actual Rust caller binds to fixed system login1 before any private
    # keyring starts or identity exists. Display/session environment is not a
    # substitute for admission. No unshare, session selector or bus override.
    if not _run_test(PROBE, offline, test_env):
        return _fail("NATIVE_DESKTOP_CALLER_REFUSED")
    daemon, gdbus = custody._which("gnome-keyring-daemon"), custody._which("gdbus")
    if daemon is None or gdbus is None:
        return _fail("NATIVE_DESKTOP_REQUIRED_TOOL_MISSING")
    control = root / "runtime" / "keyring-control"
    process = None
    try:
        control.mkdir(mode=0o700)
        if not custody._private_directory(control, root):
            return _fail("NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED")
        process = subprocess.Popen(
            [daemon, "--foreground", "--unlock", "--components=secrets",
             f"--control-directory={control}"], stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=test_env)
        assert process.stdin is not None
        process.stdin.write(b"wobbegong-disposable-custody-password\n")
        process.stdin.close()
        if not custody._wait_for_secret_service(gdbus):
            return _fail("NATIVE_DESKTOP_PRIVATE_KEYRING_NOT_READY")
        if not _run_test(CASE_TEST, offline, test_env):
            return _fail("NATIVE_DESKTOP_CASE_FAILED")
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return _fail("NATIVE_DESKTOP_PRIVATE_STAGE_FAILED")
    finally:
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-desktop", action="store_true",
                        help="explicitly confirm this is a dedicated disposable graphical test login")
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--internal-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux") or not args.disposable_desktop:
        return _fail("NATIVE_DESKTOP_OPT_IN_REQUIRED")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        return _fail("NATIVE_DESKTOP_CHILD_POLICY_REFUSED")
    if args.internal_child:
        if args.root is None:
            return _fail("NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED")
        return _child(args.root, args.case, args.offline)
    if args.root is not None:
        return _fail("NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED")
    if any(custody._which(tool) is None for tool in (
        "cargo", "dbus-run-session", "gdbus", "gnome-keyring-daemon"
    )):
        return _fail("NATIVE_DESKTOP_REQUIRED_TOOL_MISSING")
    try:
        # Build once before the bounded interactive case; no remote downloads
        # when --offline is specified. Raw build diagnostics are not emitted.
        if not _build(args.offline):
            return _fail("NATIVE_DESKTOP_BUILD_FAILED")
        with tempfile.TemporaryDirectory(prefix="wobbegong-native-desktop-") as temporary:
            root = Path(temporary)
            for name in ("data", "config", "cache", "state", "runtime", "tests"):
                (root / name).mkdir(mode=0o700)
            marker = root / "private-marker"
            marker.write_text(custody.MARKER_TEXT, encoding="ascii")
            marker.chmod(0o600)
            bus_config = custody._write_bus_config(root)
            command = [custody._which("dbus-run-session"), f"--config-file={bus_config}", "--",
                       sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                       "--internal-child", "--disposable-desktop", "--case", args.case,
                       "--root", str(root)]
            if args.offline:
                command.append("--offline")
            result = custody._run_private_group(command, _environment(root, args.case))
            if result != 0:
                return _fail("NATIVE_DESKTOP_RUN_FAILED")
        # Only the outer owner can confirm group and disposable-state cleanup.
        # CASE_OK alone is not a completed runner result.
        print("NATIVE_DESKTOP_RUN_OK", flush=True)
        return 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return _fail("NATIVE_DESKTOP_RUN_FAILED")


if __name__ == "__main__":
    raise SystemExit(main())
