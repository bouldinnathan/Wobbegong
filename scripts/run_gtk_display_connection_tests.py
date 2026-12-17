#!/usr/bin/env python3
"""Source-only public-C-API GTK observation, never a product display launcher."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import resource
import select
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time

try:
    from . import run_wayland_connection_tests as connection
except ImportError:
    import run_wayland_connection_tests as connection

owned = connection.owned
FixtureError = owned.FixtureError
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "testing/gtk_display_connection/probe.c"
CASES = ("normal", "wrong-peer", "two-displays", "display-close", "path-replaced",
         "stalled", "environment")
CASE_NUMBER = {"wrong-peer": 1, "two-displays": 2, "display-close": 3}


def _tool(command: list[str], work: Path, name: str) -> bytes:
    child = None
    output = work / name
    with output.open("xb", buffering=0) as log:
        os.chmod(output, 0o600)
        try:
            child = subprocess.Popen(command, env={"PATH": "/usr/bin"}, cwd=ROOT,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            deadline = time.monotonic() + 30
            while owned._observe(child) is None:
                if time.monotonic() >= deadline or os.fstat(log.fileno()).st_size > 1024 * 1024:
                    raise FixtureError()
                time.sleep(0.01)
            connection._status(child, 0, deadline)
            if time.monotonic() >= deadline or os.fstat(log.fileno()).st_size > 1024 * 1024:
                raise FixtureError()
        finally:
            owned._stop(child)
    return output.read_bytes()


def _compile(work: Path, endpoint: Path, peer: int, case: str) -> Path:
    if (case not in CASES or type(peer) is not int or not 1 < peer < 2**31
            or endpoint != work / "display/wayland-0"):
        raise FixtureError()
    owned._prefix(str(work))
    try:
        flags = shlex.split(_tool(["/usr/bin/pkg-config", "--cflags", "--libs", "gtk4",
                                  "wayland-client"], work, "compiler-flags").decode("utf-8"))
    except ValueError:
        raise FixtureError() from None
    if not flags or len(flags) > 256 or any(len(flag) > 4096 or "\0" in flag or flag == "-I" for flag in flags):
        raise FixtureError()
    # Installed dependency headers are system headers, not this probe's source.
    # GTK's declaration macros contain extensions under strict ISO diagnostics.
    flags = [part for flag in flags for part in
             (["-isystem", flag[2:]] if flag.startswith("-I") else [flag])]
    binary = work / "gtk-display-probe"
    command = ["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-Wconversion", "-Wpedantic", "-Wformat=2", "-fstack-protector-strong",
               "-Wl,-z,relro,-z,now", f'-DWBG_SOCKET="{endpoint}"',
               f"-DWBG_PEER={peer}", f"-DWBG_CASE={CASE_NUMBER.get(case, 0)}",
               str(SOURCE), "-o", str(binary), *flags]
    _tool(command, work, "compile-output")
    return binary


def _spawn(binary: Path, case: str) -> subprocess.Popen:
    if case not in CASES:
        raise FixtureError()
    # These two fixed-byte fixture pipes are NOT the four-pipe GUI bootstrap.
    return subprocess.Popen([str(binary)], cwd="/",
        env={"WAYLAND_DISPLAY": "invalid"} if case == "environment" else {},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        close_fds=True, start_new_session=True, bufsize=0)


def _observed(child: subprocess.Popen, deadline: float) -> None:
    while True:
        if time.monotonic() >= deadline or owned._observe(child) is not None:
            raise FixtureError()
        if select.select([child.stdout], [], [], 0.01)[0]:
            if os.read(child.stdout.fileno(), 2) != b"O" or time.monotonic() >= deadline:
                raise FixtureError()
            return


def _finish(child: subprocess.Popen, expected: int, deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise FixtureError()
    connection._status(child, expected, deadline)
    remaining = deadline - time.monotonic()
    if (remaining <= 0 or not select.select([child.stdout], [], [], min(0.1, remaining))[0]
            or os.read(child.stdout.fileno(), 2) != b"" or time.monotonic() >= deadline):
        raise FixtureError()


def _limits(child: subprocess.Popen) -> None:
    if owned._observe(child) is not None:
        raise FixtureError()
    for kind, cap in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 2),
                      (resource.RLIMIT_AS, 1024 * 1024 * 1024), (resource.RLIMIT_NOFILE, 128)):
        soft, hard = resource.prlimit(child.pid, kind)
        if not 0 <= soft == hard <= cap:
            raise FixtureError()


def _cleanup(child: subprocess.Popen | None, compositor: subprocess.Popen | None) -> None:
    try:
        connection._stop_pair(child, compositor)
    finally:
        if child is not None:
            try:
                child.stdin.close()
            finally:
                child.stdout.close()


def _native(work: Path, prefix: Path, case: str) -> None:
    runtime = work / "display"
    runtime.mkdir(mode=0o700)
    endpoint = runtime / "wayland-0"
    compositor = child = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as decoy:
        try:
            command, environment = owned._commands(prefix, runtime)
            compositor = subprocess.Popen(command, env=environment, cwd="/", stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
            owned._ready(compositor, endpoint, time.monotonic() + 5)
            binary = _compile(work, endpoint, compositor.pid, case)
            if owned._observe(compositor) is not None:
                raise FixtureError()
            deadline = time.monotonic() + 5
            child = _spawn(binary, case)
            if case == "environment":
                _finish(child, 71, deadline)
            else:
                _observed(child, deadline)
                _limits(child)
                if owned._observe(compositor) is not None:
                    raise FixtureError()
                if case == "path-replaced":
                    endpoint.rename(runtime / "original-display")
                    decoy.bind(str(endpoint))
                    decoy.listen(1)
                    decoy.setblocking(False)
                if os.write(child.stdin.fileno(), b"C") != 1:
                    raise FixtureError()
                child.stdin.close()
                _finish(child, 0, deadline)
                if case == "path-replaced" and select.select([decoy], [], [], 0)[0]:
                    raise FixtureError()
            if owned._observe(compositor) is not None:
                raise FixtureError()
        finally:
            _cleanup(child, compositor)


def _stalled(work: Path) -> None:
    runtime = work / "display"
    runtime.mkdir(mode=0o700)
    endpoint = runtime / "wayland-0"
    child = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(str(endpoint))
        server.listen(1)
        server.settimeout(2)
        binary = _compile(work, endpoint, os.getpid(), "stalled")
        try:
            deadline = time.monotonic() + 5
            child = _spawn(binary, "stalled")
            with server.accept()[0] as stream:
                stream.settimeout(1)
                if not stream.recv(16):
                    raise FixtureError()
                observed_at = time.monotonic()
                # Observe actual GTK protocol output, then a fixed one-second
                # stall. This is a parent test deadline, not a toolkit deadline.
                while time.monotonic() < observed_at + 1:
                    if (time.monotonic() >= deadline or owned._observe(child) is not None
                            or select.select([child.stdout], [], [], 0.01)[0]):
                        raise FixtureError()
                _limits(child)
                if time.monotonic() >= deadline:
                    raise FixtureError()
                os.kill(child.pid, signal.SIGKILL)
                _finish(child, -signal.SIGKILL, deadline)
        finally:
            _cleanup(child, None)


def run(case: str, prefix: Path | None) -> dict:
    if (case not in CASES or sys.platform != "linux" or os.getuid() == 0
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or (case != "stalled" and prefix is None)):
        raise FixtureError()
    work = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-connection.", dir="/tmp"))
    if case == "stalled":
        _stalled(work)
    else:
        _native(work, prefix, case)
    return {"case": case, "passed": True, "gtk_connection_observed": case not in ("stalled", "environment"),
            "window_mapped": False, "production_display_authorized": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--weston-prefix", type=owned._prefix)
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.case, args.weston_prefix), sort_keys=True))
        return 0
    except (FixtureError, OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"case": args.case, "passed": False,
                          "production_display_authorized": False}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
