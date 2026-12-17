#!/usr/bin/env python3
"""Isolated GTK inherited-socket experiment, never an application launcher."""
from __future__ import annotations

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

try:
    from . import run_gtk_display_connection_tests as previous
except ImportError:
    import run_gtk_display_connection_tests as previous

owned = previous.owned
FixtureError = owned.FixtureError
ROOT = previous.ROOT
SOURCE = ROOT / "testing/gtk_inherited_display/probe.c"
CASES = ("normal", "path-replaced", "missing-fd", "wrong-type", "extra-fd",
         "environment", "negative-selector", "raw-negative-fallback", "stalled")
REJECTED = ("missing-fd", "wrong-type", "extra-fd", "environment", "negative-selector")


def _environment(descriptor: int, case: str) -> dict[str, str]:
    if type(descriptor) is not int or not 3 <= descriptor < 64 or case not in CASES:
        raise FixtureError()
    value = "-1" if case in ("negative-selector", "raw-negative-fallback") else str(descriptor)
    environment = {"WAYLAND_SOCKET": value, "GSK_RENDERER": "cairo"}
    if case == "environment":
        environment["WAYLAND_DISPLAY"] = "forbidden"
    return environment


def _compile(work: Path, peer: int, descriptor: int, case: str) -> Path:
    _environment(descriptor, case)
    if type(peer) is not int or not 1 < peer < 2**31:
        raise FixtureError()
    owned._prefix(str(work))
    flags = shlex.split(previous._tool(
        ["/usr/bin/pkg-config", "--cflags", "--libs", "gtk4", "wayland-client"],
        work, "compiler-flags").decode("utf-8"))
    if not flags or len(flags) > 256 or any(len(flag) > 4096 or "\0" in flag or flag == "-I" for flag in flags):
        raise FixtureError()
    flags = [part for flag in flags for part in
             (["-isystem", flag[2:]] if flag.startswith("-I") else [flag])]
    binary = work / "gtk-inherited-probe"
    endpoint = work / "display/wayland-0"
    case_number = 1 if case == "raw-negative-fallback" else 0
    command = ["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-Wconversion", "-Wpedantic", "-Wformat=2", "-fstack-protector-strong",
               "-Wl,-z,relro,-z,now", f'-DWBG_SOCKET="{endpoint}"',
               f"-DWBG_PEER={peer}", f"-DWBG_FD={descriptor}", f"-DWBG_CASE={case_number}",
               str(SOURCE), "-o", str(binary), *flags]
    previous._tool(command, work, "compile-output")
    return binary


def _spawn(binary: Path, descriptor: int, case: str, extra: int | None = None):
    environment = _environment(descriptor, case)
    descriptors = () if case == "missing-fd" else (descriptor,)
    if case == "extra-fd":
        if type(extra) is not int or extra <= 2 or extra == descriptor:
            raise FixtureError()
        descriptors += (extra,)
    elif extra is not None:
        raise FixtureError()
    # This separate C fixture is NOT the application's empty-environment entry.
    # A numeric descriptor selector and fixed software-renderer configuration
    # study GTK's existing behavior under the probe's resource ceiling. Neither
    # is an ambient choice; no application/public-key bootstrap is extended.
    return subprocess.Popen([str(binary)], cwd="/", env=environment,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        pass_fds=descriptors, close_fds=True, start_new_session=True, bufsize=0)


def _observed(child, expected: bytes, deadline: float, decoy=None) -> None:
    if expected not in (b"O", b"F"):
        raise FixtureError()
    while True:
        if time.monotonic() >= deadline or owned._observe(child) is not None:
            raise FixtureError()
        descriptors = [child.stdout] + ([decoy] if decoy is not None else [])
        ready = select.select(descriptors, [], [], .01)[0]
        if decoy is not None and decoy in ready:
            raise FixtureError()
        if child.stdout in ready:
            if os.read(child.stdout.fileno(), 2) != expected or time.monotonic() >= deadline:
                raise FixtureError()
            return


def _native(work: Path, prefix: Path, case: str) -> None:
    runtime = work / "display"
    runtime.mkdir(mode=0o700)
    endpoint = runtime / "wayland-0"
    child = compositor = None
    with contextlib.ExitStack() as stack:
        stream = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        decoy = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        try:
            command, environment = owned._commands(prefix, runtime)
            compositor = subprocess.Popen(command, cwd="/", env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            owned._ready(compositor, endpoint, time.monotonic() + 5)
            stream.settimeout(2)
            stream.connect(str(endpoint))
            stream.settimeout(None)
            if struct.unpack("3i", stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)) != (
                    compositor.pid, os.getuid(), os.getgid()):
                raise FixtureError()
            descriptor, extra = stream.fileno(), None
            to_close = [stream]
            if case == "wrong-type":
                read, write = os.pipe()
                read = stack.enter_context(os.fdopen(read, "rb", buffering=0))
                write = stack.enter_context(os.fdopen(write, "wb", buffering=0))
                descriptor = read.fileno()
                to_close += [read, write]
            if case == "extra-fd":
                alias = stack.enter_context(os.fdopen(os.dup(descriptor), "rb", buffering=0))
                extra = alias.fileno()
                to_close.append(alias)
            binary = _compile(work, compositor.pid, descriptor, case)
            if owned._observe(compositor) is not None:
                raise FixtureError()
            if case == "path-replaced":
                endpoint.rename(runtime / "original-display")
                decoy.bind(str(endpoint))
                decoy.listen(1)
                decoy.setblocking(False)
            deadline = time.monotonic() + 5
            child = _spawn(binary, descriptor, case, extra)
            for value in to_close:
                value.close()  # Retire every parent alias immediately after exec.
            if case in REJECTED:
                previous._finish(child, 72, deadline)
            else:
                _observed(child, b"F" if case == "raw-negative-fallback" else b"O",
                          deadline, decoy if case == "path-replaced" else None)
                previous._limits(child)
                if owned._observe(compositor) is not None:
                    raise FixtureError()
                if os.write(child.stdin.fileno(), b"C") != 1:
                    raise FixtureError()
                child.stdin.close()
                previous._finish(child, 0, deadline)
            if case == "path-replaced" and select.select([decoy], [], [], 0)[0]:
                raise FixtureError()
            if owned._observe(compositor) is not None:
                raise FixtureError()
        finally:
            previous._cleanup(child, compositor)


def _drain_eof(server, deadline: float) -> None:
    # Buffered GTK requests may precede EOF; consume only a fixed ceiling.
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FixtureError()
        server.settimeout(remaining)
        data = server.recv(4096)
        if time.monotonic() >= deadline:
            raise FixtureError()
        if not data:
            return
        total += len(data)
        if total > 65536:
            raise FixtureError()


def _stalled(work: Path) -> None:
    child = None
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with client, server:
        binary = _compile(work, os.getpid(), client.fileno(), "stalled")
        deadline = time.monotonic() + 5
        try:
            child = _spawn(binary, client.fileno(), "stalled")
            client.close()
            server.settimeout(1)
            if not server.recv(16):
                raise FixtureError()
            observed_at = time.monotonic()
            while time.monotonic() < observed_at + 1:
                if (time.monotonic() >= deadline or owned._observe(child) is not None
                        or select.select([child.stdout], [], [], .01)[0]):
                    raise FixtureError()
            previous._limits(child)
            if time.monotonic() >= deadline:
                raise FixtureError()
            os.kill(child.pid, signal.SIGKILL)  # Our exact unreaped owned child only.
            previous._finish(child, -signal.SIGKILL, deadline)
            _drain_eof(server, deadline)
        finally:
            previous._cleanup(child, None)


def run(case: str, prefix: Path | None) -> dict:
    if (case not in CASES or sys.platform != "linux" or os.getuid() == 0
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or (case != "stalled" and prefix is None)):
        raise FixtureError()
    work = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-inherited.", dir="/tmp"))
    reported = previous._tool(["/usr/bin/pkg-config", "--modversion", "gtk4", "wayland-client"],
                              work, "reported-versions").decode("ascii").splitlines()
    if len(reported) != 2 or not all(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", value) for value in reported):
        raise FixtureError()
    if case == "stalled":
        _stalled(work)
    else:
        _native(work, prefix, case)
    return {"case": case, "passed": True, "inherited_display_adopted": case in ("normal", "path-replaced"),
            "window_mapped": case in ("normal", "path-replaced", "raw-negative-fallback"),
            "fallback_demonstrated": case == "raw-negative-fallback", "gtk_reported_version": reported[0],
            "wayland_reported_version": reported[1], "production_display_authorized": False}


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
