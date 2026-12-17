#!/usr/bin/env python3
"""Offline, source-only supplied-stream experiment; not a display/GUI launcher."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

try:
    from . import run_gtk_window_tests as owned
except ImportError:
    import run_gtk_window_tests as owned

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "testing/wayland_connection/Cargo.toml"
TARGET = ROOT / "target/wayland-connection-experiment"
BINARY = TARGET / "debug/wobbegong-wayland-connection-probe"
CASES = ("socketpair", "fragmented", "malformed", "closed", "silent", "event-burst", "cancel",
         "wrong-type", "unconnected", "environment", "adopted")
WAYLAND = {"wayland-client": "0.31.14", "wayland-backend": "0.3.15",
           "wayland-scanner": "0.31.10", "wayland-sys": "0.31.11"}
FixtureError = owned.FixtureError


def _await(child: subprocess.Popen, deadline: float):
    while (outcome := owned._observe(child)) is None:
        if time.monotonic() >= deadline:
            raise FixtureError()
        time.sleep(0.005)
    return outcome


def _status(child: subprocess.Popen, expected: int, deadline: float) -> None:
    outcome = _await(child, deadline)
    if expected < 0:
        if outcome.si_code != os.CLD_KILLED or outcome.si_status != -expected:
            raise FixtureError()
    elif outcome.si_code != os.CLD_EXITED or outcome.si_status != expected:
        raise FixtureError()


def _metadata(data: bytes) -> None:
    """Require the inspected Rust backend; feature unification is not a fallback."""
    if len(data) > 1024 * 1024:
        raise FixtureError()
    try:
        document = json.loads(data)
        if not isinstance(document, dict) or not isinstance(document.get("packages"), list):
            raise FixtureError()
        packages = {}
        for package in document["packages"]:
            if (not isinstance(package, dict) or not isinstance(package.get("id"), str)
                    or not isinstance(package.get("name"), str) or package["id"] in packages):
                raise FixtureError()
            packages[package["id"]] = package
        nodes = document["resolve"]["nodes"]
        if not isinstance(nodes, list) or len(packages) > 64 or len(nodes) > 64:
            raise FixtureError()
        selected = {}
        seen = set()
        for node in nodes:
            if not isinstance(node, dict) or not isinstance(node.get("id"), str) or node["id"] in seen:
                raise FixtureError()
            seen.add(node["id"])
            package = packages[node["id"]]
            name = package["name"]
            if name.startswith("wayland-"):
                if (name in selected or node["features"] != []
                        or package["source"] != "registry+https://github.com/rust-lang/crates.io-index"):
                    raise FixtureError()
                selected[name] = package["version"]
        if selected != WAYLAND:
            raise FixtureError()
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
        raise FixtureError() from None


def _cargo(command: list[str], output: Path) -> bytes:
    child = None
    with output.open("xb", buffering=0) as log:
        os.chmod(output, 0o600)
        try:
            child = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
            deadline = time.monotonic() + 180
            while owned._observe(child) is None:
                if (time.monotonic() >= deadline or os.fstat(log.fileno()).st_size > 1024 * 1024):
                    raise FixtureError()
                time.sleep(0.02)
            _status(child, 0, deadline)
            if os.fstat(log.fileno()).st_size > 1024 * 1024:
                raise FixtureError()
        finally:
            owned._stop(child)
    return output.read_bytes()


def _build(work: Path) -> None:
    base = ["cargo", "metadata", "--locked", "--offline", "--manifest-path", str(MANIFEST),
            "--features", "connection-experiment", "--format-version", "1"]
    _metadata(_cargo(base, work / "metadata.json"))
    _cargo(["cargo", "build", "--locked", "--offline", "--manifest-path", str(MANIFEST),
            "--features", "connection-experiment", "--target-dir", str(TARGET)], work / "build-output")


def _spawn(stream: socket.socket, *, environment: bool = False) -> subprocess.Popen:
    # This fixture deliberately uses stdin as its single connected stream, NOT
    # the secure GUI's public-bootstrap protocol. No path reaches the child.
    return subprocess.Popen([str(BINARY)], cwd="/", env={"WAYLAND_DISPLAY": "invalid"} if environment else {},
        stdin=stream, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, start_new_session=True)


def _request(server: socket.socket, child: subprocess.Popen, deadline: float) -> int:
    data = bytearray()
    while len(data) < 12:
        if time.monotonic() >= deadline or owned._observe(child) is not None:
            raise FixtureError()
        if select.select([server], [], [], 0.01)[0]:
            part = server.recv(12 - len(data))
            if not part:
                raise FixtureError()
            data.extend(part)
    sender, header, callback = struct.unpack("=III", data)
    if (sender, header, callback) != (1, 12 << 16, 2):
        raise FixtureError()
    return callback


def _eof(server: socket.socket) -> None:
    if not select.select([server], [], [], 0.2)[0] or server.recv(1) != b"":
        raise FixtureError()


def _limits(child: subprocess.Popen) -> None:
    if owned._observe(child) is not None:
        raise FixtureError()
    for kind, cap in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_AS, 256 * 1024 * 1024),
                      (resource.RLIMIT_CPU, 2), (resource.RLIMIT_NOFILE, 64)):
        soft, hard = resource.prlimit(child.pid, kind)
        if not 0 <= soft == hard <= cap:
            raise FixtureError()


def _burst(server: socket.socket, child: subprocess.Popen, deadline: float) -> None:
    # Fixed 48 KiB of irrelevant display events, never unbounded input generation.
    data = memoryview(struct.pack("=III", 1, (12 << 16) | 1, 0) * 4096)
    while data:
        if time.monotonic() >= deadline or owned._observe(child) is not None:
            raise FixtureError()
        if select.select([], [server], [], 0.01)[1]:
            count = server.send(data)
            if count <= 0:
                raise FixtureError()
            data = data[count:]


def _stop_pair(child: subprocess.Popen | None, compositor: subprocess.Popen | None) -> None:
    # Independently owned groups: failure to reap one must not orphan the other.
    try:
        owned._stop(child)
    finally:
        owned._stop(compositor)


def _pair(case: str) -> None:
    kind = socket.SOCK_DGRAM if case == "wrong-type" else socket.SOCK_STREAM
    server, stream = socket.socketpair(socket.AF_UNIX, kind)
    server.setblocking(False)
    stream.setblocking(False)
    child = None
    started = time.monotonic()
    try:
        if case == "closed":
            server.close()
        child = _spawn(stream, environment=case == "environment")
        stream.close()
        expected = 71
        if case not in ("wrong-type", "closed", "environment"):
            callback = _request(server, child, started + 2)
            _limits(child)
            frame = struct.pack("=III", callback, 12 << 16, 0)
            if case == "socketpair":
                if server.send(frame) != len(frame):
                    raise FixtureError()
                expected = 0
            elif case == "fragmented":
                if server.send(frame[:7]) != 7:
                    raise FixtureError()
                time.sleep(0.025)
                if owned._observe(child) is not None or server.send(frame[7:]) != 5:
                    raise FixtureError()
                expected = 0
            elif case == "malformed":
                frame = struct.pack("=II", callback, (8 << 16) | 0xffff)
                if server.send(frame) != len(frame):
                    raise FixtureError()
            elif case == "silent":
                expected = 72
            elif case == "event-burst":
                _burst(server, child, started + 0.75)
                expected = 72
            elif case == "cancel":
                # Exact owned, unreaped child, after its actual protocol request.
                os.kill(child.pid, signal.SIGKILL)
                expected = -signal.SIGKILL
            else:
                raise FixtureError()
        _status(child, expected, started + 3)
        if case in ("silent", "event-burst") and time.monotonic() - started < 0.9:
            raise FixtureError()
        if case not in ("wrong-type", "closed"):
            _eof(server)
    finally:
        try:
            owned._stop(child)
        finally:
            try:
                stream.close()
            finally:
                server.close()


def _unconnected() -> None:
    child = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.setblocking(False)
        try:
            child = _spawn(stream)
            _status(child, 71, time.monotonic() + 3)
        finally:
            owned._stop(child)


def _adopted(prefix: Path, work: Path) -> None:
    runtime = work / "display"
    runtime.mkdir(mode=0o700)
    endpoint = runtime / "wayland-0"
    compositor = child = None
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream, \
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as decoy:
        try:
            command, environment = owned._commands(prefix, runtime)
            compositor = subprocess.Popen(command, env=environment, cwd="/", stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
            owned._ready(compositor, endpoint, time.monotonic() + 5)
            # Resolve once in the parent, then make the original path point
            # elsewhere before the child is spawned. Only owned fixture paths.
            stream.settimeout(1)
            stream.connect(str(endpoint))
            stream.setblocking(False)
            endpoint.rename(runtime / "original-display")
            decoy.bind(str(endpoint))
            decoy.listen(1)
            decoy.setblocking(False)
            child = _spawn(stream)
            stream.close()
            _status(child, 0, time.monotonic() + 3)
            if owned._observe(compositor) is not None or select.select([decoy], [], [], 0)[0]:
                raise FixtureError()
        finally:
            _stop_pair(child, compositor)


def run(case: str, prefix: Path | None) -> dict:
    if (case not in CASES or sys.platform != "linux" or os.getuid() == 0
            or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or (case == "adopted" and prefix is None)):
        raise FixtureError()
    work = Path(tempfile.mkdtemp(prefix="wobbegong-wayland-connection."))
    _build(work)
    if case == "adopted":
        _adopted(prefix, work)
    elif case == "unconnected":
        _unconnected()
    else:
        _pair(case)
    return {"case": case, "passed": True, "native_connection": case == "adopted",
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
