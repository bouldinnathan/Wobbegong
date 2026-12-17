#!/usr/bin/env python3
"""Private patched-GTK experiment, never a product launcher or trust provider."""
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
    from . import run_gtk_inherited_display_tests as inherited
except ImportError:
    import run_gtk_inherited_display_tests as inherited

previous = inherited.previous
owned = inherited.owned
FixtureError = inherited.FixtureError
ROOT = inherited.ROOT
SOURCE = ROOT / "testing/gtk_owned_display/probe.c"
CASES = ("normal", "path-replaced", "missing-fd", "extra-fd", "environment", "wrong-peer",
         "api-pipe", "api-datagram", "api-unconnected", "api-negative", "api-closed",
         "reentrant-close", "peer-eof", "stalled", "cairo-normal", "cairo-path-replaced",
         "cairo-rerealize", "cairo-popover", "cairo-late", "cairo-closed", "cairo-second-window",
         "cairo-ref-control", "cairo-ref-surface-close", "cairo-ref-display-close")
CAIRO_REFERENCE_CASES = ("cairo-ref-control", "cairo-ref-surface-close", "cairo-ref-display-close")
CAIRO_MAPPED_CASES = ("cairo-normal", "cairo-path-replaced", "cairo-rerealize",
                      "cairo-popover", "cairo-late", "cairo-second-window")
MAPPED_CASES = ("normal", "path-replaced", *CAIRO_MAPPED_CASES)
PATH_CASES = ("path-replaced", "cairo-path-replaced")
GUARD_REFUSALS = ("missing-fd", "extra-fd", "environment", "wrong-peer")
API_REFUSALS = ("api-pipe", "api-datagram", "api-unconnected", "api-negative", "api-closed",
                "reentrant-close", "peer-eof", "cairo-closed")
CASE_NUMBER = {"api-negative": 1, "api-closed": 2, "api-pipe": 3,
               "api-datagram": 3, "api-unconnected": 3, "reentrant-close": 4, "peer-eof": 5,
               "cairo-normal": 6, "cairo-path-replaced": 6, "cairo-rerealize": 7,
               "cairo-popover": 8, "cairo-late": 9, "cairo-closed": 10,
               "cairo-second-window": 11, "cairo-ref-control": 12,
               "cairo-ref-surface-close": 13, "cairo-ref-display-close": 14}
DEPENDENCY_FLAGS = frozenset({"-pthread", "-mfpmath=sse", "-msse", "-msse2",
    "-lgtk-4", "-lpangocairo-1.0", "-lpango-1.0", "-lharfbuzz", "-lgdk_pixbuf-2.0",
    "-lcairo-gobject", "-lcairo", "-lvulkan", "-lgraphene-1.0", "-lgio-2.0",
    "-lgobject-2.0", "-lglib-2.0", "-lwayland-client", "-lm"})
PHASES = {b"": "ENTRY", b"I": "INITIALIZING", b"IA": "CONSTRUCTED",
          b"IAW": "WINDOW_CONFIGURED", b"IAWM": "MAPPED", b"IAWMO": "ACKNOWLEDGED",
          b"IAWMOT": "TEARDOWN_COMPLETE", b"IR": "API_REFUSED",
          b"IAQ": "RENDERER_CHECKED", b"IAQT": "RENDERER_TEARDOWN_COMPLETE"}
TERMINALS = frozenset({"DEADLINE", "OUTPUT_INVALID", "OUTPUT_EOF", "SIGNAL",
    "SIGSEGV", "SIGABRT", "EXIT_0", "EXIT_71", "EXIT_72", "EXIT_73", "EXIT_74",
    "EXIT_75", "EXIT_76", "EXIT_OTHER", "DECOY_ACTIVITY", "LIMITS_INVALID", "IO_FAILURE",
    "OBSERVATION_UNAVAILABLE"})


class ObservationError(FixtureError):
    """Finite test-only diagnostics; never format child output or exceptions."""
    def __init__(self, phase: str, terminal: str):
        if phase not in PHASES.values() or terminal not in TERMINALS:
            raise FixtureError()
        self.phase, self.terminal = phase, terminal
        super().__init__()


class Progress:
    def __init__(self):
        self.data = b""

    @property
    def phase(self) -> str:
        return PHASES[self.data]

    def feed(self, payload: bytes, expected: bytes) -> None:
        if expected not in (b"I", b"IR", b"IAWMO", b"IAWMOT", b"IAQ", b"IAQT"):
            raise FixtureError()
        if (not payload or len(payload) > 7 or not expected.startswith(self.data + payload)):
            raise ObservationError(self.phase, "OUTPUT_INVALID")
        # Only fixed, validated prefixes are retained. No arbitrary child bytes.
        self.data += payload


def _terminal(outcome) -> str:
    if outcome.si_code == os.CLD_EXITED:
        return f"EXIT_{outcome.si_status}" if outcome.si_status in (0, 71, 72, 73, 74, 75, 76) else "EXIT_OTHER"
    if outcome.si_code in (os.CLD_KILLED, os.CLD_DUMPED):
        return {signal.SIGSEGV: "SIGSEGV", signal.SIGABRT: "SIGABRT"}.get(outcome.si_status, "SIGNAL")
    return "OBSERVATION_UNAVAILABLE"


def _outcome(child, progress: Progress):
    try:
        return owned._observe(child)
    except (FixtureError, OSError):
        raise ObservationError(progress.phase, "OBSERVATION_UNAVAILABLE") from None


def _await_exit(child, deadline: float, progress: Progress):
    while time.monotonic() < deadline:
        outcome = _outcome(child, progress)
        if outcome is not None:
            return outcome
        time.sleep(.01)
    raise ObservationError(progress.phase, "DEADLINE")


def _child_failure(child, progress: Progress, fallback: str) -> None:
    outcome = _outcome(child, progress)
    raise ObservationError(progress.phase, _terminal(outcome) if outcome is not None else fallback)


def _entry(descriptor: int, case: str) -> dict[str, str]:
    if type(descriptor) is not int or not 3 <= descriptor < 64 or case not in CASES:
        raise FixtureError()
    return {"WAYLAND_SOCKET": str(descriptor)} if case == "environment" else {}


def _build(root: Path) -> tuple[Path, Path]:
    owned._prefix(str(root))
    source, build = root / "gtk-4.22.4", root / "build-isolated"
    if not all(path.is_file() for path in (
            source / "gdk/wayland/gdkwaylanddisplay.h", source / "gsk/gskrenderer.h",
            build / "gdk/gdkconfig.h",
            build / "gtk/libgtk-4.so.1.2200.4")):
        raise FixtureError()
    # Existence is readiness only: the caller must separately authorize and
    # review this private source build. No download, install, digest permit or
    # arbitrary build command is exposed by the runner.
    return source, build


def _compile(work: Path, peer: int, descriptor: int, case: str, gtk_root: Path) -> Path:
    _entry(descriptor, case)
    if type(peer) is not int or not 1 < peer < 2**31:
        raise FixtureError()
    owned._prefix(str(work))
    source, build = _build(gtk_root)
    try:
        flags = shlex.split(previous._tool(
            ["/usr/bin/pkg-config", "--cflags", "--libs", "gtk4", "wayland-client"],
            work, "compiler-flags").decode("utf-8"))
    except (UnicodeError, ValueError):
        raise FixtureError() from None
    if (not flags or len(flags) > 256 or flags.count("-lgtk-4") != 1 or
            any(len(flag) > 4096 or not (flag in DEPENDENCY_FLAGS or
                re.fullmatch(r"-I/[A-Za-z0-9_./+-]+", flag)) for flag in flags)):
        raise FixtureError()
    flags = [part for flag in flags if flag != "-lgtk-4" for part in
             (["-isystem", flag[2:]] if flag.startswith("-I") else [flag])]
    binary = work / "gtk-owned-probe"
    command = ["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-Wconversion", "-Wpedantic", "-Wformat=2", "-fstack-protector-strong",
               "-Wl,-z,relro,-z,now", f"-DWBG_PEER={peer}", f"-DWBG_FD={descriptor}",
               f"-DWBG_CASE={CASE_NUMBER.get(case, 0)}", "-isystem", str(source),
               "-isystem", str(build), str(SOURCE), "-o", str(binary),
               str(build / "gtk/libgtk-4.so.1.2200.4"),
               f"-Wl,--disable-new-dtags,-rpath,{build / 'gtk'}", *flags]
    previous._tool(command, work, "compile-output")
    return binary


def _spawn(binary: Path, descriptor: int, case: str, extra: int | None = None):
    environment = _entry(descriptor, case)
    descriptors = () if case == "missing-fd" else (descriptor,)
    if case == "extra-fd":
        if type(extra) is not int or extra <= 2 or extra == descriptor:
            raise FixtureError()
        descriptors += (extra,)
    elif extra is not None:
        raise FixtureError()
    # Fixed fixture pipes and one inherited connection are not v1 application
    # bootstrap. No WAYLAND_SOCKET, renderer selector, LD_LIBRARY_PATH or argv.
    return subprocess.Popen([str(binary)], cwd="/", env=environment,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        pass_fds=descriptors, close_fds=True, start_new_session=True, bufsize=0)


def _observed(child, expected: bytes, deadline: float, decoy=None,
              progress: Progress | None = None) -> Progress:
    if expected not in (b"I", b"IR", b"IAWMO", b"IAWMOT", b"IAQ", b"IAQT"):
        raise FixtureError()
    progress = Progress() if progress is None else progress
    if not expected.startswith(progress.data):
        raise FixtureError()
    try:
        while progress.data != expected:
            if time.monotonic() >= deadline:
                raise ObservationError(progress.phase, "DEADLINE")
            ready = select.select([child.stdout] + ([decoy] if decoy is not None else []), [], [], .01)[0]
            if decoy is not None and decoy in ready:
                raise ObservationError(progress.phase, "DECOY_ACTIVITY")
            if child.stdout in ready:
                payload = os.read(child.stdout.fileno(), len(expected) - len(progress.data) + 1)
                if not payload:
                    outcome = _await_exit(child, deadline, progress)
                    raise ObservationError(progress.phase, _terminal(outcome))
                progress.feed(payload, expected)
                if time.monotonic() >= deadline:
                    raise ObservationError(progress.phase, "DEADLINE")
            else:
                outcome = _outcome(child, progress)
                # Drain already-buffered fixed phases before classifying exit.
                if outcome is not None and not select.select([child.stdout], [], [], 0)[0]:
                    raise ObservationError(progress.phase, _terminal(outcome))
        return progress
    except OSError:
        raise ObservationError(progress.phase, "IO_FAILURE") from None


def _finish(child, expected: int, deadline: float, progress: Progress) -> None:
    outcome = _await_exit(child, deadline, progress)
    wanted = ((outcome.si_code == os.CLD_EXITED and outcome.si_status == expected) if expected >= 0
              else (outcome.si_code == os.CLD_KILLED and outcome.si_status == -expected))
    if not wanted:
        raise ObservationError(progress.phase, _terminal(outcome))
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ObservationError(progress.phase, "DEADLINE")
        if not select.select([child.stdout], [], [], min(.1, remaining))[0]:
            raise ObservationError(progress.phase, "OUTPUT_EOF")
        if os.read(child.stdout.fileno(), 1) != b"":
            raise ObservationError(progress.phase, "OUTPUT_INVALID")
        if time.monotonic() >= deadline:
            raise ObservationError(progress.phase, "DEADLINE")
    except OSError:
        raise ObservationError(progress.phase, "IO_FAILURE") from None


def _release(child, case: str, deadline: float) -> None:
    if case not in CASES:
        raise FixtureError()
    if case not in GUARD_REFUSALS:
        if time.monotonic() >= deadline or os.write(child.stdin.fileno(), b"B") != 1:
            raise FixtureError()


def _complete(child, case: str, deadline: float, decoy=None) -> None:
    if case not in CASES or case == "stalled":
        raise FixtureError()
    if case in GUARD_REFUSALS:
        _finish(child, 72, deadline, Progress())
        return
    expected = b"IR" if case in API_REFUSALS else (b"IAQ" if case in CAIRO_REFERENCE_CASES else b"IAWMO")
    progress = _observed(child, expected, deadline, decoy)
    outcome = _outcome(child, progress)
    if outcome is not None:
        raise ObservationError(progress.phase, _terminal(outcome))
    try:
        previous._limits(child)
    except (FixtureError, OSError):
        _child_failure(child, progress, "LIMITS_INVALID")
    try:
        if time.monotonic() >= deadline:
            raise ObservationError(progress.phase, "DEADLINE")
        if os.write(child.stdin.fileno(), b"C") != 1:
            raise ObservationError(progress.phase, "IO_FAILURE")
        child.stdin.close()
    except OSError:
        _child_failure(child, progress, "IO_FAILURE")
    if case not in API_REFUSALS:
        _observed(child, b"IAQT" if case in CAIRO_REFERENCE_CASES else b"IAWMOT", deadline, decoy, progress)
    _finish(child, 0, deadline, progress)


def _native(work: Path, prefix: Path, case: str, gtk_root: Path) -> None:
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
            if case == "api-pipe":
                read, write = os.pipe()
                read = stack.enter_context(os.fdopen(read, "rb", buffering=0))
                write = stack.enter_context(os.fdopen(write, "wb", buffering=0))
                descriptor = read.fileno()
                to_close += [read, write]
            if case in ("api-datagram", "api-unconnected"):
                invalid = stack.enter_context(socket.socket(socket.AF_UNIX,
                    socket.SOCK_DGRAM if case == "api-datagram" else socket.SOCK_STREAM))
                descriptor = invalid.fileno()
                to_close.append(invalid)
            if case == "extra-fd":
                alias = stack.enter_context(os.fdopen(os.dup(descriptor), "rb", buffering=0))
                extra = alias.fileno()
                to_close.append(alias)
            peer = compositor.pid + (1 if case == "wrong-peer" else 0)
            binary = _compile(work, peer, descriptor, case, gtk_root)
            if owned._observe(compositor) is not None:
                raise FixtureError()
            if case in PATH_CASES:
                endpoint.rename(runtime / "original-display")
                decoy.bind(str(endpoint))
                decoy.listen(1)
                decoy.setblocking(False)
            deadline = time.monotonic() + 5
            child = _spawn(binary, descriptor, case, extra)
            for value in to_close:
                value.close()
            _release(child, case, deadline)
            _complete(child, case, deadline, decoy if case in PATH_CASES else None)
            if case in PATH_CASES and select.select([decoy], [], [], 0)[0]:
                raise FixtureError()
            if owned._observe(compositor) is not None:
                raise FixtureError()
        finally:
            previous._cleanup(child, compositor)


def _socketpair(work: Path, case: str, gtk_root: Path) -> None:
    child = None
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with client, server:
        binary = _compile(work, os.getpid(), client.fileno(), case, gtk_root)
        deadline = time.monotonic() + 5
        try:
            if case == "peer-eof":
                server.close()
            child = _spawn(binary, client.fileno(), case)
            client.close()
            _release(child, case, deadline)
            if case == "peer-eof":
                _complete(child, case, deadline)
                return
            progress = _observed(child, b"I", deadline)
            server.settimeout(1)
            if not server.recv(16):
                raise FixtureError()
            observed_at = time.monotonic()
            while time.monotonic() < observed_at + 1:
                if (time.monotonic() >= deadline or owned._observe(child) is not None or
                        select.select([child.stdout], [], [], .01)[0]):
                    raise FixtureError()
            previous._limits(child)
            if time.monotonic() >= deadline:
                raise FixtureError()
            os.kill(child.pid, signal.SIGKILL)
            _finish(child, -signal.SIGKILL, deadline, progress)
            inherited._drain_eof(server, deadline)
        finally:
            previous._cleanup(child, None)


def run(case: str, prefix: Path | None, gtk_root: Path) -> dict:
    if (case not in CASES or sys.platform != "linux" or os.getuid() == 0 or
            signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL or
            (case not in ("stalled", "peer-eof") and prefix is None)):
        raise FixtureError()
    _build(gtk_root)
    work = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-owned.", dir="/tmp"))
    if case in ("stalled", "peer-eof"):
        _socketpair(work, case, gtk_root)
    else:
        _native(work, prefix, case, gtk_root)
    return {"case": case, "passed": True, "patched_gtk_required": True,
            "window_mapped": case in MAPPED_CASES,
            "owned_display_adopted": case in (*MAPPED_CASES, *CAIRO_REFERENCE_CASES),
            "cairo_renderer_verified": case in (*CAIRO_MAPPED_CASES, "cairo-ref-control"),
            "renderer_callback_checked": case in CAIRO_REFERENCE_CASES,
            "production_display_authorized": False, "upstream_api_available": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--gtk-build-root", type=owned._prefix, required=True)
    parser.add_argument("--weston-prefix", type=owned._prefix)
    options = parser.parse_args()
    try:
        result = run(options.case, options.weston_prefix, options.gtk_build_root)
    except ObservationError as error:
        print(json.dumps({"error": "GTK_OWNED_DISPLAY_TEST_FAILED",
            "phase": error.phase, "terminal": error.terminal}, sort_keys=True), file=sys.stderr)
        return 1
    except (FixtureError, OSError, ValueError, subprocess.SubprocessError):
        print("GTK_OWNED_DISPLAY_TEST_FAILED", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
