#!/usr/bin/env python3
"""Owned-headless native test of the separate synthetic Rust GTK candidate.

Uses stock installed GTK, never the private owned-fd patch or encrypted-client
launcher. Supplied Weston artifacts must already be authorized independently.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import run_gtk_window_tests as window

ROOT = window.ROOT
PACKAGE = "wobbegong-gtk-rust-candidate"
TEST = "ui::tests::actual_synthetic_candidate_widgets_and_lock"
TRACE_TEST = "ui::tests::trace::frozen_v3_displayed_trace"
TESTS = (TEST, TRACE_TEST)
FIXTURE_SHA256 = "c28646841cfd0a430bf1d5887a3ab9b028f5af6a6d4d399a485c1cdf2b9bea94"
FIXTURE_ID = "org.wobbegong.linux-desktop-spike-fixture/v3"
MAX_FIXTURE = 64 * 1024
MAX_OUTPUT = 2 * 1024 * 1024


def _fixture_digest() -> str:
    path = ROOT / "clients/linux-desktop-spike-fixture/fixture.v3.json"
    descriptor = None
    try:
        if path.resolve(strict=True) != path:
            raise window.FixtureError()
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size < 1 or before.st_size > MAX_FIXTURE):
            raise window.FixtureError()
        payload = bytearray()
        while len(payload) <= MAX_FIXTURE:
            chunk = os.read(descriptor, min(16384, MAX_FIXTURE + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        after = os.fstat(descriptor)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink,
                              s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (identity(before) != identity(after) or identity(after) != identity(path.lstat())
                or len(payload) != before.st_size
                or hashlib.sha256(payload).hexdigest() != FIXTURE_SHA256):
            raise window.FixtureError()
    except (OSError, RuntimeError):
        raise window.FixtureError() from None
    finally:
        if descriptor is not None:
            os.close(descriptor)
    return FIXTURE_SHA256


def _build_command() -> list[str]:
    return ["cargo", "test", "--locked", "--offline", "-p", PACKAGE,
            "--features", "synthetic-gui", "--no-run", "--message-format=json"]


def _executable(output: bytes) -> Path:
    if len(output) > MAX_OUTPUT:
        raise window.FixtureError()
    matches = []
    try:
        for line in output.splitlines():
            # stderr Cargo progress can coexist with JSON; only JSON artifacts
            # may select a binary, never a human-readable printed path.
            if not line.startswith(b"{"):
                continue
            record = json.loads(line)
            if (record.get("reason") == "compiler-artifact"
                    and record.get("target", {}).get("name") == PACKAGE
                    and record.get("profile", {}).get("test") is True
                    and record.get("executable") is not None):
                matches.append(Path(record["executable"]))
    except (ValueError, TypeError, AttributeError):
        raise window.FixtureError() from None
    if len(matches) != 1:
        raise window.FixtureError()
    path = matches[0]
    if (not path.is_absolute() or path.parent != ROOT / "target/debug/deps"
            or re.fullmatch(r"wobbegong_gtk_rust_candidate-[0-9a-f]+", path.name) is None):
        raise window.FixtureError()
    try:
        if path.resolve(strict=True) != path:
            raise window.FixtureError()
        info = path.lstat()
    except (OSError, RuntimeError):
        raise window.FixtureError() from None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_size <= 0 or info.st_size > 128 * 1024 * 1024
            or not info.st_mode & stat.S_IXUSR):
        raise window.FixtureError()
    return path


def _test_environment(runtime: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/bin",
        "XDG_RUNTIME_DIR": str(runtime),
        "XDG_CONFIG_HOME": str(runtime / "config"),
        "XDG_CACHE_HOME": str(runtime / "cache"),
        "XDG_DATA_HOME": str(runtime / "data"),
        "WAYLAND_DISPLAY": "wayland-0",
        "GDK_BACKEND": "wayland",
        "GSK_RENDERER": "cairo",
        "GTK_A11Y": "none",
        "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(runtime / "absent-bus"),
        "WOBBEGONG_RUN_GTK_RUST_CANDIDATE_TEST": "1",
    }


def _execution_witness(output: bytes, test: str = TEST) -> None:
    if len(output) > MAX_OUTPUT or test not in TESTS:
        raise window.FixtureError()
    selected = re.escape(test.encode("ascii"))
    if len(re.findall(rb"(?m)^test " + selected + rb" \.\.\. ok\r?$", output)) != 1:
        raise window.FixtureError()
    summaries = re.findall(rb"(?m)^test result: ([^\r\n]+)", output)
    if (len(summaries) != 1 or re.fullmatch(
            rb"ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;(?: finished in [0-9.]+s)?",
            summaries[0]) is None):
        raise window.FixtureError()


def _await(child, output, deadline: float, compositor=None) -> None:
    while (status := window._observe(child)) is None:
        if (time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > MAX_OUTPUT
                or (compositor is not None and window._observe(compositor) is not None)):
            raise window.FixtureError()
        time.sleep(.02)
    if (status.si_code != os.CLD_EXITED or status.si_status != 0
            or time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > MAX_OUTPUT
            or (compositor is not None and window._observe(compositor) is not None)):
        raise window.FixtureError()


def run(prefix: Path) -> dict[str, object]:
    if sys.platform != "linux" or os.getuid() == 0:
        raise window.FixtureError()
    _fixture_digest()
    scratch = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-rust-candidate.", dir="/tmp"))
    runtime = scratch / "runtime"
    runtime.mkdir(mode=0o700)
    build = compositor = test = None
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as native_output:
        try:
            environment = dict(os.environ)
            environment.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                               CARGO_PROFILE_TEST_DEBUG="0", CARGO_TARGET_DIR=str(ROOT / "target"))
            build = subprocess.Popen(_build_command(), cwd=ROOT, env=environment,
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                close_fds=True, start_new_session=True)
            _await(build, output, time.monotonic() + 300)
            output.seek(0)
            executable = _executable(output.read(MAX_OUTPUT + 1))
            _fixture_digest()
            command, environment = window._commands(prefix, runtime)
            # Fixed dense-desktop candidate geometry; no comparative measurement
            # or small-screen acceptance is claimed by this native smoke test.
            command = [{"--width=960": "--width=1280", "--height=600": "--height=960"}.get(arg, arg)
                       for arg in command]
            compositor = subprocess.Popen(command, cwd=runtime, env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            window._ready(compositor, runtime / "wayland-0", time.monotonic() + 5)
            for test_name in TESTS:
                native_output.seek(0)
                native_output.truncate(0)
                test = subprocess.Popen([str(executable), "--ignored", "--exact", test_name,
                                      "--test-threads=1"], cwd=runtime,
                    env=_test_environment(runtime), stdin=subprocess.DEVNULL,
                    stdout=native_output, stderr=subprocess.STDOUT,
                    close_fds=True, start_new_session=True)
                _await(test, native_output, time.monotonic() + 30, compositor)
                native_output.seek(0)
                _execution_witness(native_output.read(MAX_OUTPUT + 1), test_name)
                # Do not overwrite the only owned handle or start the next test
                # until this process and its owned group are confirmed terminal.
                window._stop(test)
                test = None
        except (OSError, ValueError, RuntimeError, window.FixtureError):
            raise window.FixtureError() from None
        finally:
            failed = False
            for child in (test, compositor, build):
                try:
                    window._stop(child)
                except Exception:
                    failed = True
            if failed:
                raise window.FixtureError() from None
    return {"schema": "wobbegong.gtk-rust-candidate-test.v1", "passed": True,
            "display": "owned-headless-wayland", "synthetic_only": True,
            "functional_trace": {"fixture_id": FIXTURE_ID,
                                 "fixture_sha256": FIXTURE_SHA256, "steps": 36},
            "accessibility_tested": False, "production_enabled": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--weston-prefix", type=window._prefix, required=True)
    options = parser.parse_args()
    try:
        report = run(options.weston_prefix)
    except (OSError, window.FixtureError):
        print("Synthetic GTK candidate test failed; no raw child output published.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
