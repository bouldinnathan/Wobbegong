#!/usr/bin/env python3
"""Opt-in owned-headless tests of the nonscripted client, not a desktop launcher.

Requires independently authorized Weston artifacts and cached native/Rust inputs.
The parent fixture alone receives compiled selectors and writes its completion
witness. The actual client is built without fixture selectors or test features.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import run_gtk_window_tests as window

ROOT = window.ROOT
TEST = ("integration_evidence::first_device::native_custody::lifecycle::logind::"
        "fixture_tests::attachment_tests::gtk_client::dedicated_encrypted_profile_client")
CASES = ("startup", "source-lock", "legacy-suite", "missing-bootstrap", "invalid-entry")
OUTPUT_LIMIT = 2 * 1024 * 1024


def _release_flag(release: bool) -> list[str]:
    if type(release) is not bool:
        raise window.FixtureError()
    return ["--release"] if release else []


def _build_command(offline: bool, release: bool = False) -> list[str]:
    return (["cargo", "build", "--locked"] + (["--offline"] if offline else [])
            + _release_flag(release) + [
                "-p", "wobbegong-secure-client-gtk-control", "--features",
                "linux-gtk-profile-client", "--bin", "wobbegong-encrypted-profile-client",
            ])


def _test_command(offline: bool, release: bool = False) -> list[str]:
    return (["cargo", "test", "--locked"] + (["--offline"] if offline else [])
            + _release_flag(release) + [
                "-p", "wobbegong-secure-endpoint", "--lib", "--features",
                "native-linux-gtk-client-tests", "--", "--ignored", "--exact", TEST,
                "--test-threads=1",
            ])


def _build_environment(socket: Path) -> dict[str, str]:
    # This is the Cargo driver environment, never the spawned client's environment.
    environment = {
        key: value for key, value in window._cargo_environment(socket).items()
        if not key.startswith("WOBBEGONG_TEST_")
    }
    environment.pop("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", None)
    environment["CARGO_INCREMENTAL"] = "0"
    return environment


def _test_environment(socket: Path, case: str) -> dict[str, str]:
    if case not in CASES:
        raise window.FixtureError()
    environment = _build_environment(socket)
    environment["WOBBEGONG_TEST_WAYLAND_SOCKET"] = str(socket)
    environment["WOBBEGONG_TEST_GTK_CLIENT_CASE"] = case
    environment["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"] = "1"
    return environment


def _execution_witness(output: bytes) -> None:
    if len(output) > OUTPUT_LIMIT:
        raise window.FixtureError()
    selected = re.escape(TEST.encode("ascii"))
    records = re.findall(rb"(?m)^test " + selected + rb" \.\.\. ([^\r\n]+)\r?$", output)
    summaries = re.findall(rb"(?m)^test result: [^\r\n]*\r?$", output)
    if records != [b"ok"] or len(summaries) != 1 or re.fullmatch(
            rb"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
            rb"[0-9]+ filtered out;(?: finished in [0-9.]+s)?\r?", summaries[0]) is None:
        raise window.FixtureError()


def _wait(child, compositor, output, deadline: float) -> None:
    while True:
        status = window._observe(child)
        if (window._observe(compositor) is not None or time.monotonic() >= deadline
                or os.fstat(output.fileno()).st_size > OUTPUT_LIMIT):
            raise window.FixtureError()
        if status is not None:
            if status.si_code != os.CLD_EXITED or status.si_status != 0:
                raise window.FixtureError()
            return
        time.sleep(.02)


def run(prefix: Path, offline: bool = True, case: str = "startup", *,
        release: bool = False) -> dict[str, object]:
    _release_flag(release)
    if sys.platform != "linux" or os.getuid() == 0 or case not in CASES:
        raise window.FixtureError()
    scratch = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-client.", dir="/tmp"))
    runtime = scratch / "runtime"
    runtime.mkdir(mode=0o700)
    socket = runtime / "wayland-0"
    if len(os.fsencode(socket)) > 107:
        raise window.FixtureError()
    compositor = build = cargo = None
    deadline = time.monotonic() + 300
    # Bounded compiler/test output is discarded, never forwarded as diagnostics.
    with tempfile.TemporaryFile() as output:
        try:
            command, environment = window._commands(prefix, runtime)
            compositor = subprocess.Popen(command, cwd=runtime, env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            window._ready(compositor, socket, min(deadline, time.monotonic() + 5))
            build = subprocess.Popen(_build_command(offline, release), cwd=ROOT,
                env=_build_environment(socket), stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
            _wait(build, compositor, output, deadline)
            cargo = subprocess.Popen(_test_command(offline, release), cwd=ROOT,
                env=_test_environment(socket, case), stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
            _wait(cargo, compositor, output, deadline)
            output.seek(0)
            _execution_witness(output.read(OUTPUT_LIMIT + 1))
            if not window._marker(runtime / "client-complete"):
                raise window.FixtureError()
            if time.monotonic() >= deadline or window._observe(compositor) is not None:
                raise window.FixtureError()
        except (window.FixtureError, OSError):
            raise window.FixtureError() from None
        finally:
            first = None
            for child in (cargo, build, compositor):
                try:
                    window._stop(child)
                except Exception as error:  # Attempt cleanup for every exact owned handle.
                    if first is None:
                        first = error
            if first is not None:
                raise window.FixtureError() from None
    return {"schema": "wobbegong.gtk-client-evidence.v1", "passed": True,
            "build_profile": "release" if release else "debug", "case": case,
            "display": "owned-headless-wayland", "scripted_client": False,
            "production_display_admission": False}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--weston-prefix", type=window._prefix, default=Path("/usr"))
    parser.add_argument("--case", choices=CASES, default="startup")
    parser.add_argument("--release", action="store_true",
                        help="Build and test with the existing Cargo release profile")
    options = parser.parse_args()
    try:
        result = run(options.weston_prefix, case=options.case, release=options.release)
    except (window.FixtureError, OSError):
        result = {"schema": "wobbegong.gtk-client-evidence.v1", "passed": False,
                  "build_profile": "release" if options.release else "debug",
                  "case": options.case, "display": "owned-headless-wayland",
                  "scripted_client": False, "production_display_admission": False,
                  "reason": "fixture unavailable or failed"}
        print(json.dumps(result, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
