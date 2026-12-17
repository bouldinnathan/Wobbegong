#!/usr/bin/env python3
"""Opt-in GTK profile-list fixture; no production display or profile authority."""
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
        "fixture_tests::attachment_tests::gtk_profiles::gtk_profile_surface_owned_supervision")
CASES = ("normal", "display-close", "reentrant-display-close", "sensitive-display-close", "source-lock",
         "detach", "detach-empty", "detach-expired", "detach-source-lock",
         "close-button", "close-window", "close-busy",
         "poll-display-mismatch", "poll-reentrant-display-close", "poll-reentrant-storage-loss")
DISPLAY_LOSS = CASES[1:4]
DETACH = ("detach", "detach-empty")
DETACH_FAULT = ("detach-expired", "detach-source-lock")
CLOSE_SUCCESS = ("close-button", "close-window")
CLOSE_BUSY = ("close-busy",)
MAPPING_POLL_REFUSAL = ("poll-display-mismatch", "poll-reentrant-display-close", "poll-reentrant-storage-loss")


def _cargo_environment(socket: Path, case: str) -> dict[str, str]:
    if case not in CASES:
        raise window.FixtureError()
    environment = window._cargo_environment(socket, "normal")
    environment["CARGO_INCREMENTAL"] = "0"
    environment["WOBBEGONG_TEST_GTK_PROFILE_CASE"] = case
    return environment


def _release_flag(release: bool) -> list[str]:
    if type(release) is not bool:
        raise window.FixtureError()
    return ["--release"] if release else []


def _renderer_startup(encrypted_startup: bool) -> str:
    if type(encrypted_startup) is not bool:
        raise window.FixtureError()
    return "encrypted-peer-v1" if encrypted_startup else "legacy-local-rendezvous"


def _build_command(offline: bool, release: bool = False,
                   encrypted_startup: bool = False) -> list[str]:
    _renderer_startup(encrypted_startup)
    command = (["cargo", "build", "--locked"] + (["--offline"] if offline else [])
               + _release_flag(release))
    features = "linux-gtk-profile-window-tests"
    if encrypted_startup:
        features += ",linux-gtk-renderer-startup-evidence"
    return command + ["-p", "wobbegong-secure-client-gtk-control", "--features",
                      features, "--bin", "wobbegong-gtk-profile-peer-fixture"]


def _test_command(offline: bool, release: bool = False,
                  encrypted_startup: bool = False) -> list[str]:
    _renderer_startup(encrypted_startup)
    command = (["cargo", "test", "--locked"] + (["--offline"] if offline else [])
               + _release_flag(release))
    features = "native-linux-gtk-profile-tests"
    if encrypted_startup:
        features += ",native-linux-renderer-startup-evidence"
    return command + ["-p", "wobbegong-secure-endpoint", "--lib", "--features",
                      features, "--", "--ignored", "--exact", TEST,
                      "--test-threads=1"]


def _execution_witness(output: bytes) -> None:
    if len(output) > 2 * 1024 * 1024:
        raise window.FixtureError()
    selected = re.escape(TEST.encode("ascii"))
    if len(re.findall(rb"(?m)^test " + selected + rb" \.\.\. ok\r?$", output)) != 1:
        raise window.FixtureError()
    if not re.search(rb"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;(?: finished in [0-9.]+s)?\r?$", output):
        raise window.FixtureError()


def _profile_witness(runtime: Path, case: str) -> None:
    if case not in CASES:
        raise window.FixtureError()
    required = ("profile-mapped", "profile-start")
    if case in DETACH or case in CLOSE_SUCCESS:
        required += ("profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success")
        if case in CLOSE_SUCCESS:
            required += ("profile-close-requested",)
        forbidden = ("profile-complete", "profile-display-closed", "profile-revoked", "profile-reaped", "profile-retiring",
                     "profile-detach-closed", "profile-detach-expired", "profile-detach-revoked", "profile-close",
                     "profile-close-aborted")
    elif case in DETACH_FAULT:
        required += ("profile-detaching", "profile-detached", "profile-detach-closed",
                     "profile-reaped", "profile-" + ("detach-expired" if case == "detach-expired" else "detach-revoked"))
        forbidden = ("profile-complete", "profile-display-closed", "profile-retire-ready",
                     "profile-exit-success", "profile-retiring", "profile-revoked",
                     "profile-" + ("detach-revoked" if case == "detach-expired" else "detach-expired"))
    elif case in MAPPING_POLL_REFUSAL:
        required += ("profile-populated", "profile-close", "profile-retire-ready", "profile-mapping-refused")
        forbidden = ("profile-complete", "profile-revoked", "profile-reaped")
        if case == "poll-reentrant-display-close":
            required += ("profile-display-closed",)
        else:
            forbidden += ("profile-display-closed",)
    elif case in DISPLAY_LOSS:
        required += ("profile-populated", "profile-close", "profile-display-closed", "profile-retire-ready")
        forbidden = ("profile-complete", "profile-revoked", "profile-reaped")
    elif case == "close-busy":
        required += ("profile-close-requested", "profile-close", "profile-close-aborted", "profile-reaped")
        forbidden = ("profile-complete", "profile-detaching", "profile-detached", "profile-retire-ready",
                     "profile-exit-success", "profile-display-closed", "profile-revoked", "profile-retiring",
                     "profile-detach-closed", "profile-detach-expired", "profile-detach-revoked")
    elif case == "source-lock":
        required += ("profile-complete", "profile-revoked", "profile-reaped")
        forbidden = ("profile-retiring", "profile-retire-ready", "profile-display-closed")
    else:
        required += ("profile-complete", "profile-retire-ready")
        forbidden = ("profile-display-closed", "profile-revoked", "profile-reaped")
    if case not in DETACH and case not in DETACH_FAULT and case not in CLOSE_SUCCESS and case not in CLOSE_BUSY:
        forbidden += ("profile-detaching", "profile-detached", "profile-exit-success",
                      "profile-detach-closed", "profile-detach-expired", "profile-detach-revoked")
    if case not in CLOSE_SUCCESS and case not in CLOSE_BUSY:
        forbidden += ("profile-close-requested", "profile-close-aborted")
    if case not in MAPPING_POLL_REFUSAL:
        forbidden += ("profile-mapping-refused",)
    if case == "poll-reentrant-storage-loss":
        required += ("profile-storage-lost",)
    else:
        forbidden += ("profile-storage-lost",)
    if not all(window._marker(runtime / name) for name in required):
        raise window.FixtureError()
    if any((runtime / name).exists() or (runtime / name).is_symlink() for name in forbidden):
        raise window.FixtureError()


def run(prefix: Path, offline: bool = True, case: str = "normal", *,
        release: bool = False, encrypted_startup: bool = False) -> dict[str, object]:
    _release_flag(release)
    renderer_startup = _renderer_startup(encrypted_startup)
    if sys_platform() != "linux" or os.getuid() == 0 or case not in CASES:
        raise window.FixtureError()
    scratch = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-profile.", dir="/tmp"))
    runtime = scratch / "runtime"
    runtime.mkdir(mode=0o700)
    socket = runtime / "wayland-0"
    if len(os.fsencode(socket)) > 107:
        raise window.FixtureError()
    compositor = build = cargo = None
    deadline = time.monotonic() + 300
    with tempfile.TemporaryFile() as output:
        try:
            command, environment = window._commands(prefix, runtime)
            compositor = subprocess.Popen(command, cwd=runtime, env=environment,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, start_new_session=True)
            window._ready(compositor, socket, time.monotonic() + 5)
            build_command = _build_command(offline, release, encrypted_startup)
            build = subprocess.Popen(build_command, cwd=ROOT, env=_cargo_environment(socket, case),
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                close_fds=True, start_new_session=True)
            while (status := window._observe(build)) is None:
                if window._observe(compositor) is not None or time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > 2 * 1024 * 1024:
                    raise window.FixtureError()
                time.sleep(.02)
            if (status.si_code != os.CLD_EXITED or status.si_status != 0
                    or time.monotonic() >= deadline or window._observe(compositor) is not None):
                raise window.FixtureError()
            test_command = _test_command(offline, release, encrypted_startup)
            environment = _cargo_environment(socket, case)
            environment["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"] = "1"
            cargo = subprocess.Popen(test_command, cwd=ROOT, env=environment,
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                close_fds=True, start_new_session=True)
            while (status := window._observe(cargo)) is None:
                if window._observe(compositor) is not None or time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > 2 * 1024 * 1024:
                    raise window.FixtureError()
                time.sleep(.02)
            if (status.si_code != os.CLD_EXITED or status.si_status != 0
                    or time.monotonic() >= deadline or window._observe(compositor) is not None):
                raise window.FixtureError()
            output.seek(0)
            _execution_witness(output.read(2 * 1024 * 1024 + 1))
            if not window._marker(runtime / "complete"):
                raise window.FixtureError()
            _profile_witness(runtime, case)
        except (window.FixtureError, OSError):
            raise window.FixtureError() from None
        finally:
            first = None
            for child in (cargo, build, compositor):
                try:
                    window._stop(child)
                except Exception as error:  # cleanup every owned process
                    if first is None:
                        first = error
            if first is not None:
                raise window.FixtureError() from None
    return {"schema": "wobbegong.gtk-profile-evidence.v1", "passed": True,
            "build_profile": "release" if release else "debug",
            "renderer_startup": renderer_startup,
            "case": case, "display": "owned-headless-wayland",
            "profile_mapping": True,
            "profile_display_closed": case in DISPLAY_LOSS or case == "poll-reentrant-display-close",
            "mapping_poll_refused": case in MAPPING_POLL_REFUSAL,
            "selected_source_revoked": case == "source-lock",
            "profile_detached": case in DETACH or case in DETACH_FAULT or case in CLOSE_SUCCESS,
            "production_display_admission": False}


def sys_platform() -> str:
    return __import__("sys").platform


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--weston-prefix", type=window._prefix, default=Path("/usr"))
    parser.add_argument("--case", choices=CASES, default="normal")
    parser.add_argument("--release", action="store_true",
                        help="Build and test with the existing Cargo release profile")
    parser.add_argument("--encrypted-startup", action="store_true",
                        help="Select the explicit encrypted renderer-startup fixture mode")
    options = parser.parse_args()
    try:
        result = run(options.weston_prefix, case=options.case, release=options.release,
                     encrypted_startup=options.encrypted_startup)
    except (window.FixtureError, OSError):
        result = {"schema": "wobbegong.gtk-profile-evidence.v1", "passed": False,
                  "build_profile": "release" if options.release else "debug",
                  "renderer_startup": _renderer_startup(options.encrypted_startup),
                  "reason": "fixture unavailable or failed", "production_display_admission": False}
        print(json.dumps(result, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
