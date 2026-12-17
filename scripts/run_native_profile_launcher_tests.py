#!/usr/bin/env python3
"""Owned namespace evidence for the normal parent/client, never an app launcher."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import run_gtk_window_tests as window

ROOT = window.ROOT
OUTPUT_LIMIT = 2 * 1024 * 1024
ARTIFACT_LIMIT = 64 * 1024 * 1024
CASES = ("inspect", "source-lock", "parent-term", "window-close", "authenticated-window-close",
         "keyboard-close", "authenticated-keyboard-close", "authenticated-unlock-lock")
CLOSE_CASES = ("window-close", "authenticated-window-close")
INPUT_CASES = ("keyboard-close", "authenticated-keyboard-close", "authenticated-unlock-lock")
AUTH_CASES = ("authenticated-window-close", "authenticated-keyboard-close", "authenticated-unlock-lock")
CEREMONY = "authenticated-unlock-lock"
AUTH_PROGRAMS = (
    ("wobbegong-secure-client-gtk-control", "linux-gtk-authentication-prompt-client", "wobbegong-authentication-prompt"),
    ("wobbegong-secure-endpoint", "native-linux-authentication-worker-evidence", "wobbegong-native-authentication-worker"),
    ("wobbegong-secure-client-session", "linux-client-exec-evidence", "wobbegong-client-exec-evidence"),
)
PARENT = "wobbegong-native-profile-launcher"
CLIENT = "wobbegong-encrypted-profile-client"
HELPERS = ("native_profile_launcher_namespace.py", "native_profile_launcher_fixture.py")
WESTON = ("bin/weston", "lib/libweston-15.so.0.0.1",
          "lib/libweston-15/headless-backend.so", "lib/weston/kiosk-shell.so",
          "lib/weston/libexec_weston.so.0.0.0")
LINKS = {"lib/libweston-15.so": "libweston-15.so.0",
         "lib/libweston-15.so.0": "libweston-15.so.0.0.1",
         "lib/weston/libexec_weston.so": "libexec_weston.so.0",
         "lib/weston/libexec_weston.so.0": "libexec_weston.so.0.0.0"}


class NativeFailure(window.FixtureError):
    def __init__(self, phase: str):
        self.phase = phase


def _failure_phase(output: bytes) -> str:
    records = [line for line in output.splitlines() if line.startswith(b"WBG_NATIVE_PARENT ")]
    allowed = {b"WBG_NATIVE_PARENT namespace refused": "namespace"}
    allowed.update({b"WBG_NATIVE_PARENT phase " + phase.encode("ascii"): phase
                    for phase in ("entry", "setup", "bus", "compositor", "scope", "launch", "scene",
                                  "namespace", "namespace-artifacts", "namespace-policy", "namespace-ledger",
                                  "control", "control-no-title", "control-no-pid", "control-stop",
                                  "close-control", "close-request", "input-control", "input-request", "input-retire", "prepare",
                                  "auth-config", "auth-service", "auth-program", "launch-parent-exited", "launch-no-child",
                                  "scene-parent-exited", "scene-child-exited", "scene-title-only",
                                  "scene-pid-only", "scene-empty", "scene-no-header", "scene-no-view",
                                  "scene-title-truncated", "scene-no-toplevel",
                                  "scene-no-toplevel-busy", "scene-no-toplevel-futex",
                                  "scene-no-toplevel-waiting",
                                  "custody-service", "counter-provision", "counter-service", "profile-seed",
                                  "profile-list", "select", "unlock", "unlock-parent-exited", "prompt-scene", "prompt-submit", "custody-acquire",
                                  "unlock-debited", "unlock-no-debit",
                                  "prompt-exited-debited", "prompt-exited-no-debit", "prompt-title-only", "prompt-pid-only", "prompt-no-toplevel", "prompt-scene-observer",
                                  "prompt-fixture-deadline", "prompt-observer-deadline", "prompt-observer-child-bound",
                                  "prompt-observer-denied", "prompt-candidate-executable", "prompt-candidate-identity",
                                  "prompt-single-thread", "prompt-multithread",
                                  "prompt-no-toplevel-busy",
                                  "navigation-parent-exited", "prompt-parent-exited",
                                  "profile-list-parent-exited", "select-parent-exited", "prompt-submit-parent-exited",
                                  "custody-parent-exited", "ui-lock-parent-exited", "ceremony-retire-parent-exited",
                                  "ui-lock-navigation", "ui-lock-activation",
                                  "ui-lock-navigation-parent-retired", "ui-lock-navigation-parent-failed",
                                  "ui-lock-activation-parent-retired", "ui-lock-activation-parent-failed",
                                  "public-frame", "public-frame-output",
                                  "ui-lock", "profile-reopen", "ceremony-retire", "stop", "complete")})
    if len(output) <= OUTPUT_LIMIT and len(records) == 1:
        return allowed.get(records[0], "unclassified")
    return "unclassified"


def _copy(source: Path, target: Path, *, executable: bool = False) -> str:
    """Copy bounded regular bytes, with no source symlink or metadata race."""
    fd = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= ARTIFACT_LIMIT:
            raise window.FixtureError()
        digest = hashlib.sha256()
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with target.open("xb") as output:
            total = 0
            while chunk := stream.read(16384):
                total += len(chunk)
                if total > ARTIFACT_LIMIT:
                    raise window.FixtureError()
                digest.update(chunk)
                output.write(chunk)
            after = os.fstat(stream.fileno())
            identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode,
                                  s.st_uid, s.st_gid, s.st_mtime_ns, s.st_ctime_ns)
            if total != before.st_size or identity(before) != identity(after):
                raise window.FixtureError()
        target.chmod(0o555 if executable else 0o444)
        return digest.hexdigest()


def _wait(child, output, deadline: float) -> int:
    while True:
        state = window._observe(child)
        if time.monotonic() >= deadline or os.fstat(output.fileno()).st_size > OUTPUT_LIMIT:
            raise window.FixtureError()
        if state is not None:
            if state.si_code != os.CLD_EXITED:
                raise window.FixtureError()
            return state.si_status
        time.sleep(.02)


def _close_fds(descriptors: list[int]) -> None:
    failed = False
    while descriptors:
        fd = descriptors.pop()
        try:
            os.close(fd)
        except OSError:
            failed = True
    if failed:
        raise window.FixtureError()


def _cleanup(children, descriptors: list[int]) -> None:
    failed = False
    try:
        _close_fds(descriptors)
    except Exception:
        failed = True
    for child in reversed(children):
        try:
            window._stop(child)
        except Exception:
            failed = True
    if failed:
        raise window.FixtureError()


def _report(output: bytes, case: str) -> dict:
    # Exact last fixed record; arbitrary compiler/child output is never forwarded.
    if case not in CASES or len(output) > OUTPUT_LIMIT or not output.endswith(b"\n"):
        raise window.FixtureError()
    records = [line for line in output.splitlines() if line.startswith(b"WBG_NATIVE_PARENT ")]
    if len(records) != 1:
        raise window.FixtureError()
    expected = b"WBG_NATIVE_PARENT " + case.encode("ascii") + b" passed"
    if records[0] != expected or output.splitlines()[-1] != expected:
        raise window.FixtureError()
    report = {"schema": "wobbegong.native-parent-evidence.v1", "case": case,
            "passed": True, "normal_parent": True, "normal_client": True,
            "synthetic_login_service": True, "production_admission": False}
    if case in AUTH_CASES:
        report.update(authentication_configured=True, authentication_attempted=False,
                      custody_unlocked=False, idle_counter_fixture=True)
    if case in INPUT_CASES:
        report.update(synthetic_keyboard_input=True, human_consent=False,
                      authentication_attempted=False, custody_unlocked=False)
    if case == CEREMONY:
        report.update(authentication_attempted=True, custody_unlocked=True,
                      idle_counter_fixture=False, standalone_counter=True, synthetic_pam=True,
                      memory_only_secret_service=True, lock_and_reopen=True, human_consent=False)
    return report


def run(prefix: Path, debug: Path, case: str, control: Path,
        close_module: Path | None = None, input_module: Path | None = None,
        screenshooter: Path | None = None) -> dict:
    if sys.platform != "linux" or os.getuid() == 0 or case not in CASES:
        raise window.FixtureError()
    if (case in CLOSE_CASES) != (close_module is not None):
        raise window.FixtureError()
    if (case in INPUT_CASES) != (input_module is not None):
        raise window.FixtureError()
    if screenshooter is not None and case != CEREMONY:
        raise window.FixtureError()
    for path in (prefix, debug, control):
        window._prefix(str(path))
    if close_module is not None:
        window._prefix(str(close_module))
    if input_module is not None:
        window._prefix(str(input_module))
    if screenshooter is not None:
        window._prefix(str(screenshooter))
    # Public source/binaries only here. Private profile/custody runtime later
    # dies with the bounded namespace tmpfs. The full ceremony separately owns
    # a retained fresh on-disk counter ledger; optional public PNGs also remain.
    stage = Path(tempfile.mkdtemp(prefix="wobbegong-native-parent.", dir="/tmp"))
    stage.chmod(0o755)
    (stage / "root").mkdir(mode=0o755)
    if screenshooter is not None:
        (stage / "captures").mkdir(mode=0o700)
        _copy(screenshooter, stage / "screenshooter", executable=True)
    ledger = None
    if case == CEREMONY:
        ledger = Path(tempfile.mkdtemp(prefix="wbg-parent-counter.", dir=ROOT / "target"))
        ledger.chmod(0o755)
    deadline = time.monotonic() + 300
    children = []
    namespace_fds = []
    with tempfile.TemporaryFile() as output:
        try:
            env = {k: v for k, v in os.environ.items() if not k.startswith("WOBBEGONG_")}
            env.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                       CARGO_PROFILE_TEST_DEBUG="0", CARGO_TARGET_DIR=str(ROOT / "target"))
            programs = [
                ("wobbegong-secure-client-gtk-control", "linux-gtk-profile-client", CLIENT),
            ]
            parent_features = "native-linux-client-launcher-evidence"
            if case in AUTH_CASES:
                programs.extend(AUTH_PROGRAMS)
                parent_features += ",native-linux-core-unlock-composition-evidence"
            if case == CEREMONY:
                programs.append(("wobbegong-secure-endpoint",
                                 "native-linux-authentication-attempt-service-evidence",
                                 "wobbegong-native-attempt-service"))
            programs.append(("wobbegong-secure-endpoint", parent_features, PARENT))
            for package, feature, binary in programs:
                command = ["cargo", "build", "--locked", "--offline", "-p", package,
                           "--features", feature, "--bin", binary]
                child = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                    stdout=output, stderr=subprocess.STDOUT, close_fds=True, start_new_session=True)
                children.append(child)
                if _wait(child, output, deadline) != 0:
                    raise window.FixtureError()
            _copy(ROOT / "target/debug" / PARENT, stage / PARENT, executable=True)
            digest = _copy(ROOT / "target/debug" / CLIENT, stage / CLIENT, executable=True)
            if case in AUTH_CASES:
                for _, _, binary in AUTH_PROGRAMS:
                    _copy(ROOT / "target/debug" / binary, stage / binary, executable=True)
            if case == CEREMONY:
                # Only a source-only test target; never compile this helper into
                # the normal parent/client or expose a seeding command there.
                command = ["cargo", "test", "--locked", "--offline", "--no-run",
                    "--message-format=json", "-p", "wobbegong-secure-endpoint",
                    "--features", "native-linux-profile-initialization-evidence,native-linux-client-launcher-evidence",
                    "--test", "native_parent_profile_fixture"]
                with tempfile.TemporaryFile() as build:
                    child = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                        stdout=build, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
                    children.append(child)
                    if _wait(child, build, deadline) != 0:
                        raise window.FixtureError()
                    build.seek(0)
                    data = build.read(OUTPUT_LIMIT + 1)
                artifacts = [entry["executable"] for line in data.splitlines()
                    if (entry := json.loads(line)).get("reason") == "compiler-artifact"
                    and entry.get("target", {}).get("name") == "native_parent_profile_fixture"
                    and entry.get("executable")]
                if len(data) > OUTPUT_LIMIT or len(artifacts) != 1:
                    raise window.FixtureError()
                helper = Path(artifacts[0])
                if helper.parent != ROOT / "target/debug/deps" or not helper.name.startswith("native_parent_profile_fixture-"):
                    raise window.FixtureError()
                _copy(helper, stage / "profile-fixture", executable=True)
                _copy(ROOT / "target/debug/wobbegong-native-attempt-service",
                      stage / "wobbegong-native-attempt-service", executable=True)
                command = ["/usr/bin/cc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wl,-z,relro,-z,now", "-o", str(stage / "pam-fixture.so"),
                    str(ROOT / "testing/native_pam_transaction/module.c"), "-lpam"]
                child = subprocess.Popen(command, cwd=ROOT, env={"PATH": "/usr/bin"},
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                    close_fds=True, start_new_session=True)
                children.append(child)
                if _wait(child, output, min(deadline, time.monotonic() + 20)) != 0:
                    raise window.FixtureError()
                (stage / "pam-fixture.so").chmod(0o444)
                for helper in ("native_profile_authentication_fixture.py", "native_secret_service_fixture.py",
                               "run_native_custody_tests.py"):
                    _copy(ROOT / "scripts" / helper, stage / helper)
            for helper in HELPERS:
                _copy(ROOT / "scripts" / helper, stage / helper)
            for name in WESTON:
                _copy(prefix / name, stage / "weston" / name, executable=True)
            for name, destination in LINKS.items():
                if os.readlink(prefix / name) != destination:
                    raise window.FixtureError()
                (stage / "weston" / name).symlink_to(destination)
            _copy(debug, stage / "weston/bin/weston-debug", executable=True)
            _copy(control, stage / "weston/bin/weston-simple-shm", executable=True)
            if close_module is not None:
                _copy(close_module, stage / "close-module.so", executable=True)
            if input_module is not None:
                _copy(input_module, stage / "input-module.so", executable=True)
            for name in ("user", "mnt", "pid", "net"):
                namespace_fds.append(os.open(f"/proc/self/ns/{name}", os.O_RDONLY | os.O_CLOEXEC))
            command = ["/usr/bin/unshare", "--user", "--map-auto", "--map-current-user",
                       "--mount", "--mount-proc", "--pid", "--net", "--fork", "--kill-child",
                       "--propagation", "private", "--setuid", "0", "--setgid", "0",
                       "/usr/bin/python3", "-B", str(stage / HELPERS[0]), str(stage),
                       str(os.getuid()), str(os.getgid()), digest, case,
                       *map(str, namespace_fds)]
            if ledger is not None:
                command.append(str(ledger))
            child = subprocess.Popen(command, cwd="/", env={"PATH": "/usr/bin"},
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                close_fds=True, pass_fds=namespace_fds, start_new_session=True)
            children.append(child)
            _close_fds(namespace_fds)
            status = _wait(child, output, min(deadline, time.monotonic() + 60))
            output.seek(0)
            captured = output.read(OUTPUT_LIMIT + 1)
            if status != 0:
                raise NativeFailure(_failure_phase(captured))
            result = _report(captured, case)
        finally:
            _cleanup(children, namespace_fds)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--weston-prefix", type=window._prefix, required=True)
    parser.add_argument("--weston-debug", type=window._prefix, required=True)
    parser.add_argument("--weston-control", type=window._prefix, required=True,
                        help="independently authorized Weston simple-shm observer control")
    parser.add_argument("--case", choices=CASES, default="inspect")
    parser.add_argument("--close-module", type=window._prefix,
                        help="authorized own-build compositor module; close cases only")
    parser.add_argument("--input-module", type=window._prefix,
                        help="authorized own-build keyboard module; input cases only")
    parser.add_argument("--screenshooter", type=window._prefix,
                        help="explicitly authorized Weston observer; public controls after prompt retirement only")
    args = parser.parse_args()
    if (args.case in CLOSE_CASES) != (args.close_module is not None):
        parser.error("close cases require --close-module; other cases refuse it")
    if (args.case in INPUT_CASES) != (args.input_module is not None):
        parser.error("input cases require --input-module; other cases refuse it")
    if args.screenshooter is not None and args.case != CEREMONY:
        parser.error("public frame diagnostics require the full private ceremony")
    try:
        report = run(args.weston_prefix, args.weston_debug, args.case, args.weston_control,
                     args.close_module, args.input_module, args.screenshooter)
    except (OSError, ValueError, window.FixtureError) as error:
        report = {"schema": "wobbegong.native-parent-evidence.v1", "case": args.case,
                  "passed": False, "reason": "fixture unavailable or failed"}
        if isinstance(error, NativeFailure):
            report["phase"] = error.phase
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
