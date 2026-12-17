#!/usr/bin/env python3
"""Opt-in own-build GTK/Wayland test; never a production display launcher.

Mapped cases require independently authorized Weston 15, native GTK and cached Rust inputs.
No package install, ambient display, runtime GUI environment or bootstrap change.
The temporary selector is baked into this separate fixture's build only.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TEST = "actual_wayland_window_completes_encrypted_diagnostics_and_teardown"
SUPERVISED_TEST = ("integration_evidence::first_device::native_custody::lifecycle::logind::"
                   "fixture_tests::attachment_tests::renderer_startup_gtk_tests::"
                   "actual_mapped_renderer_startup_remains_lifecycle_supervised")
CASES = ("normal", "display-close", "pending-display-close", "reentrant-display-close",
         "close-notify-display-loss", "drop-notify-display-loss",
         "toplevel-notify-display-loss", "parent-exit", "compositor-exit",
         "startup-ready", "startup-timeout", "startup-cancel", "startup-supervised",
         "owned-mapping")
STALLED_CASES = ("startup-timeout", "startup-cancel")
PHASES = ("encrypted", "no-default-display", "display-refused", "display-opened", "display", "widgets", "mapped", "cycles", "parent-observed", "parent-refused", "retired", "peer-failed", "peer-signaled", "peer-segfault", "peer-aborted", "peer-killed", "decoy-mapped", "owned-unmapped", "owned-mapping-refused", "decoy-retained")
PREPARATION_LIMIT_SECONDS = 600
RUNTIME_LIMIT_SECONDS = 300
OUTPUT_LIMIT_BYTES = 2 * 1024 * 1024


class FixtureError(Exception):
    """Content-free failure: never forward paths, environment or child output."""


def _prefix(value: str) -> Path:
    path = Path(value)
    if (not path.is_absolute() or ".." in path.parts
            or re.fullmatch(r"[A-Za-z0-9_./-]+", value) is None):
        raise argparse.ArgumentTypeError("Weston prefix must be absolute")
    return path


def _commands(prefix: Path, runtime: Path) -> tuple[list[str], dict[str, str]]:
    _prefix(str(prefix))
    executable = prefix / "bin/weston"
    backend = prefix / "lib/libweston-15/headless-backend.so"
    shell = prefix / "lib/weston/kiosk-shell.so"
    if not all(path.is_file() for path in (executable, backend, shell)):
        raise FixtureError()
    # Explicit headless/pixman and kiosk: no DRM, input devices, nested desktop,
    # default-backend selection, desktop-shell children or configuration loading.
    command = [str(executable), "--backend=headless", "--renderer=pixman",
               "--shell=kiosk-shell.so", "--no-config", "--socket=wayland-0",
               "--width=960", "--height=600", "--idle-time=0"]
    environment = {"PATH": "/usr/bin", "XDG_RUNTIME_DIR": str(runtime),
                   "XDG_CONFIG_HOME": str(runtime / "config"),
                   "XDG_CACHE_HOME": str(runtime / "cache"),
                   "XDG_DATA_HOME": str(runtime / "data"),
                   "LD_LIBRARY_PATH": f"{prefix / 'lib'}:{prefix / 'lib/weston'}",
                   "WESTON_MODULE_MAP": f"headless-backend.so={backend};kiosk-shell.so={shell}"}
    return command, environment


def _ready(child: subprocess.Popen, socket: Path, deadline: float) -> None:
    while time.monotonic() < deadline:
        if _observe(child) is not None:
            raise FixtureError()
        try:
            info = socket.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                raise FixtureError()
            return
        time.sleep(0.01)
    raise FixtureError()


def _observe(child: subprocess.Popen):
    # Retain the exact child PID/PGID reservation until group cleanup. Popen's
    # poll would reap an exited leader while its descendants could still live.
    if child.returncode is not None:
        raise FixtureError()
    try:
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        raise FixtureError() from None


def _stop(child: subprocess.Popen | None) -> None:
    if child is None:
        return
    # Only this harness's own, unreaped session leader/group. No PID discovery,
    # ambient processes, detached service or retry after a lost handle.
    if child.returncode is None:
        _observe(child)
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            raise FixtureError() from None


def _cargo_environment(socket: Path, case: str = "normal") -> dict[str, str]:
    if case not in CASES:
        raise FixtureError()
    # Build driver environment only. LinuxClientChildV1 still execs the actual
    # GTK peer with an empty environment; the selector is an option_env! constant.
    environment = dict(os.environ)
    environment["WOBBEGONG_TEST_WAYLAND_SOCKET"] = str(socket)
    environment["WOBBEGONG_TEST_GTK_CASE"] = "startup-ready" if case == "startup-supervised" else case
    environment["CARGO_PROFILE_TEST_DEBUG"] = "0"
    environment["CARGO_PROFILE_DEV_DEBUG"] = "0"
    return environment


def _bounded_cargo(command: list[str], environment: dict[str, str], output,
                   deadline: float) -> None:
    """Run one own-source preparation command without a compositor."""
    child = None
    try:
        if time.monotonic() >= deadline:
            raise FixtureError()
        child = subprocess.Popen(command, cwd=ROOT, env=environment,
            stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
            close_fds=True, start_new_session=True)
        while (outcome := _observe(child)) is None:
            if (time.monotonic() >= deadline
                    or os.fstat(output.fileno()).st_size > OUTPUT_LIMIT_BYTES):
                raise FixtureError()
            time.sleep(0.02)
        if (time.monotonic() >= deadline
                or outcome.si_code != os.CLD_EXITED or outcome.si_status != 0
                or os.fstat(output.fileno()).st_size > OUTPUT_LIMIT_BYTES):
            raise FixtureError()
    finally:
        _stop(child)


def _preparation_commands(socket: Path, offline: bool,
                          case: str) -> list[tuple[list[str], dict[str, str]]]:
    """Return only the exact own-source targets needed before native runtime."""
    if case == "startup-supervised":
        peer = ["cargo", "build", "--locked"]
        endpoint = ["cargo", "test", "--locked"]
        if offline:
            peer.append("--offline")
            endpoint.append("--offline")
        peer += ["-p", "wobbegong-secure-client-gtk-control", "--features",
                 "linux-gtk-window-tests", "--bin", "wobbegong-gtk-window-peer-fixture"]
        endpoint += ["-p", "wobbegong-secure-endpoint", "--features",
                     "native-linux-client-attachment-tests", "--no-run"]
        environment = _cargo_environment(socket, case)
        environment["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"] = "1"
        return [(peer, _cargo_environment(socket, case)), (endpoint, environment)]
    command = ["cargo", "test", "--locked"]
    if offline:
        command.append("--offline")
    command += ["-p", "wobbegong-secure-client-gtk-control", "--features",
                "linux-gtk-window-tests", "--test", "gtk_window", "--no-run"]
    return [(command, _cargo_environment(socket, case))]


def _runtime_command(socket: Path, offline: bool,
                     case: str) -> tuple[list[str], dict[str, str]]:
    """Return the original exact native-runtime selector without widening it."""
    command = ["cargo", "build", "--locked"]
    command[1] = "test"
    if offline:
        command.append("--offline")
    environment = _cargo_environment(socket, case)
    if case == "startup-supervised":
        command += ["-p", "wobbegong-secure-endpoint", "--features",
                    "native-linux-client-attachment-tests", "--", "--ignored",
                    "--exact", SUPERVISED_TEST, "--test-threads=1"]
        environment["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"] = "1"
    else:
        command += ["-p", "wobbegong-secure-client-gtk-control", "--features",
                    "linux-gtk-window-tests", "--test", "gtk_window", "--",
                    "--ignored", "--exact", TEST, "--test-threads=1"]
    return command, environment


def _execution_witness(output: bytes, case: str) -> None:
    if len(output) > OUTPUT_LIMIT_BYTES:
        raise FixtureError()
    if case == "startup-supervised":
        # Exact selected native function, once, and one nonempty successful
        # suite. Other endpoint binaries legitimately report zero selections.
        selected = re.escape(SUPERVISED_TEST.encode("ascii"))
        if len(re.findall(rb"(?m)^test " + selected + rb" \.\.\. ok\r?$", output)) != 1:
            raise FixtureError()
        summaries = re.findall(rb"(?m)^test result: ok\. ([1-9][0-9]*) passed;", output)
        if summaries != [b"1"] or not re.search(
                rb"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;", output):
            raise FixtureError()
    elif not re.search(
            rb"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;", output):
        raise FixtureError()


def _marker(path: Path) -> bool:
    # Markers are empty, fixed-name synthetic observations, never application
    # data or authority. Metadata-only reads cannot block on a substituted FIFO.
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            and info.st_uid == os.getuid() and info.st_size == 0)


def _advance_fault(compositor: subprocess.Popen, runtime: Path,
                   case: str, injected: bool) -> bool:
    if injected:
        if case != "compositor-exit" or compositor.returncode != -signal.SIGKILL:
            raise FixtureError()
        return True
    if _observe(compositor) is not None:
        raise FixtureError()
    if case != "compositor-exit" or not _marker(runtime / "fault-ready"):
        return False
    if not all(_marker(runtime / name) for name in (
            "retire-ready", "phase-cycles", "phase-mapped")):
        raise FixtureError()
    # Only the compositor created by this run, after checked encrypted/mapped
    # preparation and parent protocol pause. Never signal a PID read from a file.
    _stop(compositor)
    if compositor.returncode != -signal.SIGKILL:
        raise FixtureError()
    descriptor = os.open(runtime / "fault-injected", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(descriptor)
    return True


def _startup_witness(runtime: Path, case: str) -> None:
    if case == "owned-mapping":
        if not all(_marker(runtime / name) for name in (
                "phase-decoy-mapped", "phase-owned-unmapped", "phase-mapped",
                "phase-mapped-before-encryption", "phase-encrypted",
                "phase-cycles", "phase-owned-mapping-refused", "phase-decoy-retained",
                "phase-retired")):
            raise FixtureError()
    elif case == "startup-supervised":
        if not all(_marker(runtime / name) for name in (
                "phase-encrypted", "phase-mapped", "phase-cycles", "retiring",
                "startup-completed", "startup-supervised", "startup-revoked", "startup-reaped")):
            raise FixtureError()
        if any(os.path.lexists(runtime / name) for name in (
                "retire-ready", "phase-retired", "startup-expired", "startup-cancelled")):
            raise FixtureError()
    elif case == "startup-ready":
        if not all(_marker(runtime / name) for name in (
                "startup-completed", "phase-mapped", "phase-cycles", "phase-retired")):
            raise FixtureError()
    elif case in STALLED_CASES:
        selected = "startup-expired" if case == "startup-timeout" else "startup-cancelled"
        opposite = "startup-cancelled" if case == "startup-timeout" else "startup-expired"
        if not all(_marker(runtime / name) for name in (
                "phase-encrypted", "phase-no-default-display", "startup-request-observed",
                selected, "startup-reaped")):
            raise FixtureError()
        # A wrong-type/nonempty/symlink entry is not absence. Neither a native
        # return nor a renderer completion may masquerade as blocked startup.
        if any(os.path.lexists(runtime / name) for name in (
                opposite, "phase-display-opened", "phase-display", "phase-display-refused",
                "phase-widgets", "phase-mapped", "phase-cycles", "phase-retired",
                "startup-completed")):
            raise FixtureError()


def run(prefix: Path, offline: bool = True, case: str = "normal") -> dict[str, object]:
    if sys.platform != "linux" or os.getuid() == 0 or case not in CASES:
        raise FixtureError()
    compositor = cargo = None
    stalled = case in STALLED_CASES
    injected = False
    # Keep failure artifacts private for inspection, never overwrite an earlier
    # run or remove a preexisting directory. There is no application/key state.
    scratch = Path(tempfile.mkdtemp(prefix="wobbegong-gtk-window.", dir="/tmp"))
    runtime = scratch / "runtime"
    runtime.mkdir(mode=0o700)
    socket = runtime / "wayland-0"
    if len(os.fsencode(socket)) > 107:
        raise FixtureError()
    # Compiler output is bounded and discarded, not copied into GUI/API logs.
    phase = "cargo-prepare"
    with tempfile.TemporaryFile() as compiler_output:
        try:
            preparation_deadline = time.monotonic() + PREPARATION_LIMIT_SECONDS
            for command, environment in _preparation_commands(socket, offline, case):
                _bounded_cargo(command, environment, compiler_output, preparation_deadline)
            # Preparation diagnostics are not native-runtime evidence and must
            # not affect the exact execution witness below.
            compiler_output.seek(0)
            compiler_output.truncate(0)
            phase = "compositor-start"
            if not stalled:
                command, environment = _commands(prefix, runtime)
                compositor = subprocess.Popen(command, cwd=runtime, env=environment,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True)
                _ready(compositor, socket, time.monotonic() + 5)
            phase = "cargo-test"
            command, environment = _runtime_command(socket, offline, case)
            cargo = subprocess.Popen(command, cwd=ROOT, env=environment,
                stdin=subprocess.DEVNULL, stdout=compiler_output, stderr=subprocess.STDOUT,
                close_fds=True, start_new_session=True)
            deadline = time.monotonic() + RUNTIME_LIMIT_SECONDS
            while (outcome := _observe(cargo)) is None:
                if compositor is not None:
                    injected = _advance_fault(compositor, runtime, case, injected)
                if (time.monotonic() >= deadline
                        or os.fstat(compiler_output.fileno()).st_size > OUTPUT_LIMIT_BYTES):
                    raise FixtureError()
                time.sleep(0.02)
            if outcome.si_code != os.CLD_EXITED or outcome.si_status != 0:
                raise FixtureError()
            if time.monotonic() >= deadline:
                raise FixtureError()
            if case == "compositor-exit":
                if (not injected or not _marker(runtime / "fault-injected")
                        or not _marker(runtime / "fault-observed")):
                    raise FixtureError()
            elif compositor is not None and _observe(compositor) is not None:
                raise FixtureError()
            phase = "execution-witness"
            compiler_output.seek(0)
            output = compiler_output.read(2 * 1024 * 1024 + 1)
            # Cargo can exit successfully after selecting zero tests. Never
            # promote that to GTK execution evidence.
            _execution_witness(output, case)
            if not _marker(runtime / "complete"):
                raise FixtureError()
            _startup_witness(runtime, case)
            if case == "parent-exit" and not all(_marker(runtime / name) for name in (
                    "parent-cleanup-checked", "parent-ready", "parent-stopped", "phase-parent-observed",
                    "phase-parent-refused", "phase-retired", "parent-reaped")):
                raise FixtureError()
        except (FixtureError, OSError):
            # Fixed synthetic stage names only; no child output or paths escape.
            observed = [name for name in PHASES if _marker(runtime / f"phase-{name}")]
            raise FixtureError(phase, observed) from None
        finally:
            # Attempt both cleanup owners even if the first reports failure.
            try:
                _stop(cargo)
            finally:
                _stop(compositor)
    return {"schema": "wobbegong.gtk-window-evidence.v1", "passed": True,
            "display": "owned-silent-wayland" if stalled else "owned-headless-wayland",
            "gtk_mapping": not stalled,
            "case": case, "encrypted_diagnostic_cycles": 0 if stalled else 3,
            "weak_widget_retirement": not stalled and case not in ("compositor-exit", "startup-supervised"),
            "renderer_startup_deadline_retained": case.startswith("startup-"),
            "startup_stop_signal": 9 if stalled or case == "startup-supervised" else None,
            "continuous_lifecycle_supervision": case == "startup-supervised",
            "native_disconnect_exit": 1 if case == "compositor-exit" else None,
            "parent_loss_reparenting": case == "parent-exit",
            "cold_build_preparation_bound_seconds": PREPARATION_LIMIT_SECONDS,
            "native_runtime_observation_bound_seconds": RUNTIME_LIMIT_SECONDS,
            "production_display_admission": False, "physical_display": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--weston-prefix", type=_prefix, default=Path("/usr"),
                        help="independently authorized Weston 15 prefix; never installed by this tool")
    parser.add_argument("--case", choices=CASES, default="normal")
    options = parser.parse_args()
    try:
        result = run(options.weston_prefix, case=options.case)
    except (FixtureError, OSError) as error:
        phase, observed = "setup-or-cleanup", []
        if isinstance(error, FixtureError) and len(error.args) == 2:
            phase, observed = error.args
        print(json.dumps({"schema": "wobbegong.gtk-window-evidence.v1", "passed": False,
                          "reason": "fixture unavailable or failed", "phase": phase,
                          "observed_test_stages": observed, "production_display_admission": False}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
