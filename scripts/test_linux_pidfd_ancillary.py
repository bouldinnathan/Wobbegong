#!/usr/bin/env python3
"""Run the bounded Linux pidfd ancillary qualification matrix."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
BOUNDARY_MANIFEST = "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/Cargo.toml"
HARNESS_MANIFEST = "testing/pidfd_ancillary/Cargo.toml"
FEATURE = "native-linux-graphical-launch-authority-evidence"
TOOLCHAIN = Path.home() / ".rustup/toolchains/1.91.0-x86_64-unknown-linux-gnu/bin"
PINNED_CARGO = str(TOOLCHAIN / "cargo")
PINNED_RUSTC = str(TOOLCHAIN / "rustc")
PINNED_RUSTDOC = str(TOOLCHAIN / "rustdoc")
PR_SET_CHILD_SUBREAPER = 36
OUTPUT_TAIL_LINES = 12
OUTPUT_LINE_LIMIT = 500


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def enable_child_subreaper() -> bool:
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0


def compiler_identity(executable: str) -> dict[str, str]:
    output = subprocess.check_output(
        [executable, "-vV"],
        cwd=ROOT,
        text=True,
        stderr=subprocess.DEVNULL,
    )
    fields = {}
    for line in output.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            fields[key.lower().replace("-", "_").replace(" ", "_")] = value
        elif line.startswith("rustc "):
            fields["banner"] = line
    return {
        key: fields[key]
        for key in ("banner", "release", "commit_hash", "commit_date", "host", "llvm_version")
        if key in fields
    }


def os_identity() -> dict[str, str]:
    pretty_name = "unavailable"
    os_release = Path("/etc/os-release")
    if os_release.is_file():
        for line in os_release.read_text().splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty_name = line.split("=", 1)[1].strip().strip('"')
                break
    return {
        "distribution": pretty_name,
        "system": platform.system(),
        "kernel_release": platform.release(),
        "machine": platform.machine(),
    }


def redacted_command(command: list[str]) -> list[str]:
    result = []
    for value in command:
        value = value.replace(str(TOOLCHAIN), "<rust-1.91-toolchain>")
        value = value.replace(str(ROOT), "<repository>")
        if value == sys.executable:
            value = "<python>"
        result.append(value)
    return result


def redact_output_line(line: str) -> str:
    line = line.replace(str(ROOT), "<repository>")
    line = line.replace(str(TOOLCHAIN), "<rust-1.91-toolchain>")
    line = re.sub(r"(?<![A-Za-z0-9_.-])/(?:[^\s:'\"`]+/?)+", "<path>", line)
    line = re.sub(r"\bb['\"][^'\"]*['\"]", "<message-bytes>", line)
    line = re.sub(r"\b(?:state|records|ledger|runtime)/[^\s:'\"`]+", "<state-path>", line)
    line = re.sub(r"\b(?:left|right):\s*.*", "comparison-operand=<redacted>", line)
    line = re.sub(r"\[(?:\s*-?\d+\s*,?)+\]", "<numeric-vector-redacted>", line)
    line = re.sub(
        r"\b(?:pid|uid|gid|fd|descriptor|identity)\s*[=:\s]\s*-?\d+\b",
        "<numeric-identity-redacted>",
        line,
        flags=re.IGNORECASE,
    )
    line = re.sub(
        r"\bcredentials?\s*[=:]\s*(?=[{\[(\d-])[^,;]+",
        "credentials=<redacted>",
        line,
        flags=re.IGNORECASE,
    )
    return line[-OUTPUT_LINE_LIMIT:]


def redaction_probe() -> bool:
    synthetic = '<path> state/private-record b"message" credentials={pid: 4242} pid=4242 fd=9'
    redacted = redact_output_line(synthetic)
    return all(
        forbidden not in redacted
        for forbidden in ("private-record", 'b"message"', "4242", "pid:", "pid=", "fd=")
    )


def process_group_exists(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def reap_group_children(group: int, deadline: float) -> tuple[int, bool]:
    reaped = 0
    while time.monotonic() < deadline:
        try:
            child, _status = os.waitpid(-group, os.WNOHANG)
        except ChildProcessError:
            return reaped, not process_group_exists(group)
        if child > 0:
            reaped += 1
            continue
        if not process_group_exists(group):
            return reaped, True
        time.sleep(0.01)
    return reaped, not process_group_exists(group)


def run_owned_session(
    command: list[str],
    environment: dict[str, str] | None,
    timeout: int,
) -> dict[str, object]:
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    group = process.pid
    try:
        group_identity_verified = os.getpgid(process.pid) == group
    except ProcessLookupError:
        group_identity_verified = process.poll() is not None
    timed_out = False
    termination = "normal"
    timeout_group_identity_verified: bool | None = None
    descendants_reaped = 0
    group_empty_verified: bool | None = None
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        termination = "timeout-term-kill-reap"
        try:
            timeout_group_identity_verified = os.getpgid(process.pid) == group
        except ProcessLookupError:
            timeout_group_identity_verified = False
        if timeout_group_identity_verified and process_group_exists(group):
            os.killpg(group, signal.SIGTERM)
        try:
            output, _ = process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            if timeout_group_identity_verified and process_group_exists(group):
                os.killpg(group, signal.SIGKILL)
            output, _ = process.communicate(timeout=2)
        if timeout_group_identity_verified and process_group_exists(group):
            os.killpg(group, signal.SIGKILL)
        descendants_reaped, group_empty_verified = reap_group_children(
            group, time.monotonic() + 2
        )
    exit_code = 124 if timed_out else process.returncode
    if (
        not group_identity_verified
        or timeout_group_identity_verified is False
        or group_empty_verified is False
    ):
        exit_code = 125
    return {
        "output": output,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "termination": termination,
        "session_group_verified": group_identity_verified,
        "timeout_group_identity_verified": timeout_group_identity_verified,
        "descendants_reaped": descendants_reaped,
        "group_empty_verified": group_empty_verified,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--quick",
        action="store_true",
        help="skip current-toolchain and scoped dependency-policy commands",
    )
    args = parser.parse_args()

    required_tools = {
        "pinned_cargo": PINNED_CARGO,
        "pinned_rustc": PINNED_RUSTC,
        "pinned_rustdoc": PINNED_RUSTDOC,
    }
    missing = [name for name, path in required_tools.items() if not Path(path).is_file()]
    if missing:
        print(json.dumps({"passed": False, "errors": [f"missing required tool: {name}" for name in missing]}))
        return 1
    subreaper_enabled = enable_child_subreaper()
    if not subreaper_enabled:
        print(json.dumps({"passed": False, "errors": ["child subreaper unavailable"]}))
        return 1
    redaction_probe_passed = redaction_probe()
    if not redaction_probe_passed:
        print(json.dumps({"passed": False, "errors": ["retained-output redaction probe failed"]}))
        return 1
    compiler_versions = {
        "rust_1_91": compiler_identity(PINNED_RUSTC),
        "current": compiler_identity("rustc"),
    }
    timeout_probe = run_owned_session(
        [
            sys.executable,
            "-c",
            "import subprocess,sys,time; subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)']); time.sleep(30)",
        ],
        None,
        1,
    )
    timeout_probe_passed = (
        timeout_probe["exit_code"] == 124
        and timeout_probe["timed_out"] is True
        and timeout_probe["session_group_verified"] is True
        and timeout_probe["timeout_group_identity_verified"] is True
        and timeout_probe["group_empty_verified"] is True
    )
    if not timeout_probe_passed:
        print(
            json.dumps(
                {
                    "passed": False,
                    "errors": ["owned-session timeout cleanup probe failed"],
                    "timeout_cleanup_probe": {
                        key: timeout_probe[key]
                        for key in (
                            "exit_code",
                            "timed_out",
                            "termination",
                            "session_group_verified",
                            "timeout_group_identity_verified",
                            "descendants_reaped",
                            "group_empty_verified",
                        )
                    },
                }
            )
        )
        return 1

    pinned_env = {
        "RUSTC": PINNED_RUSTC,
        "RUSTDOC": PINNED_RUSTDOC,
    }
    commands: list[tuple[str, list[str], dict[str, str], int]] = [
        (
            "deterministic-validator",
            [sys.executable, "scripts/validate_linux_pidfd_ancillary.py"],
            {},
            60,
        ),
        (
            "rust-1.91-boundary-fmt",
            [PINNED_CARGO, "fmt", "--manifest-path", BOUNDARY_MANIFEST, "--", "--check"],
            pinned_env,
            60,
        ),
        (
            "rust-1.91-harness-fmt",
            [PINNED_CARGO, "fmt", "--manifest-path", HARNESS_MANIFEST, "--", "--check"],
            pinned_env,
            60,
        ),
        (
            "rust-1.91-boundary-clippy",
            [
                PINNED_CARGO,
                "clippy",
                "--locked",
                "--manifest-path",
                BOUNDARY_MANIFEST,
                "--target-dir",
                "target",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            pinned_env,
            180,
        ),
        (
            "rust-1.91-boundary-unit-model-fuzz",
            [
                PINNED_CARGO,
                "test",
                "--locked",
                "--manifest-path",
                BOUNDARY_MANIFEST,
                "--target-dir",
                "target",
                "--",
                "--test-threads=1",
                "--nocapture",
            ],
            pinned_env,
            180,
        ),
        (
            "rust-1.91-isolated-fd-zero",
            [
                PINNED_CARGO,
                "test",
                "--locked",
                "--manifest-path",
                BOUNDARY_MANIFEST,
                "--target-dir",
                "target",
                "--lib",
                "descriptor_zero",
                "--",
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ],
            pinned_env,
            120,
        ),
        (
            "rust-1.91-native-eintr",
            [
                PINNED_CARGO,
                "test",
                "--locked",
                "--manifest-path",
                BOUNDARY_MANIFEST,
                "--target-dir",
                "target",
                "--lib",
                "sys::tests::native_eintr_is_observed_and_retried",
                "--",
                "--ignored",
                "--exact",
                "--test-threads=1",
                "--nocapture",
            ],
            pinned_env,
            120,
        ),
        (
            "rust-1.91-native-harness-clippy",
            [
                PINNED_CARGO,
                "clippy",
                "--locked",
                "--manifest-path",
                HARNESS_MANIFEST,
                "--target-dir",
                "target",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            pinned_env,
            180,
        ),
        (
            "rust-1.91-native-harness",
            [
                PINNED_CARGO,
                "run",
                "--locked",
                "--manifest-path",
                HARNESS_MANIFEST,
                "--target-dir",
                "target",
            ],
            pinned_env,
            240,
        ),
        (
            "rust-1.91-default-off-endpoint",
            [PINNED_CARGO, "check", "--locked", "-p", "wobbegong-secure-endpoint"],
            pinned_env,
            300,
        ),
        (
            "rust-1.91-optional-endpoint-integration",
            [
                PINNED_CARGO,
                "check",
                "--locked",
                "-p",
                "wobbegong-secure-endpoint",
                "--features",
                FEATURE,
            ],
            pinned_env,
            300,
        ),
        (
            "rust-1.91-optional-endpoint-strict-clippy",
            [
                PINNED_CARGO,
                "clippy",
                "--locked",
                "-p",
                "wobbegong-secure-endpoint",
                "--features",
                FEATURE,
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
            pinned_env,
            600,
        ),
        (
            "root-metadata-locked",
            [PINNED_CARGO, "metadata", "--locked", "--format-version", "1", "--no-deps"],
            pinned_env,
            120,
        ),
    ]
    if not args.quick:
        commands.extend(
            [
                (
                    "current-boundary-clippy",
                    [
                        "cargo",
                        "clippy",
                        "--locked",
                        "--manifest-path",
                        BOUNDARY_MANIFEST,
                        "--target-dir",
                        "target",
                        "--all-targets",
                        "--",
                        "-D",
                        "warnings",
                    ],
                    {},
                    180,
                ),
                (
                    "current-native-harness",
                    [
                        "cargo",
                        "run",
                        "--locked",
                        "--manifest-path",
                        HARNESS_MANIFEST,
                        "--target-dir",
                        "target",
                    ],
                    {},
                    240,
                ),
                (
                    "cargo-deny-boundary",
                    [
                        "cargo",
                        "deny",
                        "--manifest-path",
                        BOUNDARY_MANIFEST,
                        "--config",
                        "deny.toml",
                        "--locked",
                        "check",
                    ],
                    {},
                    300,
                ),
                (
                    "cargo-deny-harness",
                    [
                        "cargo",
                        "deny",
                        "--manifest-path",
                        HARNESS_MANIFEST,
                        "--config",
                        "deny.toml",
                        "--locked",
                        "check",
                    ],
                    {},
                    300,
                ),
                (
                    "cargo-audit-boundary",
                    [
                        "cargo",
                        "audit",
                        "--deny",
                        "warnings",
                        "--file",
                        "third_party/wobbegong-linux-pidfd-ancillary-0.1.0/Cargo.lock",
                    ],
                    {},
                    300,
                ),
                (
                    "cargo-audit-harness",
                    [
                        "cargo",
                        "audit",
                        "--deny",
                        "warnings",
                        "--file",
                        "testing/pidfd_ancillary/Cargo.lock",
                    ],
                    {},
                    300,
                ),
            ]
        )

    results = []
    for name, command, extra_env, timeout in commands:
        print(f"[{name}] start", file=sys.stderr, flush=True)
        environment = None
        if extra_env:
            environment = os.environ.copy()
            environment.update(extra_env)
        started = time.monotonic()
        execution = run_owned_session(command, environment, timeout)
        output = str(execution["output"])
        exit_code = int(execution["exit_code"])
        duration = round(time.monotonic() - started, 3)
        lines = output.splitlines()
        marker_tokens = (
            "native-unknown-cmsg:",
            "native-ctrunc:",
            "native-eintr:",
            "native-concurrent-exec:",
            "native-pidns-",
            "native-pid-reuse:",
            "native-short-payload:",
            "native-forwarding:",
            "pidfd-ancillary-native:",
        )
        redacted_lines = [redact_output_line(line) for line in lines]
        results.append(
            {
                "name": name,
                "command": redacted_command(command),
                "timeout_seconds": timeout,
                "exit_code": exit_code,
                "duration_seconds": duration,
                "output_sha256": sha(output),
                "evidence_markers": [
                    redact_output_line(line)
                    for line in lines
                    if any(token in line for token in marker_tokens)
                ],
                "output_tail": redacted_lines[-OUTPUT_TAIL_LINES:],
                "timed_out": execution["timed_out"],
                "termination": execution["termination"],
                "session_group_verified": execution["session_group_verified"],
                "timeout_group_identity_verified": execution[
                    "timeout_group_identity_verified"
                ],
                "descendants_reaped": execution["descendants_reaped"],
                "group_empty_verified": execution["group_empty_verified"],
            }
        )
        if exit_code:
            break

    passed = len(results) == len(commands) and all(row["exit_code"] == 0 for row in results)
    report = {
        "schema": "wobbegong.linux-pidfd-ancillary-test-run.v2",
        "passed": passed,
        "quick": args.quick,
        "commands_planned": len(commands),
        "commands_run": len(results),
        "compiler_versions": compiler_versions,
        "operating_system": os_identity(),
        "environment_bounds": {
            "linux_only": True,
            "shared_incremental_target": True,
            "isolated_cargo_home_created": False,
            "isolated_target_directory_created": False,
            "child_subreaper_enabled": subreaper_enabled,
            "each_command_new_session": True,
            "timeout_group_policy": "identity-check, TERM, KILL, reap, verify-empty",
            "retained_output_redacted": True,
            "redaction_probe_passed": redaction_probe_passed,
            "retained_tail_lines": OUTPUT_TAIL_LINES,
            "retained_line_character_limit": OUTPUT_LINE_LIMIT,
            "cargo_home_override_present": "CARGO_HOME" in os.environ,
            "cargo_target_override_present": "CARGO_TARGET_DIR" in os.environ,
            "rustflags_override_present": "RUSTFLAGS" in os.environ,
            "ci_environment_present": "CI" in os.environ,
        },
        "command_timeouts_seconds": {name: timeout for name, _command, _env, timeout in commands},
        "timeout_cleanup_probe": {
            "passed": timeout_probe_passed,
            "timeout_seconds": 1,
            "termination": timeout_probe["termination"],
            "session_group_verified": timeout_probe["session_group_verified"],
            "timeout_group_identity_verified": timeout_probe[
                "timeout_group_identity_verified"
            ],
            "descendants_reaped": timeout_probe["descendants_reaped"],
            "group_empty_verified": timeout_probe["group_empty_verified"],
        },
        "limitations": [
            "Native evidence is bound to this Linux OS, kernel, and machine architecture only.",
            "Unknown SOL_SOCKET control injection is refused by this kernel; receiver-side handling remains model evidence.",
            "PID-namespace controls require user namespaces, unshare, and a writable namespace-local identity control.",
            "Dependency policy and advisory checks are scoped to the isolated boundary and harness locks; workspace-wide supply-chain acceptance is excluded.",
            "The committed workspace lock independently retains RUSTSEC-2026-0459 until its separately owned supply-chain remediation is committed.",
            "No runtime, authorization, private-alpha, production, distribution, or release admission is inferred.",
        ],
        "results": results,
        "runtime_security_alpha_production_release_admission": False,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if passed else 1


class QualificationControllerTests(unittest.TestCase):
    """Controller regressions for unittest discovery; the native matrix is separate."""

    def test_diagnostics_remove_paths_message_bytes_and_numeric_identities(self):
        fixtures = [
            ('/private/state/secret b"payload"', ("/private", "secret", "payload")),
            ("pid=4242 uid: 501 gid=502 fd=-9", ("4242", "501", "502", "-9")),
            ("credentials={pid: 4242}; left: [1, 2, 3]", ("4242", "[1, 2, 3]")),
        ]
        for text, forbidden in fixtures:
            with self.subTest(text=text):
                redacted = redact_output_line(text)
                for value in forbidden:
                    self.assertNotIn(value, redacted)

    def test_diagnostics_are_bounded_and_preserve_terminal_status(self):
        marker = "native-ctrunc: PASS"
        redacted = redact_output_line("x" * 2048 + marker)
        self.assertLessEqual(len(redacted), OUTPUT_LINE_LIMIT)
        self.assertTrue(redacted.endswith(marker))

    def test_commands_hide_repository_toolchain_and_interpreter_paths(self):
        command = [sys.executable, str(ROOT / "scripts/check.py"),
                   str(TOOLCHAIN / "cargo"), "--locked"]
        self.assertEqual(redacted_command(command),
                         ["<python>", "<repository>" + os.sep + os.path.join("scripts", "check.py"),
                          "<rust-1.91-toolchain>" + os.sep + "cargo", "--locked"])

    def test_permission_denial_cannot_establish_group_absence(self):
        with mock.patch.object(os, "killpg", create=True, side_effect=PermissionError):
            self.assertTrue(process_group_exists(1234))

    @unittest.skipUnless(sys.platform == "linux", "Linux session controller")
    def test_successful_owned_session_preserves_output_and_exit_status(self):
        result = run_owned_session([sys.executable, "-c", "print('controller-ok')"],
                                   None, 10)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["output"], "controller-ok\n")
        self.assertTrue(result["session_group_verified"])
        self.assertFalse(result["timed_out"])

    @unittest.skipUnless(sys.platform == "linux", "Linux session controller")
    def test_failed_child_is_not_reported_as_a_passing_session(self):
        result = run_owned_session([sys.executable, "-c", "raise SystemExit(37)"],
                                   None, 10)
        self.assertEqual(result["exit_code"], 37)
        self.assertTrue(result["session_group_verified"])
        self.assertFalse(result["timed_out"])

    @unittest.skipUnless(sys.platform == "linux", "Linux session controller")
    def test_timeout_reaps_the_owned_group_and_remains_a_failure(self):
        result = run_owned_session([sys.executable, "-c", "import time; time.sleep(60)"],
                                   None, 0.1)
        self.assertEqual(result["exit_code"], 124)
        self.assertTrue(result["timed_out"])
        self.assertTrue(result["timeout_group_identity_verified"])
        self.assertTrue(result["group_empty_verified"])

    def test_lost_timeout_identity_refuses_to_terminate_a_replacement_group(self):
        child = mock.Mock(pid=1234, returncode=0)
        child.communicate.side_effect = [subprocess.TimeoutExpired(["synthetic"], 1),
                                         ("", None)]
        with mock.patch.object(subprocess, "Popen", return_value=child), \
             mock.patch.object(os, "getpgid", create=True, side_effect=[1234, 5678]), \
             mock.patch(__name__ + ".reap_group_children", return_value=(0, True)), \
             mock.patch.object(os, "killpg", create=True) as kill:
            result = run_owned_session(["synthetic"], None, 1)
        self.assertEqual(result["exit_code"], 125)
        self.assertFalse(result["timeout_group_identity_verified"])
        kill.assert_not_called()


if __name__ == "__main__":
    raise SystemExit(main())
