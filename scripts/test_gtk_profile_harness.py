from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from scripts import run_gtk_profile_tests as runner


EXPECTED_CASES = (
    "normal", "display-close", "reentrant-display-close", "sensitive-display-close",
    "source-lock", "detach", "detach-empty", "detach-expired", "detach-source-lock",
    "close-button", "close-window", "close-busy",
    "poll-display-mismatch", "poll-reentrant-display-close", "poll-reentrant-storage-loss",
)
DETACH_CASES = ("detach", "detach-empty")
DETACH_FAULT_CASES = ("detach-expired", "detach-source-lock")
CLOSE_SUCCESS_CASES = ("close-button", "close-window")
CLOSE_BUSY_CASES = ("close-busy",)
MAPPING_POLL_REFUSAL_CASES = ("poll-display-mismatch", "poll-reentrant-display-close", "poll-reentrant-storage-loss")
CASE_MARKERS = {
    "normal": ("profile-mapped", "profile-start", "profile-complete", "profile-retire-ready"),
    "display-close": ("profile-mapped", "profile-start", "profile-populated", "profile-close", "profile-display-closed", "profile-retire-ready"),
    "reentrant-display-close": ("profile-mapped", "profile-start", "profile-populated", "profile-close", "profile-display-closed", "profile-retire-ready"),
    "sensitive-display-close": ("profile-mapped", "profile-start", "profile-populated", "profile-close", "profile-display-closed", "profile-retire-ready"),
    "source-lock": ("profile-mapped", "profile-start", "profile-complete", "profile-revoked", "profile-reaped"),
    "detach": ("profile-mapped", "profile-start", "profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success"),
    "detach-empty": ("profile-mapped", "profile-start", "profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success"),
    "detach-expired": ("profile-mapped", "profile-start", "profile-detaching", "profile-detached", "profile-detach-closed", "profile-detach-expired", "profile-reaped"),
    "detach-source-lock": ("profile-mapped", "profile-start", "profile-detaching", "profile-detached", "profile-detach-closed", "profile-detach-revoked", "profile-reaped"),
    "close-button": ("profile-mapped", "profile-start", "profile-close-requested", "profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success"),
    "close-window": ("profile-mapped", "profile-start", "profile-close-requested", "profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success"),
    "close-busy": ("profile-mapped", "profile-start", "profile-close-requested", "profile-close", "profile-close-aborted", "profile-reaped"),
    "poll-display-mismatch": ("profile-mapped", "profile-start", "profile-populated", "profile-close", "profile-retire-ready", "profile-mapping-refused"),
    "poll-reentrant-display-close": ("profile-mapped", "profile-start", "profile-populated", "profile-close", "profile-retire-ready", "profile-mapping-refused", "profile-display-closed"),
    "poll-reentrant-storage-loss": ("profile-mapped", "profile-start", "profile-populated", "profile-close", "profile-retire-ready", "profile-storage-lost", "profile-mapping-refused"),
}


class GtkProfileHarnessTests(unittest.TestCase):
    def test_ordinary_close_markers_cannot_substitute_for_original_cases(self) -> None:
        for case in EXPECTED_CASES:
            if case in CLOSE_SUCCESS_CASES or case in CLOSE_BUSY_CASES:
                continue
            for extra in ("profile-close-requested", "profile-close-aborted"):
                with self.subTest(case=case, extra=extra), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case)
                    (runtime / extra).touch(mode=0o600)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, case)

    @staticmethod
    def _markers(runtime: Path, case: str, *, omit: str | None = None) -> None:
        for name in CASE_MARKERS[case]:
            if name != omit:
                (runtime / name).touch(mode=0o600)

    @staticmethod
    def _marker_shape(path: Path, shape: str) -> None:
        if shape in ("regular", "permissions", "nonempty"):
            path.touch(mode=0o600)
            if shape == "permissions":
                path.chmod(0o644)
            elif shape == "nonempty":
                path.write_bytes(b"x")
        elif shape == "directory":
            path.mkdir(mode=0o700)
        elif shape == "symlink":
            target = path.with_name("test-marker-target")
            target.touch(mode=0o600)
            path.symlink_to(target.name)
        elif shape == "dangling-symlink":
            path.symlink_to("missing-marker-target")
        else:
            raise AssertionError("unknown synthetic marker shape")

    def _mock_run(self, *, build_status=0, cargo_status=0, output=None,
                  cleanup_error=False, case="normal", compositor_loss=False,
                  build_pending=False, cargo_pending=False, offline=True,
                  release=False, encrypted_startup=False, missing_marker=None):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory) / "scratch"
            scratch.mkdir()
            runtime = scratch / "runtime"
            processes = []
            calls = []

            class Process:
                def __init__(self, role):
                    self.role = role
                    self.pid = 4000 + len(processes)
                    self.returncode = None

            def popen(command, **options):
                role = "compositor" if not processes else ("build" if len(processes) == 1 else "cargo")
                process = Process(role)
                processes.append(process)
                calls.append((command, options.get("env", {})))
                if role == "cargo":
                    options["stdout"].write((
                        output if output is not None else (
                        b"test " + runner.TEST.encode() + b" ... ok\n"
                        b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n")))
                    runtime.mkdir(parents=True, exist_ok=True)
                    for name in ("complete", *CASE_MARKERS[case]):
                        if name != missing_marker:
                            (runtime / name).touch(mode=0o600)
                return process

            statuses = {"build": build_status, "cargo": cargo_status}
            def observe(process):
                if process.role == "compositor":
                    if compositor_loss:
                        return SimpleNamespace(si_code=runner.os.CLD_EXITED, si_status=1)
                    return None
                if process.role == "build" and build_pending:
                    return None
                if process.role == "cargo" and cargo_pending:
                    return None
                status = statuses[process.role]
                return SimpleNamespace(si_code=runner.os.CLD_EXITED, si_status=status)

            stopped = []
            def stop(process):
                if process is not None:
                    stopped.append(process.role)
                if cleanup_error:
                    raise RuntimeError("cleanup")

            def marker(path):
                return path.is_file() and path.stat().st_size == 0

            with (
                mock.patch.dict(runner.os.environ, {}, clear=True),
                mock.patch.object(runner, "sys_platform", return_value="linux"),
                mock.patch.object(runner.os, "getuid", return_value=1000),
                mock.patch.object(runner.tempfile, "mkdtemp", return_value=str(scratch)),
                mock.patch.object(runner.subprocess, "Popen", side_effect=popen),
                mock.patch.object(runner.window, "_commands", return_value=(
                    ["/weston", "--backend=headless"], {"PATH": "/usr/bin"}
                )),
                mock.patch.object(runner.window, "_ready"),
                mock.patch.object(runner.window, "_observe", side_effect=observe),
                mock.patch.object(runner.window, "_marker", side_effect=marker),
                mock.patch.object(runner.window, "_stop", side_effect=stop),
                mock.patch.object(runner.time, "monotonic", side_effect=(
                    [10.0, 311.0, 311.0, 311.0, 311.0] if build_pending else
                    [10.0, 10.0, 10.0, 311.0, 311.0] if cargo_pending else None
                ), return_value=10.0),
                mock.patch.object(runner.time, "sleep"),
            ):
                try:
                    # Keep default-profile tests on the public omitted-keyword path.
                    profile = {} if release is False else {"release": release}
                    if encrypted_startup is not False:
                        profile["encrypted_startup"] = encrypted_startup
                    result = runner.run(Path(directory), offline=offline, case=case, **profile)
                except Exception as error:  # assertions below classify the failure
                    result = error
            return result, calls, stopped

    def test_cases_and_environment_use_separate_profile_selector(self) -> None:
        self.assertEqual(runner.CASES, EXPECTED_CASES)
        self.assertEqual(runner.DISPLAY_LOSS, EXPECTED_CASES[1:4])
        self.assertEqual(runner.MAPPING_POLL_REFUSAL, MAPPING_POLL_REFUSAL_CASES)
        self.assertEqual(set(CASE_MARKERS), set(EXPECTED_CASES))
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(runner.os.environ, {}, clear=True):
            socket = Path(directory) / "wayland-0"
            for case in EXPECTED_CASES:
                with self.subTest(case=case):
                    environment = runner._cargo_environment(socket, case)
                    self.assertEqual(environment["WOBBEGONG_TEST_GTK_PROFILE_CASE"], case)
                    self.assertEqual(environment["WOBBEGONG_TEST_GTK_CASE"], "normal")
                    self.assertEqual(environment["WOBBEGONG_TEST_WAYLAND_SOCKET"], str(socket))
                    self.assertEqual(environment["CARGO_INCREMENTAL"], "0")
                    self.assertNotIn("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", environment)
            for case in ("bad", "Detach", "detach ", "detach-empty ", "detach-expired ",
                         "poll-display-mismatch ", "Poll-display-mismatch", "poll-reentrant-display-close "):
                with self.subTest(case=case), self.assertRaises(runner.window.FixtureError):
                    runner._cargo_environment(socket, case)

    def test_execution_witness_requires_one_exact_selected_test(self) -> None:
        line = (b"test " + runner.TEST.encode() +
                b" ... ok\n"
                b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n")
        runner._execution_witness(line)
        crlf = (b"test " + runner.TEST.encode() +
                b" ... ok\r\n"
                b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\r\n")
        runner._execution_witness(crlf)
        for output in (b"", line.replace(b" ... ok", b" ... FAILED"), line + line):
            with self.subTest(output=output):
                with self.assertRaises(runner.window.FixtureError):
                    runner._execution_witness(output)
        with self.assertRaises(runner.window.FixtureError):
            runner._execution_witness(b"x" * (2 * 1024 * 1024 + 1))
        for replacement in (b"0 passed", b"2 passed"):
            with self.assertRaises(runner.window.FixtureError):
                runner._execution_witness(line.replace(b"1 passed", replacement))

    def test_execution_witness_rejects_test_name_lookalikes(self) -> None:
        line = (
            b"test " + runner.TEST.encode() +
            b" ... ok\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n"
        )
        for payload in (
            b" " + line,
            b"test " + b"x" + runner.TEST.encode() + b" ... ok\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n",
            b"test " + runner.TEST.encode() + b"x ... ok\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n",
            b"test " + runner.TEST.encode() + b" ... ok suffix\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n",
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(runner.window.FixtureError):
                    runner._execution_witness(payload)

    def test_execution_witness_requires_exact_success_summary(self) -> None:
        witness = b"test " + runner.TEST.encode() + b" ... ok\n"
        summary = (
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
            b"4 filtered out; finished in 0.01s\n"
        )
        runner._execution_witness(witness + summary)
        for invalid in (
            b"",
            summary.replace(b"0 failed", b"1 failed"),
            summary.replace(b"0 ignored", b"1 ignored"),
            summary.replace(b"0 measured", b"1 measured"),
        ):
            with self.subTest(summary=invalid), self.assertRaises(runner.window.FixtureError):
                runner._execution_witness(witness + invalid)

    def test_endpoint_command_is_exact_and_lib_only(self) -> None:
        selected = ("integration_evidence::first_device::native_custody::lifecycle::logind::"
                    "fixture_tests::attachment_tests::gtk_profiles::gtk_profile_surface_owned_supervision")
        self.assertEqual(runner.TEST, selected)
        for offline in (False, True):
            self.assertEqual(runner._test_command(offline), runner._test_command(offline, False))
            for release in (False, True):
                self.assertEqual(runner._test_command(offline, release),
                                 runner._test_command(offline, release, False))
                for encrypted in (False, True):
                    with self.subTest(offline=offline, release=release, encrypted=encrypted):
                        features = ("native-linux-gtk-profile-tests,native-linux-renderer-startup-evidence"
                                    if encrypted else "native-linux-gtk-profile-tests")
                        self.assertEqual(runner._test_command(offline, release, encrypted), [
                            "cargo", "test", "--locked", *(["--offline"] if offline else []),
                            *(["--release"] if release else []),
                            "-p", "wobbegong-secure-endpoint", "--lib", "--features",
                            features, "--", "--ignored", "--exact",
                            selected, "--test-threads=1",
                        ])

    def test_peer_build_command_is_exact_for_every_profile_and_offline_combination(self) -> None:
        for offline in (False, True):
            self.assertEqual(runner._build_command(offline), runner._build_command(offline, False))
            for release in (False, True):
                self.assertEqual(runner._build_command(offline, release),
                                 runner._build_command(offline, release, False))
                for encrypted in (False, True):
                    with self.subTest(offline=offline, release=release, encrypted=encrypted):
                        features = ("linux-gtk-profile-window-tests,linux-gtk-renderer-startup-evidence"
                                    if encrypted else "linux-gtk-profile-window-tests")
                        self.assertEqual(runner._build_command(offline, release, encrypted), [
                            "cargo", "build", "--locked", *(["--offline"] if offline else []),
                            *(["--release"] if release else []),
                            "-p", "wobbegong-secure-client-gtk-control", "--features",
                            features, "--bin", "wobbegong-gtk-profile-peer-fixture",
                        ])

    def test_mocked_run_uses_one_profile_for_both_cargo_processes(self) -> None:
        for offline in (False, True):
            for release in (False, True):
                for encrypted in (False, True):
                    with self.subTest(offline=offline, release=release, encrypted=encrypted):
                        result, calls, stopped = self._mock_run(
                            offline=offline, release=release, encrypted_startup=encrypted)
                        self.assertIsInstance(result, dict)
                        self.assertEqual(result["build_profile"], "release" if release else "debug")
                        self.assertEqual(result["renderer_startup"],
                                         "encrypted-peer-v1" if encrypted else "legacy-local-rendezvous")
                        self.assertEqual(calls[1][0], runner._build_command(offline, release, encrypted))
                        self.assertEqual(calls[2][0], runner._test_command(offline, release, encrypted))
                        self.assertEqual(stopped, ["cargo", "build", "compositor"])
                        self.assertEqual(calls[1][1]["CARGO_INCREMENTAL"], "0")
                        self.assertEqual(calls[2][1]["CARGO_INCREMENTAL"], "0")
                        self.assertNotIn("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", calls[1][1])
                        self.assertEqual(calls[2][1], dict(calls[1][1], WOBBEGONG_RUN_LOGIND_FIXTURE_TEST="1"))

    def test_non_boolean_release_refuses_before_any_scratch_or_process_creation(self) -> None:
        for release in (None, 0, 1, "", "debug", "release", [], {}, object()):
            with (
                self.subTest(release=release),
                mock.patch.object(runner, "sys_platform", return_value="linux"),
                mock.patch.object(runner.os, "getuid", return_value=1000),
                mock.patch.object(runner.tempfile, "mkdtemp") as scratch,
                mock.patch.object(runner.tempfile, "TemporaryFile") as output,
                mock.patch.object(runner.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(runner.window.FixtureError):
                    runner.run(Path("/synthetic-prefix"), release=release)
                scratch.assert_not_called()
                output.assert_not_called()
                popen.assert_not_called()
                for command in (runner._build_command, runner._test_command):
                    with self.assertRaises(runner.window.FixtureError):
                        command(True, release)

    def test_non_boolean_encrypted_startup_refuses_before_any_effect(self) -> None:
        class TruthinessTrap:
            def __bool__(self):
                raise AssertionError("startup selection must not coerce truthiness")

        for encrypted in (None, 0, 1, "", "false", "true", [], {}, object(), TruthinessTrap()):
            with (
                self.subTest(encrypted_type=type(encrypted)),
                mock.patch.object(runner.tempfile, "mkdtemp") as scratch,
                mock.patch.object(runner.tempfile, "TemporaryFile") as output,
                mock.patch.object(runner.subprocess, "Popen") as popen,
                mock.patch.object(runner, "sys_platform") as platform,
            ):
                with self.assertRaises(runner.window.FixtureError):
                    runner.run(Path("/synthetic-prefix"), encrypted_startup=encrypted)
                for offline in (False, True):
                    for release in (False, True):
                        for command in (runner._build_command, runner._test_command):
                            with self.assertRaises(runner.window.FixtureError):
                                command(offline, release, encrypted)
                platform.assert_not_called()
                scratch.assert_not_called()
                output.assert_not_called()
                popen.assert_not_called()

    def test_encrypted_startup_cli_is_a_flag_not_a_value_selector(self) -> None:
        for arguments in (("--encrypted-startup=false",), ("--encrypted-startup", "true")):
            with (
                self.subTest(arguments=arguments),
                mock.patch.object(runner.sys, "argv", ["profile-runner", *arguments]),
                mock.patch.object(runner.sys, "stderr", io.StringIO()),
                mock.patch.object(runner.sys, "stdout", io.StringIO()) as output,
                mock.patch.object(runner, "run") as run,
                mock.patch.object(runner.tempfile, "mkdtemp") as scratch,
                mock.patch.object(runner.tempfile, "TemporaryFile") as captured,
                mock.patch.object(runner.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(SystemExit) as refused:
                    runner.main()
                self.assertEqual(refused.exception.code, 2)
                self.assertEqual(output.getvalue(), "")
                run.assert_not_called()
                scratch.assert_not_called()
                captured.assert_not_called()
                popen.assert_not_called()

    def test_cli_default_and_release_forwarding_and_success_report(self) -> None:
        for release in (False, True):
            for encrypted in (False, True):
                with self.subTest(release=release, encrypted=encrypted):
                    report = {
                        "schema": "wobbegong.gtk-profile-evidence.v1", "passed": True,
                        "build_profile": "release" if release else "debug",
                        "renderer_startup": "encrypted-peer-v1" if encrypted else "legacy-local-rendezvous",
                    }
                    arguments = ["profile-runner", "--case", "source-lock"]
                    if release:
                        arguments.append("--release")
                    if encrypted:
                        arguments.append("--encrypted-startup")
                    with (
                        mock.patch.object(runner.sys, "argv", arguments),
                        mock.patch.object(runner, "run", return_value=report) as run,
                        mock.patch("builtins.print") as output,
                    ):
                        self.assertEqual(runner.main(), 0)
                    run.assert_called_once_with(Path("/usr"), case="source-lock", release=release,
                                                encrypted_startup=encrypted)
                    output.assert_called_once()
                    self.assertEqual(json.loads(output.call_args.args[0]), report)

    def test_cli_invalid_arguments_refuse_before_runner_or_allocation(self) -> None:
        for arguments in (
            ("--case", "unknown"),
            ("--case",),
            ("--weston-prefix", "relative"),
            ("--weston-prefix", "/synthetic/../prefix"),
            ("--not-a-profile-option",),
            ("unexpected",),
        ):
            with (
                self.subTest(arguments=arguments),
                mock.patch.object(runner.sys, "argv", ["profile-runner", *arguments]),
                mock.patch.object(runner.sys, "stdout", io.StringIO()) as output,
                mock.patch.object(runner.sys, "stderr", io.StringIO()),
                mock.patch.object(runner, "run") as run,
                mock.patch.object(runner.tempfile, "mkdtemp") as scratch,
                mock.patch.object(runner.tempfile, "TemporaryFile") as captured,
                mock.patch.object(runner.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(SystemExit) as refused:
                    runner.main()
                self.assertEqual(refused.exception.code, 2)
                self.assertEqual(output.getvalue(), "")
                run.assert_not_called()
                scratch.assert_not_called()
                captured.assert_not_called()
                popen.assert_not_called()

    def test_cli_failure_report_keeps_selected_profile_and_redacts_error(self) -> None:
        for release in (False, True):
            for encrypted in (False, True):
                for error in (runner.window.FixtureError(), OSError("private-sentinel")):
                    with self.subTest(release=release, encrypted=encrypted, error=type(error)):
                        arguments = (["profile-runner"] + (["--release"] if release else [])
                                     + (["--encrypted-startup"] if encrypted else []))
                        with (
                            mock.patch.object(runner.sys, "argv", arguments),
                            mock.patch.object(runner, "run", side_effect=error) as run,
                            mock.patch("builtins.print") as output,
                        ):
                            self.assertEqual(runner.main(), 1)
                        run.assert_called_once_with(Path("/usr"), case="normal", release=release,
                                                    encrypted_startup=encrypted)
                        output.assert_called_once()
                        self.assertEqual(json.loads(output.call_args.args[0]), {
                            "schema": "wobbegong.gtk-profile-evidence.v1", "passed": False,
                            "build_profile": "release" if release else "debug",
                            "renderer_startup": "encrypted-peer-v1" if encrypted else "legacy-local-rendezvous",
                            "reason": "fixture unavailable or failed", "production_display_admission": False,
                        })
                        self.assertNotIn("private-sentinel", output.call_args.args[0])

    def test_both_profiles_reject_failures_timeouts_cleanup_and_missing_witnesses(self) -> None:
        unrelated = (b"test unrelated ... ok\n"
                     b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n")
        scenarios = (
            ({"build_status": 1}, ["build", "compositor"]),
            ({"cargo_status": 1}, ["cargo", "build", "compositor"]),
            ({"build_pending": True}, ["build", "compositor"]),
            ({"cargo_pending": True}, ["cargo", "build", "compositor"]),
            ({"compositor_loss": True}, ["build", "compositor"]),
            ({"cleanup_error": True}, ["cargo", "build", "compositor"]),
            ({"output": b""}, ["cargo", "build", "compositor"]),
            ({"output": unrelated}, ["cargo", "build", "compositor"]),
            ({"output": b"x" * (2 * 1024 * 1024 + 1)}, ["cargo", "build", "compositor"]),
            ({"missing_marker": "complete"}, ["cargo", "build", "compositor"]),
            ({"missing_marker": "profile-complete"}, ["cargo", "build", "compositor"]),
        )
        for release in (False, True):
            for encrypted in (False, True):
                for kwargs, expected_stops in scenarios:
                    with self.subTest(release=release, encrypted=encrypted, scenario=tuple(kwargs)):
                        result, calls, stopped = self._mock_run(
                            release=release, encrypted_startup=encrypted, **kwargs)
                        self.assertIsInstance(result, runner.window.FixtureError)
                        self.assertEqual(stopped, expected_stops)
                        for command, _environment in calls[1:]:
                            self.assertEqual(command.count("--release"), int(release))

    def test_release_preserves_every_existing_case_classification(self) -> None:
        for case in EXPECTED_CASES:
            with self.subTest(case=case):
                debug, _calls, debug_stops = self._mock_run(case=case)
                release, _calls, release_stops = self._mock_run(case=case, release=True)
                self.assertIsInstance(debug, dict)
                self.assertEqual(release, dict(debug, build_profile="release"))
                self.assertEqual(release_stops, debug_stops)

    def test_encrypted_startup_preserves_every_existing_case_classification(self) -> None:
        for release in (False, True):
            for case in EXPECTED_CASES:
                with self.subTest(release=release, case=case):
                    legacy, _calls, legacy_stops = self._mock_run(case=case, release=release)
                    encrypted, calls, encrypted_stops = self._mock_run(
                        case=case, release=release, encrypted_startup=True)
                    self.assertIsInstance(legacy, dict)
                    self.assertEqual(encrypted, dict(legacy, renderer_startup="encrypted-peer-v1"))
                    self.assertEqual(encrypted_stops, legacy_stops)
                    self.assertEqual(calls[1][0], runner._build_command(True, release, True))
                    self.assertEqual(calls[2][0], runner._test_command(True, release, True))
                    self.assertEqual(calls[1][1]["WOBBEGONG_TEST_GTK_PROFILE_CASE"], case)
                    self.assertEqual(calls[2][1], dict(calls[1][1], WOBBEGONG_RUN_LOGIND_FIXTURE_TEST="1"))

    def test_mocked_run_checks_commands_environment_and_all_cleanup(self) -> None:
        result, calls, stopped = self._mock_run()
        self.assertIsInstance(result, dict)
        self.assertEqual([role for role in stopped], ["cargo", "build", "compositor"])
        self.assertEqual(calls[1][0][-2:], ["--bin", "wobbegong-gtk-profile-peer-fixture"])
        self.assertIn("--lib", calls[2][0])
        self.assertIn("native-linux-gtk-profile-tests", calls[2][0])
        self.assertEqual(calls[2][1]["CARGO_INCREMENTAL"], "0")
        self.assertEqual(calls[2][1]["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"], "1")
        self.assertEqual(calls[2][1]["WOBBEGONG_TEST_GTK_PROFILE_CASE"], "normal")

    def test_mocked_build_failure_still_stops_every_owned_process(self) -> None:
        result, _calls, stopped = self._mock_run(build_status=1)
        self.assertIsInstance(result, runner.window.FixtureError)
        self.assertEqual(stopped, ["build", "compositor"])

    def test_mocked_cleanup_attempts_all_processes_after_failure(self) -> None:
        result, _calls, stopped = self._mock_run(cleanup_error=True)
        self.assertIsInstance(result, runner.window.FixtureError)
        self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_profile_markers_are_empty_owned_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            for name in ("profile-mapped", "profile-start", "profile-complete", "profile-retire-ready"):
                path = runtime / name
                path.touch(mode=0o600)
            runner._profile_witness(runtime, "normal")
            closed = runtime / "profile-display-closed"
            closed.touch(mode=0o600)
            (runtime / "profile-complete").unlink()
            for name in ("profile-start", "profile-populated", "profile-close", "profile-retire-ready"):
                (runtime / name).touch(mode=0o600)
            runner._profile_witness(runtime, "display-close")
            closed.unlink()
            with self.assertRaises(runner.window.FixtureError):
                runner._profile_witness(runtime, "display-close")

    def test_mocked_run_rejects_cargo_failures_empty_and_overflow_output(self) -> None:
        for kwargs in (
            {"cargo_status": 1},
            {"output": b""},
            {"output": b"x" * (2 * 1024 * 1024 + 1)},
        ):
            with self.subTest(kwargs=kwargs):
                result, _calls, stopped = self._mock_run(**kwargs)
                self.assertIsInstance(result, runner.window.FixtureError)
                self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_mocked_run_rejects_pending_build_timeout_and_compositor_loss(self) -> None:
        for kwargs in ({"build_pending": True}, {"compositor_loss": True}):
            with self.subTest(kwargs=kwargs):
                result, _calls, stopped = self._mock_run(**kwargs)
                self.assertIsInstance(result, runner.window.FixtureError)
                self.assertIn("build", stopped)
                self.assertIn("compositor", stopped)

    def test_each_profile_case_accepts_only_its_marker_shape(self) -> None:
        for case in EXPECTED_CASES:
            with self.subTest(case=case):
                result, calls, stopped = self._mock_run(case=case)
                self.assertEqual(result, {
                    "schema": "wobbegong.gtk-profile-evidence.v1", "passed": True,
                    "build_profile": "debug",
                    "renderer_startup": "legacy-local-rendezvous",
                    "case": case, "display": "owned-headless-wayland",
                    "profile_mapping": True,
                    "profile_display_closed": case in EXPECTED_CASES[1:4] or case == "poll-reentrant-display-close",
                    "mapping_poll_refused": case in MAPPING_POLL_REFUSAL_CASES,
                    "selected_source_revoked": case == "source-lock",
                    "profile_detached": case in DETACH_CASES or case in DETACH_FAULT_CASES or case in CLOSE_SUCCESS_CASES,
                    "production_display_admission": False,
                })
                self.assertEqual(stopped, ["cargo", "build", "compositor"])
                self.assertEqual(calls[2][0], runner._test_command(True))
                for index in (1, 2):
                    self.assertEqual(calls[index][1]["WOBBEGONG_TEST_GTK_PROFILE_CASE"], case)
                    self.assertEqual(calls[index][1]["WOBBEGONG_TEST_GTK_CASE"], "normal")
                self.assertNotIn("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", calls[1][1])
                self.assertEqual(calls[2][1]["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"], "1")

    def test_detach_cases_require_every_exact_marker(self) -> None:
        for case in DETACH_CASES:
            for missing in (None, *CASE_MARKERS[case]):
                with self.subTest(case=case, missing=missing), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case, omit=missing)
                    if missing is None:
                        runner._profile_witness(runtime, case)
                    else:
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_mapping_poll_cases_require_every_exact_marker(self) -> None:
        for case in MAPPING_POLL_REFUSAL_CASES:
            for missing in (None, *CASE_MARKERS[case]):
                with self.subTest(case=case, missing=missing), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case, omit=missing)
                    if missing is None:
                        runner._profile_witness(runtime, case)
                    else:
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_mapping_poll_required_markers_reject_wrong_shapes(self) -> None:
        for case in MAPPING_POLL_REFUSAL_CASES:
            for name in CASE_MARKERS[case]:
                for shape in ("permissions", "nonempty", "directory", "symlink", "dangling-symlink"):
                    with self.subTest(case=case, marker=name, shape=shape), tempfile.TemporaryDirectory() as directory:
                        runtime = Path(directory)
                        self._markers(runtime, case, omit=name)
                        self._marker_shape(runtime / name, shape)
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_mapping_poll_forbidden_markers_reject_invalid_symlinks_too(self) -> None:
        for case in MAPPING_POLL_REFUSAL_CASES:
            forbidden = (
                "profile-complete", "profile-revoked", "profile-reaped",
                "profile-detaching", "profile-detached", "profile-exit-success",
                "profile-detach-closed", "profile-detach-expired", "profile-detach-revoked",
                "profile-close-requested", "profile-close-aborted",
            )
            if case in ("poll-display-mismatch", "poll-reentrant-storage-loss"):
                forbidden += ("profile-display-closed",)
            for name in forbidden:
                for shape in ("regular", "nonempty", "directory", "symlink", "dangling-symlink"):
                    with self.subTest(case=case, marker=name, shape=shape), tempfile.TemporaryDirectory() as directory:
                        runtime = Path(directory)
                        self._markers(runtime, case)
                        self._marker_shape(runtime / name, shape)
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_old_cases_forbid_mapping_refusal_in_every_shape(self) -> None:
        for case in EXPECTED_CASES:
            if case in MAPPING_POLL_REFUSAL_CASES:
                continue
            for shape in ("regular", "nonempty", "directory", "symlink", "dangling-symlink"):
                with self.subTest(case=case, shape=shape), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case)
                    self._marker_shape(runtime / "profile-mapping-refused", shape)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, case)

    def test_storage_loss_marker_is_forbidden_in_every_other_case_and_shape(self) -> None:
        for case in EXPECTED_CASES:
            if case == "poll-reentrant-storage-loss":
                continue
            for shape in ("regular", "permissions", "nonempty", "directory", "symlink", "dangling-symlink"):
                with self.subTest(case=case, shape=shape), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case)
                    self._marker_shape(runtime / "profile-storage-lost", shape)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, case)

    def test_mapping_poll_and_other_case_markers_cannot_substitute(self) -> None:
        # The refusal marker is a fixed timing witness, not native execution or
        # permission. In particular, mismatch never proves a display was closed.
        for supplied in EXPECTED_CASES:
            for requested in EXPECTED_CASES:
                if supplied == requested or not (
                    supplied in MAPPING_POLL_REFUSAL_CASES or requested in MAPPING_POLL_REFUSAL_CASES
                ):
                    continue
                with self.subTest(supplied=supplied, requested=requested), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, supplied)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, requested)

    def test_mapping_poll_markers_still_require_exact_native_execution(self) -> None:
        valid = (b"test " + runner.TEST.encode() + b" ... ok\n"
                 b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n")
        outputs = (
            b"",
            valid.replace(runner.TEST.encode(), b"unrelated_test"),
            valid.replace(b" ... ok", b" ... ignored"),
            valid.replace(b"1 passed; 0 failed; 0 ignored", b"0 passed; 0 failed; 1 ignored"),
            valid + valid,
        )
        for case in MAPPING_POLL_REFUSAL_CASES:
            for output in outputs:
                with self.subTest(case=case, output=output):
                    result, _calls, stopped = self._mock_run(case=case, output=output)
                    self.assertIsInstance(result, runner.window.FixtureError)
                    self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_detach_required_markers_reject_wrong_shapes(self) -> None:
        for case in DETACH_CASES:
            for name in CASE_MARKERS[case]:
                for shape in ("permissions", "nonempty", "directory", "symlink", "dangling-symlink"):
                    with self.subTest(case=case, marker=name, shape=shape), tempfile.TemporaryDirectory() as directory:
                        runtime = Path(directory)
                        self._markers(runtime, case, omit=name)
                        self._marker_shape(runtime / name, shape)
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_fault_detach_markers_are_distinct_and_complete(self) -> None:
        for case in DETACH_FAULT_CASES:
            counterpart = "profile-detach-revoked" if case == "detach-expired" else "profile-detach-expired"
            for missing in (None, *CASE_MARKERS[case]):
                with self.subTest(case=case, missing=missing), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case, omit=missing)
                    if missing is None:
                        runner._profile_witness(runtime, case)
                    else:
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)
            with tempfile.TemporaryDirectory() as directory:
                runtime = Path(directory)
                self._markers(runtime, case)
                (runtime / counterpart).touch(mode=0o600)
                with self.assertRaises(runner.window.FixtureError):
                    runner._profile_witness(runtime, case)

    def test_fault_detach_rejects_normal_retirement_and_exit_markers(self) -> None:
        for case in DETACH_FAULT_CASES:
            with tempfile.TemporaryDirectory() as directory:
                runtime = Path(directory)
                self._markers(runtime, case)
                for forbidden in ("profile-retire-ready", "profile-exit-success", "profile-retiring", "profile-revoked"):
                    (runtime / forbidden).touch(mode=0o600)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, case)
                    (runtime / forbidden).unlink()

    def test_close_success_cases_require_close_request_and_detach_success(self) -> None:
        for case in CLOSE_SUCCESS_CASES:
            for missing in (None, *CASE_MARKERS[case]):
                with self.subTest(case=case, missing=missing), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, case, omit=missing)
                    if missing is None:
                        runner._profile_witness(runtime, case)
                    else:
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)
            with tempfile.TemporaryDirectory() as directory:
                runtime = Path(directory)
                self._markers(runtime, case)
                for forbidden in ("profile-close", "profile-close-aborted", "profile-display-closed", "profile-revoked", "profile-reaped"):
                    (runtime / forbidden).touch(mode=0o600)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, case)
                    (runtime / forbidden).unlink()

    def test_close_busy_rejects_detach_success_and_requires_abort_shape(self) -> None:
        case = "close-busy"
        for missing in (None, *CASE_MARKERS[case]):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                runtime = Path(directory)
                self._markers(runtime, case, omit=missing)
                if missing is None:
                    runner._profile_witness(runtime, case)
                else:
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, case)
        for forbidden in ("profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success",
                          "profile-display-closed", "profile-revoked", "profile-detach-closed", "profile-detach-expired",
                          "profile-detach-revoked"):
            with tempfile.TemporaryDirectory() as directory:
                runtime = Path(directory)
                self._markers(runtime, case)
                (runtime / forbidden).touch(mode=0o600)
                with self.assertRaises(runner.window.FixtureError):
                    runner._profile_witness(runtime, case)

    def test_detach_rejects_every_forbidden_marker_even_invalid_symlinks(self) -> None:
        for case in DETACH_CASES:
            for name in ("profile-complete", "profile-display-closed", "profile-revoked", "profile-reaped", "profile-retiring",
                         "profile-detach-closed", "profile-detach-expired", "profile-detach-revoked"):
                for shape in ("regular", "nonempty", "directory", "symlink", "dangling-symlink"):
                    with self.subTest(case=case, marker=name, shape=shape), tempfile.TemporaryDirectory() as directory:
                        runtime = Path(directory)
                        self._markers(runtime, case)
                        self._marker_shape(runtime / name, shape)
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_old_cases_reject_detach_markers_even_invalid_symlinks(self) -> None:
        for case in EXPECTED_CASES[:5]:
            for name in ("profile-detaching", "profile-detached", "profile-exit-success"):
                for shape in ("regular", "nonempty", "directory", "symlink", "dangling-symlink"):
                    with self.subTest(case=case, marker=name, shape=shape), tempfile.TemporaryDirectory() as directory:
                        runtime = Path(directory)
                        self._markers(runtime, case)
                        self._marker_shape(runtime / name, shape)
                        with self.assertRaises(runner.window.FixtureError):
                            runner._profile_witness(runtime, case)

    def test_detach_and_old_marker_sets_cannot_substitute_for_one_another(self) -> None:
        # Both detach cases intentionally share timing markers. These files do
        # not distinguish selected/unselected cleanup or authorize any operation.
        for supplied in EXPECTED_CASES:
            for requested in EXPECTED_CASES:
                if (supplied in DETACH_CASES or supplied in CLOSE_SUCCESS_CASES) == (requested in DETACH_CASES or requested in CLOSE_SUCCESS_CASES):
                    continue
                with self.subTest(supplied=supplied, requested=requested), tempfile.TemporaryDirectory() as directory:
                    runtime = Path(directory)
                    self._markers(runtime, supplied)
                    with self.assertRaises(runner.window.FixtureError):
                        runner._profile_witness(runtime, requested)
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            self._markers(runtime, "detach")
            with self.assertRaises(runner.window.FixtureError):
                runner._profile_witness(runtime, "bad")

    def test_detach_markers_never_replace_exact_native_execution_witness(self) -> None:
        valid = (b"test " + runner.TEST.encode() + b" ... ok\n"
                 b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n")
        outputs = (
            b"",
            valid.replace(runner.TEST.encode(), b"unrelated_test"),
            valid.replace(b" ... ok", b" ... ignored"),
            valid.replace(b"1 passed; 0 failed; 0 ignored", b"0 passed; 0 failed; 1 ignored"),
            valid + valid,
        )
        for case in DETACH_CASES:
            for output in outputs:
                with self.subTest(case=case, output=output):
                    result, _calls, stopped = self._mock_run(case=case, output=output)
                    self.assertIsInstance(result, runner.window.FixtureError)
                    self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_real_marker_rejects_nonempty_wrong_type_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            good = runtime / "profile-mapped"
            good.touch(mode=0o600)
            self.assertTrue(runner.window._marker(good))
            good.chmod(0o644)
            self.assertFalse(runner.window._marker(good))
            good.chmod(0o600)
            good.write_bytes(b"x")
            self.assertFalse(runner.window._marker(good))
            good.unlink()
            good.mkdir(mode=0o600)
            self.assertFalse(runner.window._marker(good))
            good.rmdir()
            target = runtime / "target"
            target.touch(mode=0o600)
            good.symlink_to(target.name)
            self.assertFalse(runner.window._marker(good))

    def test_source_lock_never_accepts_normal_retirement_or_fake_forbidden_marker(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            runtime = Path(directory)
            for name in ("profile-mapped", "profile-start", "profile-complete",
                         "profile-revoked", "profile-reaped"):
                (runtime / name).touch(mode=0o600)
            runner._profile_witness(runtime, "source-lock")
            forbidden = runtime / "profile-retire-ready"
            forbidden.touch(mode=0o600)
            with self.assertRaises(runner.window.FixtureError):
                runner._profile_witness(runtime, "source-lock")
            forbidden.unlink()
            forbidden.symlink_to("missing-target")
            with self.assertRaises(runner.window.FixtureError):
                runner._profile_witness(runtime, "source-lock")


if __name__ == "__main__":
    unittest.main()
