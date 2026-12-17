from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_gtk_client_tests as runner


CASES = ("startup", "source-lock", "legacy-suite", "missing-bootstrap", "invalid-entry")
TEST = ("integration_evidence::first_device::native_custody::lifecycle::logind::"
        "fixture_tests::attachment_tests::gtk_client::dedicated_encrypted_profile_client")
WITNESS = b"test " + TEST.encode("ascii") + b" ... ok\n"
SUMMARY = (b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
           b"4 filtered out; finished in 0.01s\n")


class GtkClientHarnessTests(unittest.TestCase):
    def _mock_run(self, *, case="startup", offline=True, release=False,
                  build_status=0, cargo_status=0, killed=None, pending=None,
                  output=WITNESS + SUMMARY, build_output=b"", marker="valid",
                  compositor_loss=False, ready_error=False, spawn_error=None,
                  cleanup_error=None, late_evidence=False):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory) / "scratch"
            scratch.mkdir(mode=0o700)
            runtime = scratch / "runtime"
            calls = []
            stopped = []
            now = [10.0]

            def popen(command, **options):
                role = ("compositor", "build", "cargo")[len(calls)]
                calls.append((role, command, options))
                if spawn_error == role:
                    raise OSError("private-sentinel")
                process = SimpleNamespace(role=role, pid=4000 + len(calls), returncode=None)
                if role == "build":
                    options["stdout"].write(build_output)
                    options["stdout"].flush()
                elif role == "cargo":
                    options["stdout"].write(output)
                    options["stdout"].flush()
                    path = runtime / "client-complete"
                    if marker in ("valid", "wrong-owner"):
                        path.touch(mode=0o600)
                    elif marker == "nonempty":
                        path.touch(mode=0o600)
                        path.write_bytes(b"x")
                    elif marker == "permissions":
                        path.touch(mode=0o600)
                        path.chmod(0o644)
                    elif marker == "directory":
                        path.mkdir(mode=0o700)
                    elif marker in ("symlink", "dangling"):
                        if marker == "symlink":
                            (runtime / "target").touch(mode=0o600)
                        path.symlink_to("target")
                    elif marker == "old-complete":
                        (runtime / "complete").touch(mode=0o600)
                    elif marker != "missing":
                        raise AssertionError("unknown synthetic marker shape")
                return process

            def observe(process):
                if process.role == "compositor":
                    if compositor_loss:
                        return SimpleNamespace(si_code=runner.os.CLD_EXITED, si_status=1)
                    return None
                if process.role == pending:
                    now[0] = 310.0
                    return None
                status = build_status if process.role == "build" else cargo_status
                return SimpleNamespace(si_code=(runner.os.CLD_KILLED if killed == process.role
                                                else runner.os.CLD_EXITED), si_status=status)

            def stop(process):
                role = None if process is None else process.role
                stopped.append(role)
                if cleanup_error is not None and (cleanup_error == role or cleanup_error == "all"):
                    raise OSError("private-sentinel")
                if process is not None:
                    process.returncode = -9 if role == "compositor" else 0

            original_marker = runner.window._marker
            def check_marker(path):
                if late_evidence:
                    now[0] = 310.0
                if marker == "wrong-owner":
                    with mock.patch.object(runner.os, "getuid", return_value=runner.os.getuid() + 1):
                        return original_marker(path)
                return original_marker(path)

            with (
                mock.patch.dict(runner.os.environ, {}, clear=True),
                mock.patch.object(runner.sys, "platform", "linux"),
                mock.patch.object(runner.tempfile, "mkdtemp", return_value=str(scratch)) as allocate,
                mock.patch.object(runner.subprocess, "Popen", side_effect=popen),
                mock.patch.object(runner.window, "_commands", return_value=(
                    ["/synthetic-weston", "--backend=headless"], {"PATH": "/usr/bin"})),
                mock.patch.object(runner.window, "_ready",
                                  side_effect=runner.window.FixtureError() if ready_error else None) as ready,
                mock.patch.object(runner.window, "_observe", side_effect=observe),
                mock.patch.object(runner.window, "_stop", side_effect=stop),
                mock.patch.object(runner.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(runner.time, "sleep"),
            ):
                # Use the actual uid for the real owned-marker check, even when
                # this purely mocked process test is hosted under a root uid.
                original_uid = runner.os.getuid()
                with mock.patch.object(runner.os, "getuid", return_value=original_uid or 1000):
                    with mock.patch.object(runner.window, "_marker", side_effect=(
                        lambda path: self._owned_marker(path, original_uid, check_marker))):
                        try:
                            result = runner.run(Path("/synthetic-prefix"), offline, case, release=release)
                        except Exception as error:
                            result = error
                allocate.assert_called_once_with(prefix="wobbegong-gtk-client.", dir="/tmp")
                ready_calls = ready.call_args_list
            return result, calls, stopped, ready_calls

    @staticmethod
    def _owned_marker(path, uid, check):
        with mock.patch.object(runner.os, "getuid", return_value=uid):
            return check(path)

    def test_exact_inventory_and_commands_keep_client_separate_from_tests(self):
        self.assertEqual(runner.CASES, CASES)
        self.assertEqual(runner.TEST, TEST)
        for offline in (False, True):
            for release in (False, True):
                with self.subTest(offline=offline, release=release):
                    flags = (["--offline"] if offline else []) + (["--release"] if release else [])
                    self.assertEqual(runner._build_command(offline, release), [
                        "cargo", "build", "--locked", *flags,
                        "-p", "wobbegong-secure-client-gtk-control", "--features",
                        "linux-gtk-profile-client", "--bin", "wobbegong-encrypted-profile-client",
                    ])
                    self.assertEqual(runner._test_command(offline, release), [
                        "cargo", "test", "--locked", *flags,
                        "-p", "wobbegong-secure-endpoint", "--lib", "--features",
                        "native-linux-gtk-client-tests", "--", "--ignored", "--exact", TEST,
                        "--test-threads=1",
                    ])
            self.assertEqual(runner._build_command(offline), runner._build_command(offline, False))
            self.assertEqual(runner._test_command(offline), runner._test_command(offline, False))

    def test_build_environment_has_no_compiled_fixture_selectors_or_opt_in(self):
        inherited = {"PATH": "/synthetic/bin", "WOBBEGONG_TEST_ANY_FUTURE_SELECTOR": "synthetic",
                     "WOBBEGONG_TEST_GTK_CLIENT_CASE": "wrong", "WOBBEGONG_TEST_WAYLAND_SOCKET": "wrong",
                     "WOBBEGONG_RUN_LOGIND_FIXTURE_TEST": "1", "CARGO_INCREMENTAL": "1"}
        socket = Path("/synthetic/runtime/wayland-0")
        with mock.patch.dict(runner.os.environ, inherited, clear=True):
            build = runner._build_environment(socket)
            self.assertEqual(dict(runner.os.environ), inherited)
            self.assertFalse(any(key.startswith("WOBBEGONG_TEST_") for key in build))
            self.assertNotIn("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", build)
            self.assertEqual(build["PATH"], "/synthetic/bin")
            self.assertEqual(build["CARGO_INCREMENTAL"], "0")
            self.assertEqual(build["CARGO_PROFILE_DEV_DEBUG"], "0")
            self.assertEqual(build["CARGO_PROFILE_TEST_DEBUG"], "0")
            for case in CASES:
                self.assertEqual(runner._test_environment(socket, case), dict(build,
                    WOBBEGONG_TEST_WAYLAND_SOCKET=str(socket), WOBBEGONG_TEST_GTK_CLIENT_CASE=case,
                    WOBBEGONG_RUN_LOGIND_FIXTURE_TEST="1"))
            self.assertEqual(dict(runner.os.environ), inherited)

    def test_execution_witness_accepts_exact_lf_and_crlf(self):
        for output in (WITNESS + SUMMARY, (WITNESS + SUMMARY).replace(b"\n", b"\r\n")):
            runner._execution_witness(output)

    def test_execution_witness_refuses_zero_wrong_ambiguous_or_incomplete_selection(self):
        for output in (
            b"", SUMMARY, WITNESS, WITNESS.replace(TEST.encode(), b"other") + SUMMARY,
            b" " + WITNESS + SUMMARY, WITNESS.replace(b" ... ok", b"x ... ok") + SUMMARY,
            WITNESS.replace(b" ... ok", b" ... ok suffix") + SUMMARY,
            WITNESS + WITNESS + SUMMARY, WITNESS + SUMMARY + SUMMARY,
            WITNESS + SUMMARY.replace(b"1 passed", b"0 passed"),
            WITNESS + SUMMARY.replace(b"0 failed", b"1 failed"),
            WITNESS + SUMMARY.replace(b"0 ignored", b"1 ignored"),
            WITNESS + SUMMARY.replace(b"0 measured", b"1 measured"),
            WITNESS.replace(b" ... ok", b" ... FAILED") + SUMMARY,
            WITNESS + WITNESS.replace(b" ... ok", b" ... ignored") + SUMMARY,
            b"x" * (runner.OUTPUT_LIMIT + 1),
        ):
            with self.subTest(size=len(output)), self.assertRaises(runner.window.FixtureError):
                runner._execution_witness(output)

    def test_mocked_all_cases_and_profiles_require_parent_completion_and_all_cleanup(self):
        for case in CASES:
            for release in (False, True):
                with self.subTest(case=case, release=release):
                    result, calls, stopped, ready = self._mock_run(case=case, release=release)
                    self.assertEqual(result, {
                        "schema": "wobbegong.gtk-client-evidence.v1", "passed": True,
                        "build_profile": "release" if release else "debug", "case": case,
                        "display": "owned-headless-wayland", "scripted_client": False,
                        "production_display_admission": False,
                    })
                    self.assertEqual(stopped, ["cargo", "build", "compositor"])
                    self.assertEqual(len(ready), 1)
                    self.assertEqual(ready[0].args[2], 15.0)
                    self.assertEqual(calls[1][1], runner._build_command(True, release))
                    self.assertEqual(calls[2][1], runner._test_command(True, release))
                    build_env = calls[1][2]["env"]
                    self.assertFalse(any(key.startswith("WOBBEGONG_TEST_") for key in build_env))
                    test_env = calls[2][2]["env"]
                    self.assertEqual(test_env["WOBBEGONG_TEST_GTK_CLIENT_CASE"], case)
                    self.assertEqual(Path(test_env["WOBBEGONG_TEST_WAYLAND_SOCKET"]).name, "wayland-0")
                    self.assertEqual(test_env["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"], "1")
                    for role, _command, options in calls:
                        self.assertTrue(options["close_fds"])
                        self.assertTrue(options["start_new_session"])
                        self.assertEqual(options["stdin"], runner.subprocess.DEVNULL)
                        if role != "compositor":
                            self.assertEqual(options["cwd"], runner.ROOT)
                            self.assertTrue(options["stdout"].closed)

    def test_online_mode_changes_only_offline_flags(self):
        result, calls, stopped, _ready = self._mock_run(offline=False)
        self.assertIsInstance(result, dict)
        self.assertNotIn("--offline", calls[1][1])
        self.assertNotIn("--offline", calls[2][1])
        self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_missing_wrong_old_or_unowned_shape_marker_never_passes(self):
        for marker in ("missing", "old-complete", "nonempty", "permissions", "wrong-owner",
                       "directory", "symlink", "dangling"):
            with self.subTest(marker=marker):
                result, _calls, stopped, _ready = self._mock_run(marker=marker)
                self.assertIsInstance(result, runner.window.FixtureError)
                self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_failed_or_signaled_build_and_test_are_not_completion(self):
        for kwargs, stops in (
            ({"build_status": 1}, [None, "build", "compositor"]),
            ({"cargo_status": 1}, ["cargo", "build", "compositor"]),
            ({"killed": "build"}, [None, "build", "compositor"]),
            ({"killed": "cargo"}, ["cargo", "build", "compositor"]),
            ({"compositor_loss": True}, [None, "build", "compositor"]),
            ({"ready_error": True}, [None, None, "compositor"]),
        ):
            with self.subTest(scenario=tuple(kwargs)):
                result, _calls, stopped, _ready = self._mock_run(**kwargs)
                self.assertIsInstance(result, runner.window.FixtureError)
                self.assertEqual(stopped, stops)

    def test_original_total_deadline_covers_both_waits_and_final_witness(self):
        for kwargs, stops in (
            ({"pending": "build"}, [None, "build", "compositor"]),
            ({"pending": "cargo"}, ["cargo", "build", "compositor"]),
            ({"late_evidence": True}, ["cargo", "build", "compositor"]),
        ):
            with self.subTest(scenario=tuple(kwargs)):
                result, _calls, stopped, _ready = self._mock_run(**kwargs)
                self.assertIsInstance(result, runner.window.FixtureError)
                self.assertEqual(stopped, stops)

    def test_output_cap_and_execution_witness_apply_even_after_zero_exit(self):
        for kwargs, stops in (
            ({"build_output": b"x" * (runner.OUTPUT_LIMIT + 1)}, [None, "build", "compositor"]),
            ({"output": b"x" * (runner.OUTPUT_LIMIT + 1)}, ["cargo", "build", "compositor"]),
            ({"output": b""}, ["cargo", "build", "compositor"]),
            ({"output": SUMMARY}, ["cargo", "build", "compositor"]),
        ):
            with self.subTest(scenario=tuple(kwargs)):
                result, _calls, stopped, _ready = self._mock_run(**kwargs)
                self.assertIsInstance(result, runner.window.FixtureError)
                self.assertEqual(stopped, stops)

    def test_cumulative_build_and_test_output_boundary_in_both_profiles(self):
        output = WITNESS + SUMMARY
        for release in (False, True):
            for offset in (-1, 0, 1):
                with self.subTest(release=release, offset=offset):
                    total = runner.OUTPUT_LIMIT + offset
                    build_output = b"x" * (total - len(output) - 1) + b"\n"
                    self.assertTrue(build_output.endswith(b"\n"))
                    self.assertLess(len(build_output), runner.OUTPUT_LIMIT)
                    self.assertLess(len(output), runner.OUTPUT_LIMIT)
                    self.assertEqual(len(build_output) + len(output), total)
                    result, calls, stopped, _ready = self._mock_run(
                        release=release, build_output=build_output, output=output)
                    self.assertEqual(stopped, ["cargo", "build", "compositor"])
                    self.assertEqual(calls[1][1], runner._build_command(True, release))
                    self.assertEqual(calls[2][1], runner._test_command(True, release))
                    if offset <= 0:
                        self.assertIsInstance(result, dict)
                        self.assertIs(result["passed"], True)
                        self.assertEqual(result["build_profile"], "release" if release else "debug")
                    else:
                        self.assertIsInstance(result, runner.window.FixtureError)

    def test_spawn_and_cleanup_errors_preserve_all_owned_cleanup_attempts(self):
        for role, stops in (
            ("compositor", [None, None, None]),
            ("build", [None, None, "compositor"]),
            ("cargo", [None, "build", "compositor"]),
        ):
            result, _calls, stopped, _ready = self._mock_run(spawn_error=role)
            self.assertIsInstance(result, runner.window.FixtureError)
            self.assertEqual(stopped, stops)
        for role in ("cargo", "build", "compositor", "all"):
            result, _calls, stopped, _ready = self._mock_run(cleanup_error=role)
            self.assertIsInstance(result, runner.window.FixtureError)
            self.assertEqual(stopped, ["cargo", "build", "compositor"])

    def test_invalid_case_platform_uid_or_release_refuses_before_allocation(self):
        for kwargs, platform, uid in (
            ({"case": "normal"}, "linux", 1000),
            ({"case": "startup "}, "linux", 1000),
            ({}, "win32", 1000), ({}, "linux", 0),
            *[({"release": value}, "linux", 1000) for value in (None, 0, 1, "release", [])],
        ):
            with (
                self.subTest(platform=platform, uid=uid, kwargs=kwargs),
                mock.patch.object(runner.sys, "platform", platform),
                mock.patch.object(runner.os, "getuid", return_value=uid),
                mock.patch.object(runner.tempfile, "mkdtemp") as allocate,
                mock.patch.object(runner.tempfile, "TemporaryFile") as output,
                mock.patch.object(runner.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(runner.window.FixtureError):
                    runner.run(Path("/synthetic-prefix"), **kwargs)
                allocate.assert_not_called()
                output.assert_not_called()
                popen.assert_not_called()
        for value in (None, 0, 1, "release", []):
            for command in (runner._build_command, runner._test_command):
                with self.assertRaises(runner.window.FixtureError):
                    command(True, value)
        with self.assertRaises(runner.window.FixtureError):
            runner._test_environment(Path("/synthetic/wayland-0"), "normal")

    def test_cli_default_release_and_cases_forward_and_redact_failure(self):
        for case in CASES:
            for release in (False, True):
                for failure in (False, True):
                    arguments = ["client-runner", "--case", case] + (["--release"] if release else [])
                    report = {"passed": True, "case": case}
                    with (
                        self.subTest(case=case, release=release, failure=failure),
                        mock.patch.object(runner.sys, "argv", arguments),
                        mock.patch.object(runner, "run", return_value=report,
                                          side_effect=OSError("private-sentinel") if failure else None) as run,
                        mock.patch.object(runner.sys, "stdout", io.StringIO()) as output,
                    ):
                        self.assertEqual(runner.main(), int(failure))
                        run.assert_called_once_with(Path("/usr"), case=case, release=release)
                        actual = json.loads(output.getvalue())
                        if failure:
                            self.assertEqual(actual, {
                                "schema": "wobbegong.gtk-client-evidence.v1", "passed": False,
                                "build_profile": "release" if release else "debug", "case": case,
                                "display": "owned-headless-wayland", "scripted_client": False,
                                "production_display_admission": False, "reason": "fixture unavailable or failed",
                            })
                        else:
                            self.assertEqual(actual, report)
                        self.assertNotIn("private-sentinel", output.getvalue())
        with mock.patch.object(runner.sys, "argv", ["client-runner"]), \
                mock.patch.object(runner, "run", return_value={}) as run, \
                mock.patch.object(runner.sys, "stdout", io.StringIO()):
            self.assertEqual(runner.main(), 0)
            run.assert_called_once_with(Path("/usr"), case="startup", release=False)

    def test_cli_help_exits_before_runner_or_artifacts(self):
        with (
            mock.patch.object(runner.sys, "argv", ["client-runner", "--help"]),
            mock.patch.object(runner.sys, "stderr", io.StringIO()) as errors,
            mock.patch.object(runner.sys, "stdout", io.StringIO()) as output,
            mock.patch.object(runner, "run") as run,
            mock.patch.object(runner.tempfile, "mkdtemp") as allocate,
            mock.patch.object(runner.tempfile, "TemporaryFile") as captured,
            mock.patch.object(runner.subprocess, "Popen") as popen,
        ):
            with self.assertRaises(SystemExit) as completed:
                runner.main()
            self.assertEqual(completed.exception.code, 0)
            self.assertEqual(errors.getvalue(), "")
            for label in ("usage:", "--weston-prefix", "--case", "--release"):
                self.assertIn(label, output.getvalue())
            run.assert_not_called()
            allocate.assert_not_called()
            captured.assert_not_called()
            popen.assert_not_called()

    def test_bad_cli_refuses_before_runner_or_artifacts(self):
        for arguments in (("--case", "normal"), ("--case",), ("--weston-prefix", "relative"),
                          ("--weston-prefix", "/synthetic/../prefix"), ("--release=true",), ("unexpected",)):
            with (
                self.subTest(arguments=arguments),
                mock.patch.object(runner.sys, "argv", ["client-runner", *arguments]),
                mock.patch.object(runner.sys, "stderr", io.StringIO()),
                mock.patch.object(runner.sys, "stdout", io.StringIO()) as output,
                mock.patch.object(runner, "run") as run,
                mock.patch.object(runner.tempfile, "mkdtemp") as allocate,
                mock.patch.object(runner.tempfile, "TemporaryFile") as captured,
                mock.patch.object(runner.subprocess, "Popen") as popen,
            ):
                with self.assertRaises(SystemExit) as refused:
                    runner.main()
                self.assertEqual(refused.exception.code, 2)
                self.assertEqual(output.getvalue(), "")
                run.assert_not_called()
                allocate.assert_not_called()
                captured.assert_not_called()
                popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
