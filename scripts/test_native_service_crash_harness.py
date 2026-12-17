"""Socket/process-free tests of the fixed fixture service-crash runner seam."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_native_custody_tests as harness


ROOT = Path(__file__).resolve().parent.parent
CAMPAIGN_TEST = "service_crashes::endpoint_service_boundary_crash_campaign"
CAMPAIGN_FLAG = "WOBBEGONG_RUN_ENDPOINT_SERVICE_CRASH_TEST"
WORKER_PREFIX = "WOBBEGONG_SERVICE_CRASH_"
COMPLETE_NAME = "endpoint-service-complete.ready"
COMPLETE_BYTES = b"endpoint-service-crashes-ok\n"
SUCCESS = "FIXTURE_CUSTODY_SERVICE_CRASHES_OK"
INVALID_EVIDENCE = "FIXTURE_CUSTODY_SERVICE_CRASH_EVIDENCE_INVALID"


class ServiceCrashHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        # A missing per-test mock fails closed, including readiness subprocesses.
        for name in ("Popen", "run"):
            patcher = mock.patch.object(
                harness.subprocess, name,
                side_effect=AssertionError("runner boundary tests must not start processes"),
            )
            patcher.start()
            self.addCleanup(patcher.stop)

    def temporary_root(self) -> Path:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    @staticmethod
    def cargo_pair(offline=True):
        suffix = ["--offline"] if offline else []
        return [
            ["cargo", "test", "--locked", "-p", "wobbegong-secure-repository-linux",
             *suffix, "--", "--test-threads=1"],
            ["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint", "--features",
             "native-linux-integration-evidence", "--test", "native_custody", *suffix,
             "--", "--test-threads=1"],
        ]

    def prebuilt_fixture(self):
        directory = self.temporary_root() / "prebuilt"
        directory.mkdir(mode=0o700)
        digests = []
        for name in ("repository-custody-tests", "endpoint-custody-tests"):
            data = b"\x7fELFnonexecuted-service-crash-fixture-" + name.encode("ascii")
            artifact = directory / name
            artifact.write_bytes(data)
            artifact.chmod(0o700)
            digests.append(hashlib.sha256(data).hexdigest())
        return directory, digests

    @staticmethod
    def prebuilt_args(directory, digests):
        return ["--prebuilt-test-dir", str(directory),
                "--repository-sha256", digests[0], "--endpoint-sha256", digests[1]]

    @contextmanager
    def child_context(self, *, enabled=True, prebuilt=None, offline=True):
        root = self.temporary_root()
        test_root, runtime = root / "tests", root / "runtime"
        test_root.mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
        daemon = mock.Mock()
        daemon.poll.return_value = None
        daemon.wait.return_value = 0
        children = [mock.Mock() for _ in range(3 if enabled else 2)]
        for child in children:
            child.wait.return_value = 0
        options = {"fixture": True, "service_crashes": enabled}
        if prebuilt is not None:
            directory, digests = prebuilt
            options.update(prebuilt_dir=directory, repository_digest=digests[0],
                           endpoint_digest=digests[1])
        output = io.StringIO()
        with ExitStack() as stack:
            validation = stack.enter_context(mock.patch.object(harness, "_validate_child_paths", return_value=True))
            stack.enter_context(mock.patch.object(harness, "_which", side_effect=lambda name: name))
            ready = stack.enter_context(mock.patch.object(harness, "_wait_for_secret_service", return_value=True))
            popen = stack.enter_context(mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, *children]))
            stack.enter_context(mock.patch.dict(os.environ, {
                CAMPAIGN_FLAG: "1", WORKER_PREFIX + "WORKER": "1",
                WORKER_PREFIX + "INDEX": "6", WORKER_PREFIX + "UNKNOWN": "do-not-forward",
                "WOBBEGONG_RUN_NATIVE_ENDPOINT_CRASH_TEST": "1",
                "WOBBEGONG_NATIVE_CRASH_PHASE_WORKER": "1",
            }))
            stack.enter_context(redirect_stdout(output))
            yield SimpleNamespace(
                root=root, runtime=runtime, test_root=test_root, marker=test_root / COMPLETE_NAME,
                daemon=daemon, children=children, popen=popen, ready=ready,
                validation=validation, output=output,
                invoke=lambda: harness._child(root, test_root, runtime, root / "private-marker",
                                              offline, **options),
            )

    @staticmethod
    def complete_after_stage(case, *, shape="valid"):
        def finish(**_kwargs):
            if shape == "missing":
                return 0
            if shape == "directory":
                case.marker.mkdir(mode=0o700)
                return 0
            payload = COMPLETE_BYTES
            if shape == "wrong":
                payload = b"x" * len(COMPLETE_BYTES)
            elif shape == "trailing":
                payload += b"x"
            case.marker.write_bytes(payload)
            case.marker.chmod(0o644 if shape == "mode" else 0o600)
            if shape == "symlink":
                target = case.test_root / "actual-record"
                case.marker.rename(target)
                case.marker.symlink_to(target)
            elif shape == "hardlink":
                (case.test_root / "linked-record").hardlink_to(case.marker)
            return 0
        case.children[-1].wait.side_effect = finish

    def assert_daemon_cleaned(self, case):
        # Test children remain under the outer reserved process-group supervisor;
        # this assertion covers only _child's directly owned fixture daemon.
        case.daemon.terminate.assert_called_once_with()
        case.daemon.wait.assert_called_once_with(timeout=5)

    def test_fixed_names_and_legacy_cargo_commands_are_unchanged(self):
        self.assertEqual(harness.SERVICE_CRASH_TEST, CAMPAIGN_TEST)
        self.assertEqual(harness.SERVICE_CRASH_MARKER, COMPLETE_BYTES)
        self.assertEqual(harness.PREBUILT_NAMES, ("repository-custody-tests", "endpoint-custody-tests"))
        for offline in (False, True):
            with self.subTest(offline=offline):
                self.assertEqual(harness._cargo_commands(offline), self.cargo_pair(offline))

    def test_service_crash_controls_remain_outside_normal_libraries_and_clients(self):
        markers = (CAMPAIGN_FLAG, WORKER_PREFIX, COMPLETE_BYTES.decode().strip(),
                   "ArmCrashBarrier", "service_crashes")
        for relative in ("crates/secure-endpoint/src", "crates/secure-repository-linux/src",
                         "clients", "packaging"):
            for path in (ROOT / relative).rglob("*"):
                if not path.is_file() or path.suffix not in {".rs", ".py", ".cpp", ".h", ".qml", ".js", ".html", ".pro"}:
                    continue
                source = path.read_text(encoding="utf-8")
                for marker in markers:
                    self.assertNotIn(marker, source, str(path.relative_to(ROOT)))
        for package in ("secure-endpoint", "secure-repository-linux"):
            manifest = (ROOT / "crates" / package / "Cargo.toml").read_text(encoding="utf-8")
            self.assertNotIn("service-crashes", manifest)
            self.assertNotIn("service_crashes", manifest)

    def test_cli_conflicts_refuse_before_validation_allocation_or_tools(self):
        cases = [["--service-crashes"], *[
            ["--fixture", "--service-crashes", conflict]
            for conflict in ("--service-replacement", "--filesystem-exhaustion",
                             "--endpoint-crashes", "--internal-filesystem")
        ]]
        for arguments in cases:
            with self.subTest(arguments=arguments), \
                 mock.patch.object(harness, "_test_commands") as commands, \
                 mock.patch.object(harness, "_which") as which, \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 mock.patch.object(harness, "_run_private_group") as group, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness.main(arguments), 1)
            self.assertEqual(output.getvalue().strip(), "NATIVE_CUSTODY_SERVICE_CRASH_MODE_CONFLICT")
            for check in (commands, which, allocate, group):
                check.assert_not_called()

    def test_internal_child_conflicts_refuse_before_private_context_work(self):
        root = self.temporary_root()
        for options in ({"fixture": False}, {"fixture": True, "service_replacement": True},
                        {"fixture": True, "filesystem_exhaustion": True},
                        {"fixture": True, "endpoint_crashes": True}):
            with self.subTest(options=options), \
                 mock.patch.object(harness, "_validate_child_paths") as validation, \
                 mock.patch.object(harness, "_test_commands") as commands, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness._child(root, root / "tests", root / "runtime",
                                               root / "private-marker", True,
                                               service_crashes=True, **options), 1)
            validation.assert_not_called()
            commands.assert_not_called()
            self.assertNotIn("_OK", output.getvalue())

    def test_cli_rejects_arbitrary_campaign_executable_filter_and_digest(self):
        for option in ("--service-crash-command", "--service-crash-binary",
                       "--service-crash-test", "--service-crash-sha256"):
            with self.subTest(option=option), \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                harness.main(["--fixture", "--service-crashes", option, "untrusted-value"])
            self.assertEqual(error.exception.code, 2)
            allocate.assert_not_called()

    def test_cli_forwards_opt_in_with_only_the_existing_prebuilt_pair(self):
        directory, digests = self.prebuilt_fixture()
        arguments = ["--offline", "--fixture", "--service-crashes", *self.prebuilt_args(directory, digests)]
        with mock.patch.object(harness, "_which", side_effect=lambda name: None if name == "cargo" else name), \
             mock.patch.object(harness.importlib, "import_module"), \
             mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
             mock.patch.dict(os.environ, {CAMPAIGN_FLAG: "1"}), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(harness.main(arguments), 0)
        command, environment = group.call_args.args
        for flag in ("--fixture", "--offline", "--service-crashes"):
            self.assertEqual(command.count(flag), 1)
        for flag in ("--prebuilt-test-dir", "--repository-sha256", "--endpoint-sha256"):
            self.assertEqual(command.count(flag), 1)
            self.assertEqual(command[command.index(flag) + 1], arguments[arguments.index(flag) + 1])
        self.assertNotIn("--endpoint-phase-sha256", command)
        self.assertNotIn("--endpoint-crashes", command)
        self.assertNotIn(CAMPAIGN_FLAG, environment)
        self.assertEqual(environment["WOBBEGONG_NATIVE_CUSTODY_FIXTURE"], "1")
        self.assertEqual(output.getvalue().strip(), "FIXTURE_CUSTODY_RUN_OK")
        self.assertEqual(len(list(directory.iterdir())), 2)

    def test_invalid_prebuilt_pair_refuses_before_allocation(self):
        directory, digests = self.prebuilt_fixture()
        arguments = ["--fixture", "--service-crashes", *self.prebuilt_args(directory, digests)]
        arguments[-1] = "0" * 64
        with mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
             mock.patch.object(harness, "_run_private_group") as group, \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(harness.main(arguments), 1)
        allocate.assert_not_called()
        group.assert_not_called()
        self.assertEqual(output.getvalue().strip(), "NATIVE_CUSTODY_PREBUILT_INPUTS_INVALID")

    def test_internal_cli_forwards_service_flag_without_changing_other_modes(self):
        root = self.temporary_root()
        arguments = ["--offline", "--fixture", "--service-crashes", "--internal-child",
                     "--root", str(root), "--test-root", str(root / "tests"),
                     "--runtime", str(root / "runtime"), "--marker", str(root / "private-marker")]
        with mock.patch.object(harness, "_child", return_value=0) as child:
            self.assertEqual(harness.main(arguments), 0)
        child.assert_called_once_with(root, root / "tests", root / "runtime", root / "private-marker",
                                      True, True, None, None, None, False, False, False, None, True)

    def test_default_stages_cannot_inherit_worker_or_campaign_flags(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled), self.child_context(enabled=enabled) as case:
                if enabled:
                    self.complete_after_stage(case)
                self.assertEqual(case.invoke(), 0)
                commands = self.cargo_pair()
                if enabled:
                    commands.append([*commands[1], "--exact", CAMPAIGN_TEST])
                calls = case.popen.call_args_list[1:]
                self.assertEqual([call.args[0] for call in calls], commands)
                for index, call in enumerate(calls):
                    environment = call.kwargs["env"]
                    self.assertFalse(any(name.startswith(WORKER_PREFIX) for name in environment))
                    self.assertNotIn("WOBBEGONG_NATIVE_CRASH_PHASE_WORKER", environment)
                    self.assertNotIn("WOBBEGONG_RUN_NATIVE_ENDPOINT_CRASH_TEST", environment)
                    if enabled and index == 2:
                        self.assertEqual(environment[CAMPAIGN_FLAG], "1")
                    else:
                        self.assertNotIn(CAMPAIGN_FLAG, environment)
                    self.assertEqual(call.kwargs["cwd"], ROOT)
                    self.assertFalse(call.kwargs.get("start_new_session", False))
                    self.assertNotIn("process_group", call.kwargs)
                    case.children[index].wait.assert_called_once_with(timeout=harness.TIMEOUT)
                lines = case.output.getvalue().splitlines()
                expected = ["FIXTURE_CUSTODY_STAGE_OK"] * 2
                if enabled:
                    expected += [SUCCESS, "FIXTURE_CUSTODY_STAGE_OK"]
                self.assertEqual(lines, expected)
                self.assert_daemon_cleaned(case)

    def test_prebuilt_third_stage_reuses_validated_endpoint_artifact_exactly(self):
        prebuilt = self.prebuilt_fixture()
        with self.child_context(prebuilt=prebuilt) as case:
            self.complete_after_stage(case)
            self.assertEqual(case.invoke(), 0)
            commands = [[str(prebuilt[0] / name), "--test-threads=1"]
                        for name in ("repository-custody-tests", "endpoint-custody-tests")]
            commands.append([*commands[1], "--exact", CAMPAIGN_TEST])
            self.assertEqual([call.args[0] for call in case.popen.call_args_list[1:]], commands)
            self.assert_daemon_cleaned(case)

    def test_invalid_private_context_stops_before_daemon_or_marker_creation(self):
        with self.child_context() as case:
            case.validation.return_value = False
            self.assertEqual(case.invoke(), 1)
            case.popen.assert_not_called()
            case.ready.assert_not_called()
            self.assertFalse((case.runtime / "keyring-control").exists())
            self.assertNotIn("_OK", case.output.getvalue())

    def test_stale_marker_entries_refuse_before_daemon_start(self):
        for shape in ("regular", "directory", "dangling"):
            with self.subTest(shape=shape), self.child_context() as case:
                if shape == "regular":
                    case.marker.write_bytes(COMPLETE_BYTES)
                    case.marker.chmod(0o600)
                elif shape == "directory":
                    case.marker.mkdir(mode=0o700)
                else:
                    case.marker.symlink_to(case.test_root / "absent")
                self.assertEqual(case.invoke(), 1)
                case.popen.assert_not_called()
                case.ready.assert_not_called()
                self.assertFalse((case.runtime / "keyring-control").exists())
                self.assertEqual(case.output.getvalue().strip(), INVALID_EVIDENCE)

    def test_zero_exit_requires_exact_single_link_private_completion_record(self):
        for shape in ("missing", "wrong", "trailing", "mode", "directory", "symlink", "hardlink"):
            with self.subTest(shape=shape), self.child_context() as case:
                self.complete_after_stage(case, shape=shape)
                self.assertEqual(case.invoke(), 1)
                self.assertEqual(case.popen.call_count, 4)
                self.assertEqual(case.output.getvalue().splitlines(),
                                 ["FIXTURE_CUSTODY_STAGE_OK"] * 2 + [INVALID_EVIDENCE])
                case.children[-1].wait.assert_called_once_with(timeout=harness.TIMEOUT)
                self.assert_daemon_cleaned(case)

    def test_completion_reader_errors_are_fixed_and_cleanup_still_runs(self):
        for error in (OSError("private-path-must-not-appear"), ValueError("private-content-must-not-appear")):
            with self.subTest(error=type(error).__name__), self.child_context() as case, \
                 mock.patch.object(harness, "_read_restart_request", side_effect=error) as read:
                self.assertEqual(case.invoke(), 1)
                read.assert_called_once_with(case.marker, COMPLETE_BYTES)
                self.assertNotIn("must-not-appear", case.output.getvalue())
                self.assertNotIn(SUCCESS, case.output.getvalue())
                self.assert_daemon_cleaned(case)

    def test_stage_failure_or_timeout_stops_later_work_and_completion_read(self):
        for stage in range(3):
            for timeout in (False, True):
                with self.subTest(stage=stage, timeout=timeout), self.child_context() as case, \
                     mock.patch.object(harness, "_read_restart_request", return_value=False) as read:
                    if timeout:
                        case.children[stage].wait.side_effect = subprocess.TimeoutExpired("owned-test", harness.TIMEOUT)
                    else:
                        case.children[stage].wait.return_value = 7
                    self.assertEqual(case.invoke(), 1)
                    self.assertEqual(case.popen.call_count, stage + 2)
                    self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), stage)
                    self.assertNotIn(SUCCESS, case.output.getvalue())
                    if stage == 2 and not timeout:
                        self.assertEqual(read.call_count, 42)
                        self.assertTrue(all(call.args[1] == b"service-crash-progress\n"
                                            for call in read.call_args_list))
                        self.assertNotIn(mock.call(case.marker, COMPLETE_BYTES), read.call_args_list)
                        self.assertIn("FIXTURE_CUSTODY_SERVICE_CRASH_PROGRESS_UNOBSERVED",
                                      case.output.getvalue())
                    else:
                        read.assert_not_called()
                    self.assert_daemon_cleaned(case)

    def test_progress_scan_uses_only_fixed_case_phase_records(self):
        root = self.temporary_root()
        phases = ("started", "barrier-observed", "sigkill-observed", "caller-gone", "reconciled", "complete")
        expected = [mock.call(root / f"endpoint-service-{index:02}" / f"{phase}.ready",
                              b"service-crash-progress\n")
                    for index in range(7) for phase in phases]
        observed = root / "endpoint-service-02" / "sigkill-observed.ready"
        with mock.patch.object(harness, "_read_restart_request",
                               side_effect=lambda path, _bytes: path == observed) as read:
            self.assertEqual(harness._service_crash_progress(root), "CASE_2_SIGKILL_OBSERVED")
        self.assertEqual(read.call_args_list, expected)

    def test_progress_reader_failures_return_only_fixed_invalid_token(self):
        root = self.temporary_root()
        for error in (OSError("private-path-must-not-appear"), ValueError("private-content-must-not-appear")):
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(harness, "_read_restart_request", side_effect=error) as read:
                self.assertEqual(harness._service_crash_progress(root), "INVALID")
                self.assertEqual(read.call_count, 1)

    def test_complete_progress_cannot_turn_nonzero_exit_into_success(self):
        with self.child_context() as case, \
             mock.patch.object(harness, "_read_restart_request", return_value=True) as read:
            case.children[2].wait.return_value = 7
            self.assertEqual(case.invoke(), 1)
            self.assertEqual(read.call_count, 42)
            self.assertNotIn(mock.call(case.marker, COMPLETE_BYTES), read.call_args_list)
            self.assertEqual(case.output.getvalue().splitlines(),
                             ["FIXTURE_CUSTODY_STAGE_OK"] * 2 + [
                                 "FIXTURE_CUSTODY_SERVICE_CRASH_PROGRESS_CASE_6_COMPLETE",
                                 "NATIVE_CUSTODY_STAGE_3_TEST_FAILED",
                             ])
            self.assert_daemon_cleaned(case)

    def test_campaign_spawn_failure_is_redacted_and_cleans_fixture(self):
        with self.child_context() as case, mock.patch.object(harness, "_read_restart_request") as read:
            case.popen.side_effect = [case.daemon, *case.children[:2], OSError("private-spawn-path")]
            self.assertEqual(case.invoke(), 1)
            self.assertEqual(case.output.getvalue().splitlines(),
                             ["FIXTURE_CUSTODY_STAGE_OK"] * 2 + ["NATIVE_CUSTODY_STAGE_3_FAILED"])
            self.assertNotIn("private-spawn-path", case.output.getvalue())
            read.assert_not_called()
            self.assert_daemon_cleaned(case)

    def test_fixture_cleanup_escalates_only_its_owned_daemon_on_timeout(self):
        with self.child_context() as case:
            self.complete_after_stage(case)
            case.daemon.wait.side_effect = [subprocess.TimeoutExpired("owned-fixture", 5), 0]
            self.assertEqual(case.invoke(), 0)
            case.daemon.terminate.assert_called_once_with()
            case.daemon.kill.assert_called_once_with()
            self.assertEqual(case.daemon.wait.call_args_list, [mock.call(timeout=5), mock.call(timeout=5)])

    def test_outer_failure_is_not_reported_as_run_success(self):
        with mock.patch.object(harness, "_which", side_effect=lambda name: name), \
             mock.patch.object(harness.importlib, "import_module"), \
             mock.patch.object(harness, "_run_private_group", return_value=7), \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(harness.main(["--offline", "--fixture", "--service-crashes"]), 7)
        self.assertEqual(output.getvalue().strip(), "FIXTURE_CUSTODY_RUN_FAILED")


if __name__ == "__main__":
    unittest.main()
