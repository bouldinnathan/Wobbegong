"""Socket-free boundary tests; fake ELF bytes are never executed."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_native_custody_tests as harness


PHASE_NAME = "endpoint-phase-tests"
PHASE_TEST = "integration_evidence::first_device::native_custody::crash_tests::native_endpoint_phase_crash_campaign"
PHASE_FLAG = "WOBBEGONG_RUN_NATIVE_ENDPOINT_CRASH_TEST"
PHASE_PREFIX = "WOBBEGONG_NATIVE_CRASH_PHASE_"
ACK_PREFIX = "WOBBEGONG_NATIVE_CRASH_ACK_"
COMPLETE_NAME = "endpoint-phase-complete.ready"
COMPLETE_BYTES = b"endpoint-phase-crashes-v2:42\n"
ROOT = Path(__file__).resolve().parent.parent


class EndpointCrashBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        # A missing mock must fail the test, never start a service or executable.
        for name in ("Popen", "run"):
            patch = mock.patch.object(
                harness.subprocess, name,
                side_effect=AssertionError("boundary tests must not start processes"),
            )
            patch.start()
            self.addCleanup(patch.stop)

    def temporary_root(self) -> Path:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return Path(temporary.name)

    def prebuilt_fixture(self, phase: bool = True):
        directory = self.temporary_root() / "prebuilt"
        directory.mkdir(mode=0o700)
        names = ("repository-custody-tests", "endpoint-custody-tests")
        if phase:
            names += (PHASE_NAME,)
        digests = {}
        for name in names:
            path = directory / name
            path.write_bytes(b"\x7fELFnonexecuted-fixture-" + name.encode("ascii"))
            path.chmod(0o700)
            digests[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        return directory, digests

    @staticmethod
    def prebuilt_args(directory, digests):
        return ["--prebuilt-test-dir", str(directory),
                "--repository-sha256", digests["repository-custody-tests"],
                "--endpoint-sha256", digests["endpoint-custody-tests"]]

    def test_cargo_commands_preserve_legacy_order_and_add_only_exact_unit_test(self) -> None:
        self.assertEqual(harness.ENDPOINT_PHASE_BINARY, PHASE_NAME)
        self.assertEqual(harness.ENDPOINT_PHASE_TEST, PHASE_TEST)
        self.assertEqual(harness.ENDPOINT_PHASE_MARKER, COMPLETE_BYTES)
        for offline in (False, True):
            suffix = ["--offline"] if offline else []
            legacy = [
                ["cargo", "test", "--locked", "-p", "wobbegong-secure-repository-linux",
                 *suffix, "--", "--test-threads=1"],
                ["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint", "--features",
                 "native-linux-integration-evidence", "--test", "native_custody",
                 *suffix, "--", "--test-threads=1"],
            ]
            third = ["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint", "--features",
                     "native-linux-integration-evidence", "--lib", *suffix,
                     "--", "--test-threads=1", "--exact", PHASE_TEST]
            with self.subTest(offline=offline):
                self.assertEqual(harness._cargo_commands(offline), legacy)
                self.assertEqual(harness._cargo_commands(offline, True), [*legacy, third])
                self.assertEqual(harness._test_commands(offline, None, None, None), legacy)
                self.assertEqual(harness._test_commands(offline, None, None, None, True), [*legacy, third])

    def test_legacy_prebuilt_path_needs_no_phase_artifact_and_does_not_select_extra_file(self) -> None:
        directory, digests = self.prebuilt_fixture(phase=False)
        pair = tuple(digests.values())
        expected = [[str(directory / name), "--test-threads=1"] for name in digests]
        self.assertEqual(harness._prebuilt_commands(directory, pair), expected)
        # Merely placing a third file alongside the authorized pair is no opt-in.
        (directory / PHASE_NAME).write_bytes(b"not-an-executable")
        self.assertEqual(harness._prebuilt_commands(directory, pair), expected)

    def test_phase_prebuilt_path_validates_and_selects_all_three_fixed_artifacts(self) -> None:
        directory, digests = self.prebuilt_fixture()
        commands = harness._prebuilt_commands(directory, tuple(digests.values()), True)
        self.assertEqual(commands, [
            [str(directory / "repository-custody-tests"), "--test-threads=1"],
            [str(directory / "endpoint-custody-tests"), "--test-threads=1"],
            [str(directory / PHASE_NAME), "--test-threads=1", "--exact", PHASE_TEST],
        ])
        repository_digest, endpoint_digest, phase_digest = digests.values()
        self.assertEqual(harness._test_commands(True, directory, repository_digest, endpoint_digest,
                                               True, phase_digest), commands)

    def test_phase_prebuilt_rejects_wrong_digest_counts_syntax_and_content(self) -> None:
        directory, digests = self.prebuilt_fixture()
        good = tuple(digests.values())
        for candidate, enabled in ((good[:2], True), (good, False), (good + (good[2],), True),
                                   (good[:2] + ("A" * 64,), True),
                                   (good[:2] + ("../phase",), True),
                                   (good[:2] + ("0" * 64,), True)):
            with self.subTest(candidate=candidate, enabled=enabled), self.assertRaises(ValueError):
                harness._prebuilt_commands(directory, candidate, enabled)

    def test_optional_artifact_obeys_same_file_shape_limits(self) -> None:
        for fault in ("missing", "mode", "symlink", "hardlink", "nonelf", "oversized", "directory"):
            with self.subTest(fault=fault):
                directory, digests = self.prebuilt_fixture()
                phase = directory / PHASE_NAME
                if fault == "missing":
                    phase.unlink()
                elif fault == "mode":
                    phase.chmod(0o755)
                elif fault == "symlink":
                    phase.unlink()
                    phase.symlink_to(directory / "endpoint-custody-tests")
                elif fault == "hardlink":
                    (directory / "extra-link").hardlink_to(phase)
                elif fault == "nonelf":
                    phase.write_bytes(b"non-ELF fixture")
                    digests[PHASE_NAME] = hashlib.sha256(phase.read_bytes()).hexdigest()
                elif fault == "oversized":
                    with phase.open("r+b") as stream:
                        stream.truncate(harness.MAX_PREBUILT_BYTES + 1)
                else:
                    phase.unlink()
                    phase.mkdir(mode=0o700)
                with self.assertRaises(ValueError):
                    harness._prebuilt_commands(directory, tuple(digests.values()), True)

    def test_prebuilt_cli_forwards_exact_phase_inputs_without_cargo(self) -> None:
        directory, digests = self.prebuilt_fixture()
        base = self.prebuilt_args(directory, digests)
        for fixture in (False, True):
            arguments = [*base, "--offline", "--endpoint-crashes", "--endpoint-phase-sha256", digests[PHASE_NAME]]
            if fixture:
                arguments.append("--fixture")
            with self.subTest(fixture=fixture), \
                 mock.patch.object(harness, "_which", side_effect=lambda name: None if name == "cargo" else "tool"), \
                 mock.patch.object(harness.importlib, "import_module"), \
                 mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
                 redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(arguments), 0)
            command, environment = group.call_args.args
            for flag in ("--prebuilt-test-dir", "--repository-sha256", "--endpoint-sha256", "--endpoint-phase-sha256"):
                self.assertEqual(command.count(flag), 1)
                self.assertEqual(command[command.index(flag) + 1], arguments[arguments.index(flag) + 1])
            self.assertEqual(command.count("--endpoint-crashes"), 1)
            self.assertIn("--offline", command)
            self.assertEqual("--fixture" in command, fixture)
            self.assertNotIn(PHASE_FLAG, environment)

    def test_incomplete_or_conflicting_inputs_refuse_before_state_allocation(self) -> None:
        directory, digests = self.prebuilt_fixture()
        base = self.prebuilt_args(directory, digests)
        phase = ["--endpoint-phase-sha256", digests[PHASE_NAME]]
        cases = [phase, ["--endpoint-crashes", *phase], [*base, *phase],
                 [*base, "--endpoint-crashes"],
                 [*base, "--endpoint-crashes", "--endpoint-phase-sha256", "A" * 64],
                 [*base, "--endpoint-crashes", "--endpoint-phase-sha256", "0" * 64],
                 ["--endpoint-crashes", "--service-replacement"],
                 ["--endpoint-crashes", "--filesystem-exhaustion"],
                 ["--endpoint-crashes", "--internal-filesystem"]]
        for arguments in cases:
            with self.subTest(arguments=arguments), \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 mock.patch.object(harness, "_run_private_group") as group, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness.main(arguments), 1)
            allocate.assert_not_called()
            group.assert_not_called()
            self.assertNotIn("_OK", output.getvalue())

    def test_cli_does_not_accept_arbitrary_phase_command_path_or_filter(self) -> None:
        for arguments in (["--endpoint-phase-command", "anything"],
                          ["--endpoint-phase-binary", "/arbitrary"],
                          ["--endpoint-phase-test", "anything"], ["--", "anything"]):
            with self.subTest(arguments=arguments), \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                harness.main(arguments)
            self.assertEqual(error.exception.code, 2)
            allocate.assert_not_called()

    def test_internal_child_receives_exact_optional_fields(self) -> None:
        directory, digests = self.prebuilt_fixture()
        root = directory.parent
        arguments = [*self.prebuilt_args(directory, digests), "--endpoint-phase-sha256", digests[PHASE_NAME],
                     "--endpoint-crashes", "--internal-child", "--fixture", "--offline",
                     "--root", str(root), "--test-root", str(root / "tests"),
                     "--runtime", str(root / "runtime"), "--marker", str(root / "private-marker")]
        with mock.patch.object(harness, "_child", return_value=0) as child:
            self.assertEqual(harness.main(arguments), 0)
        child.assert_called_once_with(root, root / "tests", root / "runtime", root / "private-marker",
                                      True, True, directory, digests["repository-custody-tests"],
                                      digests["endpoint-custody-tests"], False, False, True, digests[PHASE_NAME], False)

    def test_private_environment_scrubs_phase_and_ack_controls_and_preserves_home(self) -> None:
        root = self.temporary_root()
        poison = {PHASE_FLAG: "1", PHASE_PREFIX + "WORKER": "1", PHASE_PREFIX + "CUT": "unexpected",
                  PHASE_PREFIX + "UNRECOGNIZED": "do-not-forward",
                  ACK_PREFIX + "WORKER": "1", ACK_PREFIX + "INDEX": "15",
                  ACK_PREFIX + "UNRECOGNIZED": "do-not-forward"}
        with mock.patch.dict(os.environ, poison):
            environment = harness._private_env(root, root / "tests", fixture=True)
        self.assertNotIn(PHASE_FLAG, environment)
        self.assertFalse(any(key.startswith(PHASE_PREFIX) for key in environment))
        self.assertFalse(any(key.startswith(ACK_PREFIX) for key in environment))
        self.assertEqual(environment.get("HOME"), os.environ.get("HOME"))
        self.assertEqual(environment["WOBBEGONG_NATIVE_CUSTODY_FIXTURE"], "1")

    @contextmanager
    def child_context(self, enabled: bool = True):
        root = self.temporary_root()
        runtime, test_root = root / "runtime", root / "tests"
        runtime.mkdir(mode=0o700)
        test_root.mkdir(mode=0o700)
        daemon = mock.Mock()
        daemon.poll.return_value = None
        daemon.wait.return_value = 0
        children = [mock.Mock() for _ in range(3 if enabled else 2)]
        for child in children:
            child.wait.return_value = 0
        output = io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(harness, "_validate_child_paths", return_value=True))
            stack.enter_context(mock.patch.object(harness, "_which", side_effect=lambda name: name))
            ready = stack.enter_context(mock.patch.object(harness, "_wait_for_secret_service", return_value=True))
            popen = stack.enter_context(mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, *children]))
            stack.enter_context(mock.patch.dict(os.environ, {
                PHASE_FLAG: "inherited-do-not-forward", PHASE_PREFIX + "CUT": "unexpected",
                PHASE_PREFIX + "WORKER": "1", PHASE_PREFIX + "OTHER": "do-not-forward",
                ACK_PREFIX + "WORKER": "1", ACK_PREFIX + "INDEX": "15",
                ACK_PREFIX + "OTHER": "do-not-forward",
            }))
            stack.enter_context(redirect_stdout(output))
            yield SimpleNamespace(root=root, runtime=runtime, test_root=test_root,
                                  marker=test_root / COMPLETE_NAME, daemon=daemon, children=children,
                                  popen=popen, ready=ready, output=output,
                                  invoke=lambda: harness._child(root, test_root, runtime, root / "private-marker",
                                                                True, fixture=True, endpoint_crashes=enabled))

    @staticmethod
    def finish_with_marker(case, payload=COMPLETE_BYTES):
        def finish(**_kwargs):
            case.marker.write_bytes(payload)
            case.marker.chmod(0o600)
            return 0
        case.children[-1].wait.side_effect = finish

    def test_only_optional_third_stage_gets_opt_in_and_fixed_cwd_and_group(self) -> None:
        for enabled in (False, True):
            with self.subTest(enabled=enabled), self.child_context(enabled) as case:
                if enabled:
                    self.finish_with_marker(case)
                self.assertEqual(case.invoke(), 0)
                calls = case.popen.call_args_list[1:]
                self.assertEqual([call.args[0] for call in calls], harness._cargo_commands(True, enabled))
                self.assertEqual(len(calls), 3 if enabled else 2)
                for index, call in enumerate(calls, 1):
                    environment = call.kwargs["env"]
                    self.assertFalse(any(key.startswith(PHASE_PREFIX) for key in environment))
                    self.assertFalse(any(key.startswith(ACK_PREFIX) for key in environment))
                    if enabled and index == 3:
                        self.assertEqual(environment[PHASE_FLAG], "1")
                    else:
                        self.assertNotIn(PHASE_FLAG, environment)
                    self.assertEqual(call.kwargs["cwd"], ROOT)
                    self.assertFalse(call.kwargs.get("start_new_session", False))
                    self.assertNotIn("process_group", call.kwargs)
                    case.children[index - 1].wait.assert_called_once_with(timeout=harness.TIMEOUT)
                self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), len(calls))
                self.assertEqual("NATIVE_CUSTODY_ENDPOINT_PHASES_OK" in case.output.getvalue(), enabled)
                case.daemon.terminate.assert_called_once_with()
                case.daemon.wait.assert_called_once_with(timeout=5)

    def test_zero_exit_without_completion_marker_does_not_prove_execution(self) -> None:
        with self.child_context() as case:
            self.assertEqual(case.invoke(), 1)
            self.assertEqual(len(case.popen.call_args_list), 4)
            case.children[2].wait.assert_called_once_with(timeout=harness.TIMEOUT)
            self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), 2)
            self.assertIn("NATIVE_CUSTODY_ENDPOINT_PHASE_EVIDENCE_INVALID", case.output.getvalue())
            self.assertNotIn("NATIVE_CUSTODY_ENDPOINT_PHASES_OK", case.output.getvalue())
            case.daemon.terminate.assert_called_once_with()

    def test_zero_exit_with_legacy_18_case_marker_cannot_prove_expanded_campaign(self) -> None:
        with self.child_context() as case:
            self.finish_with_marker(case, b"endpoint-phase-crashes-ok\n")
            self.assertEqual(case.invoke(), 1)
            self.assertEqual(len(case.popen.call_args_list), 4)
            case.children[2].wait.assert_called_once_with(timeout=harness.TIMEOUT)
            self.assertEqual(case.marker.read_bytes(), b"endpoint-phase-crashes-ok\n")
            self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), 2)
            self.assertIn("NATIVE_CUSTODY_ENDPOINT_PHASE_EVIDENCE_INVALID", case.output.getvalue())
            self.assertNotIn("NATIVE_CUSTODY_ENDPOINT_PHASES_OK", case.output.getvalue())
            case.daemon.terminate.assert_called_once_with()
            case.daemon.wait.assert_called_once_with(timeout=5)

    def test_zero_exit_with_invalid_completion_is_redacted_and_cleans_up(self) -> None:
        for failure in (None, OSError("synthetic-private-path-must-not-appear")):
            with self.subTest(failure=type(failure).__name__), self.child_context() as case:
                self.finish_with_marker(case, b"x" * len(COMPLETE_BYTES))
                with ExitStack() as stack:
                    if failure is not None:
                        stack.enter_context(mock.patch.object(harness, "_read_restart_request", side_effect=failure))
                    self.assertEqual(case.invoke(), 1)
                self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), 2)
                self.assertIn("NATIVE_CUSTODY_ENDPOINT_PHASE_EVIDENCE_INVALID", case.output.getvalue())
                self.assertNotIn("synthetic-private-path", case.output.getvalue())
                self.assertNotIn("NATIVE_CUSTODY_ENDPOINT_PHASES_OK", case.output.getvalue())
                case.daemon.terminate.assert_called_once_with()
                case.children[-1].wait.assert_called_once_with(timeout=harness.TIMEOUT)

    def test_stale_regular_directory_and_dangling_marker_refuse_before_daemon(self) -> None:
        for shape in ("file", "directory", "dangling"):
            with self.subTest(shape=shape), self.child_context() as case:
                if shape == "file":
                    case.marker.write_bytes(COMPLETE_BYTES)
                    case.marker.chmod(0o600)
                elif shape == "directory":
                    case.marker.mkdir()
                else:
                    case.marker.symlink_to(case.test_root / "absent")
                self.assertEqual(case.invoke(), 1)
                case.popen.assert_not_called()
                case.ready.assert_not_called()
                self.assertFalse((case.runtime / "keyring-control").exists())
                self.assertNotIn("_OK", case.output.getvalue())

    def test_stage_failure_and_timeout_never_reach_phase_evidence(self) -> None:
        for stage in (0, 1, 2):
            for timeout in (False, True):
                with self.subTest(stage=stage, timeout=timeout), self.child_context() as case, \
                     mock.patch.object(harness, "_read_restart_request") as read_marker:
                    if timeout:
                        case.children[stage].wait.side_effect = subprocess.TimeoutExpired("owned-test", harness.TIMEOUT)
                    else:
                        case.children[stage].wait.return_value = 7
                    self.assertEqual(case.invoke(), 1)
                    self.assertEqual(len(case.popen.call_args_list), stage + 2)
                    self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), stage)
                    self.assertNotIn("NATIVE_CUSTODY_ENDPOINT_PHASES_OK", case.output.getvalue())
                    read_marker.assert_not_called()
                    case.daemon.terminate.assert_called_once_with()
                    case.daemon.wait.assert_called_once_with(timeout=5)

    def test_phase_spawn_error_propagates_without_success_or_marker_read(self) -> None:
        with self.child_context() as case, mock.patch.object(harness, "_read_restart_request") as read_marker:
            case.popen.side_effect = [case.daemon, *case.children[:2], OSError("fixed synthetic spawn error")]
            self.assertEqual(case.invoke(), 1)
            self.assertIn("NATIVE_CUSTODY_STAGE_3_FAILED", case.output.getvalue())
            self.assertEqual(case.output.getvalue().count("FIXTURE_CUSTODY_STAGE_OK"), 2)
            read_marker.assert_not_called()
            case.daemon.terminate.assert_called_once_with()

    def test_phase_completion_reader_rejects_wrong_payload_permissions_and_links(self) -> None:
        for fault in ("payload", "trailing", "mode", "symlink", "hardlink"):
            with self.subTest(fault=fault):
                root = self.temporary_root()
                marker = root / COMPLETE_NAME
                marker.write_bytes(COMPLETE_BYTES)
                marker.chmod(0o600)
                if fault == "payload":
                    marker.write_bytes(b"x" * len(COMPLETE_BYTES))
                elif fault == "trailing":
                    marker.write_bytes(COMPLETE_BYTES + b"x")
                elif fault == "mode":
                    marker.chmod(0o644)
                elif fault == "symlink":
                    other = root / "other"
                    marker.rename(other)
                    marker.symlink_to(other)
                else:
                    (root / "other").hardlink_to(marker)
                with self.assertRaises(ValueError):
                    harness._read_restart_request(marker, COMPLETE_BYTES)

    def test_endpoint_phase_references_are_syntactically_test_and_linux_guarded(self) -> None:
        # A source regression guard, not a substitute for compiling normal builds.
        source = (ROOT / "crates/secure-endpoint/src/integration_evidence/native_custody.rs").read_text()
        guard = r'#\[cfg\(\s*all\(\s*test\s*,\s*target_os\s*=\s*"linux"\s*,?\s*\)\s*\)\]'
        item = (r'\s*(?:#\[path\s*=\s*"native_custody/crash_tests\.rs"\]\s*)?'
                r'(?:pub\(super\)\s+mod\s+crash_tests\s*;|crash_tests::[^;]+;|\{[^{}]*\})')
        self.assertRegex(source, guard + r'\s*#\[path\s*=\s*"native_custody/crash_tests\.rs"\]\s*pub\(super\)\s+mod crash_tests;')
        self.assertIn("crash_tests::checkpoint(", source)
        remainder = re.sub(guard + item, "", source)
        self.assertNotRegex(remainder, r"\bcrash_tests\b", "unguarded endpoint crash reference")

    def test_first_device_role_checkpoints_require_test_linux_and_native_feature(self) -> None:
        # These source assertions supplement, rather than replace, normal-build checks.
        source = (ROOT / "crates/secure-endpoint/src/integration_evidence/first_device.rs").read_text()
        guard = (r'#\[cfg\(\s*all\(\s*test\s*,\s*target_os\s*=\s*"linux"\s*,\s*'
                 r'feature\s*=\s*"native-linux-integration-evidence"\s*,?\s*\)\s*\)\]')
        checkpoint = (r'\s*native_custody::crash_tests::checkpoint\(\s*'
                      r'native_custody::crash_tests::Cut::[A-Za-z][A-Za-z0-9_]*\s*,?\s*\)\s*;')
        guarded = re.findall(guard + checkpoint, source)
        self.assertEqual(len(guarded), 10, "all ten role checkpoints need the exact exclusion guard")
        remainder = re.sub(guard + checkpoint, "", source)
        self.assertNotRegex(remainder, r"\bcrash_tests\b", "unguarded first-device crash reference")


if __name__ == "__main__":
    unittest.main()
