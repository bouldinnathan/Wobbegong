"""Process/mount-free regressions for the fixed private keyring-volume stage."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import native_keyring_filesystem_fixture as fixture
from scripts import run_native_custody_tests as harness


COMPLETE_NAME = "keyring-filesystem-complete.ready"
COMPLETE_BYTES = b"native-keyring-exhaustion-v2:4\n"
TEST = "keyring_filesystem::native_keyring_enospc_refuses_and_recovers_after_restart"
FLAG = "WOBBEGONG_RUN_NATIVE_KEYRING_TEST"
VOLUME_FLAG = "WOBBEGONG_NATIVE_KEYRING_ROOT"
OBSERVATION_NAME = "keyring-create-observation.ready"
INODE_OBSERVATION_NAME = "keyring-create-inode-observation.ready"
OBSERVATION_LABELS = ("ACKNOWLEDGED", "OTHER", *(f"WB-LNX-{index:03}" for index in range(1, 26)))


class NoProcessTests(unittest.TestCase):
    def setUp(self):
        for name in ("Popen", "run"):
            patcher = mock.patch.object(
                subprocess, name,
                side_effect=AssertionError("keyring boundary tests must not start processes"),
            )
            patcher.start()
            self.addCleanup(patcher.stop)


class KeyringStageTests(NoProcessTests):
    @contextmanager
    def stage(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            for name in ("filesystem", "tests", "runtime", "data", "config", "cache", "state"):
                (root / name).mkdir(mode=0o700)
            case = SimpleNamespace(
                root=root, volume=root / "filesystem", test_root=root / "tests",
                runtime=root / "runtime", marker=root / "tests" / COMPLETE_NAME,
                events=[], output=io.StringIO(),
                service=mock.Mock(pid=11), child=mock.Mock(pid=22),
                manager=mock.Mock(spec=fixture._KeyringReplacement),
                marker_reader=mock.Mock(wraps=harness._read_restart_request),
            )
            case.environment = {
                "PATH": "private", "DBUS_SESSION_BUS_ADDRESS": f"unix:path={root / 'bus'}",
                **{f"XDG_{name.upper()}_HOME": str(root / name)
                   for name in ("data", "config", "cache", "state")},
                "XDG_RUNTIME_DIR": str(case.runtime),
            }
            case.service.poll.return_value = None
            case.service.wait.return_value = 0
            case.child.poll.return_value = 0
            case.child.kill.side_effect = lambda: case.events.append("test-kill")
            case.child.wait.side_effect = lambda **_kwargs: case.events.append("test-reap") or 0
            case.manager.close.side_effect = lambda: case.events.append("service-close")
            self.complete(case)

            def mount_command(command, **_kwargs):
                case.events.append(command[0])
                return SimpleNamespace(returncode=0)

            def spawn(command, **_kwargs):
                if command[0] == "daemon":
                    case.events.append("daemon-start")
                    return case.service
                self.assertEqual(command, ["fixed-endpoint", "--exact", TEST])
                case.events.append("test-start")
                return case.child

            def validate(*_args):
                case.events.append("validate-volume")
                return {"id": "42"}

            case.namespace = stack.enter_context(mock.patch.object(fixture.volume_fixture, "_validate_namespace"))
            case.private = stack.enter_context(mock.patch.object(fixture.volume_fixture, "_private_directory", return_value=True))
            case.volume_record = stack.enter_context(mock.patch.object(fixture.volume_fixture, "_volume_record", return_value=None))
            case.validate = stack.enter_context(mock.patch.object(fixture.volume_fixture, "_validate_volume", side_effect=validate))
            case.identity = stack.enter_context(mock.patch.object(harness, "_service_identity", return_value=None))
            case.ready = stack.enter_context(mock.patch.object(harness, "_wait_for_secret_service", return_value=True))
            case.manager_factory = stack.enter_context(mock.patch.object(fixture, "_KeyringReplacement", return_value=case.manager))
            case.run = stack.enter_context(mock.patch.object(subprocess, "run", side_effect=mount_command))
            case.popen = stack.enter_context(mock.patch.object(subprocess, "Popen", side_effect=spawn))
            stack.enter_context(mock.patch.dict(os.environ, case.environment, clear=True))
            stack.enter_context(redirect_stdout(case.output))
            case.invoke = lambda: fixture.run_stage(
                case.root, case.test_root, case.runtime, ["fixed-endpoint"],
                case.marker_reader, (11, 12), "daemon", "gdbus",
            )
            yield case

    def complete(self, case, payload=COMPLETE_BYTES, *, shape="regular", code=0):
        def completed(child, *, timeout_seconds):
            self.assertIs(child, case.child)
            self.assertEqual(timeout_seconds, 300)
            self.assertFalse(os.path.lexists(case.marker), "marker must follow freshness admission")
            case.events.append("test-completed")
            case.child.poll.return_value = code
            if shape == "directory":
                case.marker.mkdir(mode=0o700)
            elif payload is not None:
                case.marker.write_bytes(payload)
                case.marker.chmod(0o644 if shape == "mode" else 0o600)
                if shape == "symlink":
                    target = case.test_root / "actual-completion"
                    case.marker.rename(target)
                    case.marker.symlink_to(target)
                elif shape == "hardlink":
                    (case.test_root / "linked-completion").hardlink_to(case.marker)
            return code
        case.manager.wait.side_effect = completed

    def assert_failed(self, case, *, progress="UNOBSERVED", observation="UNOBSERVED"):
        self.assertEqual(case.invoke(), 1)
        self.assertEqual(case.output.getvalue(),
                         f"NATIVE_CUSTODY_KEYRING_CREATE_{observation}\n"
                         f"NATIVE_CUSTODY_KEYRING_PROGRESS_{progress}\n"
                         "NATIVE_CUSTODY_KEYRING_FAILED\n")

    def assert_failure_marker_reads(self, case, *, completion=False):
        expected = [mock.call(case.marker, COMPLETE_BYTES)] if completion else []
        expected.extend(mock.call(case.test_root / f"keyring-progress-{index}.ready",
                                  b"keyring-progress\n") for index in range(12))
        self.assertEqual(case.marker_reader.call_args_list, expected)

    def test_success_uses_fixed_test_daemon_only_storage_and_ordered_cleanup(self):
        self.assertEqual(fixture.MARKER, COMPLETE_BYTES)
        self.assertEqual(fixture.TEST, TEST)
        with self.stage() as case:
            self.assertEqual(case.invoke(), 0)
            self.assertEqual(case.output.getvalue(), "NATIVE_CUSTODY_KEYRING_OK\n")
            case.namespace.assert_called_once_with((11, 12))
            self.assertEqual(case.popen.call_count, 2)
            daemon_call, test_call = case.popen.call_args_list
            daemon_environment = {**case.environment, "XDG_DATA_HOME": str(case.volume)}
            self.assertEqual(daemon_call.args[0], [
                "daemon", "--foreground", "--unlock", "--components=secrets",
                f"--control-directory={case.runtime / 'keyring-control'}",
            ])
            self.assertEqual(daemon_call.kwargs["env"], daemon_environment)
            case.manager_factory.assert_called_once_with(
                case.service, "daemon", "gdbus", case.root, case.test_root,
                case.runtime, daemon_env=daemon_environment,
            )
            self.assertEqual(test_call.args[0], ["fixed-endpoint", "--exact", TEST])
            self.assertEqual(test_call.kwargs["env"], {
                **case.environment, FLAG: "1", VOLUME_FLAG: str(case.volume),
            })
            self.assertEqual(test_call.kwargs["cwd"], Path(fixture.__file__).resolve().parent.parent)
            for call in case.popen.call_args_list:
                self.assertFalse(call.kwargs.get("start_new_session", False))
                self.assertNotIn("process_group", call.kwargs)
            case.manager._owned_identity.assert_called_once_with()
            case.manager.wait.assert_called_once_with(case.child, timeout_seconds=300)
            case.marker_reader.assert_called_once_with(case.marker, COMPLETE_BYTES)
            case.child.kill.assert_not_called()
            case.manager.close.assert_called_once_with()

            self.assertEqual(case.run.call_args_list[0].args[0], [
                "mount", "--no-mtab", "--no-canonicalize", "-t", "tmpfs", "-o",
                "size=8388608,nr_inodes=4096,mode=0700,nosuid,nodev,noexec",
                "wobbegong-custody-test", str(case.volume),
            ])
            self.assertEqual(case.run.call_args_list[1].args[0],
                             ["umount", "--no-mtab", "--", str(case.volume)])
            self.assertEqual(case.events, ["mount", "validate-volume", "daemon-start",
                                          "test-start", "test-completed", "service-close",
                                          "validate-volume", "umount"])

    def test_overlong_control_path_refuses_before_mount_or_daemon(self):
        with self.stage() as case, mock.patch.object(harness, "_control_socket_path_fits", return_value=False):
            self.assert_failed(case)
            case.run.assert_not_called()
            case.popen.assert_not_called()
            case.manager_factory.assert_not_called()
            self.assertFalse((case.runtime / "keyring-control").exists())

    def test_admission_refuses_before_mount_or_process(self):
        faults = ("namespace", "test-root", "runtime", "private-volume", "nonempty",
                  "mounted", "complete", "linked-complete", "service")
        for fault in faults:
            with self.subTest(fault=fault), self.stage() as case:
                if fault == "namespace":
                    case.namespace.side_effect = ValueError("namespace")
                elif fault == "test-root":
                    case.test_root = case.root / "other-tests"
                elif fault == "runtime":
                    case.runtime = case.root / "other-runtime"
                elif fault == "private-volume":
                    case.private.return_value = False
                elif fault == "nonempty":
                    (case.volume / "existing").write_bytes(b"synthetic")
                elif fault == "mounted":
                    case.volume_record.return_value = {"id": "old"}
                elif fault == "complete":
                    case.marker.write_bytes(COMPLETE_BYTES)
                elif fault == "linked-complete":
                    case.marker.symlink_to(case.root / "missing")
                else:
                    case.identity.return_value = (":1.99", 99)
                self.assert_failed(case)
                case.run.assert_not_called()
                case.popen.assert_not_called()
                case.manager_factory.assert_not_called()
                self.assert_failure_marker_reads(case)

    def test_every_stale_restart_marker_refuses_before_mount(self):
        for index in range(4):
            for suffix in ("request", "ready", "pending"):
                with self.subTest(index=index, suffix=suffix), self.stage() as case:
                    (case.test_root / f"service-restart-{index}.{suffix}").symlink_to(case.root / "missing")
                    self.assert_failed(case)
                    case.run.assert_not_called()
                    case.popen.assert_not_called()

    def test_mount_failure_or_unvalidated_mount_never_starts_service(self):
        for fault in ("mount", "validation"):
            with self.subTest(fault=fault), self.stage() as case:
                if fault == "mount":
                    case.run.side_effect = None
                    case.run.return_value = SimpleNamespace(returncode=1)
                else:
                    case.validate.side_effect = ValueError("volume")
                self.assert_failed(case)
                case.run.assert_called_once()
                case.popen.assert_not_called()
                self.assert_failure_marker_reads(case)

    def test_service_setup_and_test_spawn_failures_clean_owned_service(self):
        for fault in ("manager", "stdin", "readiness", "owner", "test-spawn"):
            with self.subTest(fault=fault), self.stage() as case:
                if fault == "manager":
                    case.manager_factory.side_effect = OSError("manager")
                elif fault == "stdin":
                    case.service.stdin.write.side_effect = OSError("stdin")
                elif fault == "readiness":
                    case.ready.return_value = False
                elif fault == "owner":
                    case.manager._owned_identity.side_effect = ValueError("owner")
                else:
                    case.popen.side_effect = [case.service, OSError("test spawn")]
                self.assert_failed(case)
                case.manager.wait.assert_not_called()
                self.assert_failure_marker_reads(case)
                if fault == "manager":
                    case.service.kill.assert_called_once_with()
                    case.service.wait.assert_called_once_with(timeout=5)
                else:
                    case.manager.close.assert_called_once_with()
                    self.assertLess(case.events.index("service-close"), case.events.index("umount"))
                self.assertEqual(case.run.call_count, 2)

    def test_zero_exit_requires_exact_regular_four_case_completion(self):
        cases = (
            (None, "regular"), (b"", "regular"),
            (b"native-keyring-exhaustion-v1:2\n", "regular"),
            (b"native-keyring-exhaustion-v1:4\n", "regular"),
            (b"native-keyring-exhaustion-v2:2\n", "regular"),
            (b"native-keyring-exhaustion-v2:3\n", "regular"),
            (b"native-keyring-exhaustion-v2:5\n", "regular"),
            (b"native-keyring-exhaustion-v3:4\n", "regular"),
            (COMPLETE_BYTES[:-1], "regular"), (COMPLETE_BYTES + b"x", "regular"),
            (COMPLETE_BYTES, "directory"), (COMPLETE_BYTES, "mode"),
            (COMPLETE_BYTES, "symlink"), (COMPLETE_BYTES, "hardlink"),
        )
        for payload, shape in cases:
            with self.subTest(payload=payload, shape=shape), self.stage() as case:
                self.complete(case, payload, shape=shape)
                self.assert_failed(case)
                case.manager.wait.assert_called_once_with(case.child, timeout_seconds=300)
                self.assert_failure_marker_reads(case, completion=True)
                case.manager.close.assert_called_once_with()
                self.assertEqual(case.run.call_count, 2)

    def test_valid_completion_cannot_override_nonzero_or_signalled_child(self):
        for code in (1, -9):
            with self.subTest(code=code), self.stage() as case:
                self.complete(case, code=code)
                self.assert_failed(case)
                self.assert_failure_marker_reads(case)
                self.assertTrue(harness._read_restart_request(case.marker, COMPLETE_BYTES))
                case.manager.close.assert_called_once_with()

    def test_progress_is_fixed_diagnostic_only_and_cannot_replace_completion(self):
        for shape, progress in (("all", "11"), ("unknown", "UNOBSERVED"),
                                ("malformed", "INVALID")):
            with self.subTest(shape=shape), self.stage() as case:
                self.complete(case, payload=None)
                indices = range(12) if shape == "all" else (12 if shape == "unknown" else 3,)
                for index in indices:
                    path = case.test_root / f"keyring-progress-{index}.ready"
                    path.write_bytes(b"untrusted diagnostic\n" if shape == "malformed"
                                     else b"keyring-progress\n")
                    path.chmod(0o600)
                self.assert_failed(case, progress=progress)
                expected = [mock.call(case.marker, COMPLETE_BYTES)]
                expected.extend(mock.call(case.test_root / f"keyring-progress-{index}.ready",
                                          b"keyring-progress\n")
                                for index in range(4 if shape == "malformed" else 12))
                self.assertEqual(case.marker_reader.call_args_list, expected)
                case.manager.wait.assert_called_once_with(case.child, timeout_seconds=300)
                self.assertNotIn("untrusted diagnostic", case.output.getvalue())

    def test_creation_observations_are_fixed_diagnostics_not_completion(self):
        for label_index, label in enumerate(OBSERVATION_LABELS):
            with self.subTest(label=label), self.stage() as case:
                self.complete(case, payload=None)
                path = case.test_root / OBSERVATION_NAME
                path.write_bytes((label + "\n").encode("ascii"))
                path.chmod(0o600)
                self.assert_failed(case, observation=label)
                expected = [mock.call(case.marker, COMPLETE_BYTES)]
                expected.extend(mock.call(path, (candidate + "\n").encode("ascii"))
                                for candidate in OBSERVATION_LABELS[:label_index + 1])
                expected.extend(mock.call(case.test_root / f"keyring-progress-{index}.ready",
                                          b"keyring-progress\n") for index in range(12))
                self.assertEqual(case.marker_reader.call_args_list, expected)
                self.assertFalse(case.marker.exists())

    def test_unknown_or_malformed_creation_observations_are_not_echoed(self):
        cases = (
            (b"UNKNOWN\n", "regular"), (b"WB-LNX-000\n", "regular"),
            (b"WB-LNX-026\n", "regular"), (b"WB-LNX-1\n", "regular"),
            (b"WB-LNX-025", "regular"), (b"WB-LNX-025\r\n", "regular"),
            (b"prefix-WB-LNX-025\n", "regular"), (b"WB-LNX-025\nsuffix", "regular"),
            (b"ACKNOWLEDGED", "regular"), (b"OTHER\nNATIVE_CUSTODY_KEYRING_OK\n", "regular"),
            (b"synthetic-content\n" * 100, "regular"), (b"\xff\x00\n", "regular"),
            (b"", "regular"), (b"OTHER\n", "symlink"), (b"OTHER\n", "hardlink"),
            (b"OTHER\n", "mode"), (b"OTHER\n", "directory"),
        )
        for payload, shape in cases:
            with self.subTest(payload=payload[:40], shape=shape), self.stage() as case:
                self.complete(case, payload=None)
                path = case.test_root / OBSERVATION_NAME
                if shape == "directory":
                    path.mkdir(mode=0o700)
                else:
                    path.write_bytes(payload)
                    path.chmod(0o644 if shape == "mode" else 0o600)
                    if shape == "symlink":
                        target = case.test_root / "observation-target"
                        path.rename(target)
                        path.symlink_to(target)
                    elif shape == "hardlink":
                        (case.test_root / "observation-link").hardlink_to(path)
                self.assert_failed(case, observation="INVALID")
                expected = [mock.call(case.marker, COMPLETE_BYTES)]
                # A directory produces OSError at the actual reader; unlike
                # a mismatching regular value, it aborts label probing early.
                labels = OBSERVATION_LABELS[:1] if shape == "directory" else OBSERVATION_LABELS
                expected.extend(mock.call(path, (label + "\n").encode("ascii"))
                                for label in labels)
                expected.extend(mock.call(case.test_root / f"keyring-progress-{index}.ready",
                                          b"keyring-progress\n") for index in range(12))
                self.assertEqual(case.marker_reader.call_args_list, expected)
                self.assertNotIn("synthetic-content", case.output.getvalue())
                self.assertNotIn("NATIVE_CUSTODY_KEYRING_OK", case.output.getvalue())

    def test_inode_observation_takes_precedence_without_falling_back_on_invalid_input(self):
        for payload, shape, observation in ((b"OTHER\n", "regular", "OTHER"),
                                            (b"WB-LNX-024\n", "regular", "WB-LNX-024"),
                                            (b"WB-LNX-025\n", "regular", "WB-LNX-025"),
                                            (b"WB-LNX-026\n", "regular", "INVALID"),
                                            (b"untrusted inode value\n", "regular", "INVALID"),
                                            (b"OTHER\n", "symlink", "INVALID"),
                                            (None, "dangling", "INVALID")):
            with self.subTest(shape=shape, observation=observation), self.stage() as case:
                self.complete(case, payload=None)
                old = case.test_root / OBSERVATION_NAME
                old.write_bytes(b"ACKNOWLEDGED\n")
                old.chmod(0o600)
                path = case.test_root / INODE_OBSERVATION_NAME
                if shape == "dangling":
                    path.symlink_to(case.test_root / "missing-observation")
                else:
                    path.write_bytes(payload)
                    path.chmod(0o600)
                    if shape == "symlink":
                        target = case.test_root / "inode-observation-target"
                        path.rename(target)
                        path.symlink_to(target)
                self.assert_failed(case, observation=observation)
                count = (len(OBSERVATION_LABELS) if observation == "INVALID"
                         else OBSERVATION_LABELS.index(observation) + 1)
                expected = [mock.call(case.marker, COMPLETE_BYTES)]
                expected.extend(mock.call(path, (label + "\n").encode("ascii"))
                                for label in OBSERVATION_LABELS[:count])
                expected.extend(mock.call(case.test_root / f"keyring-progress-{index}.ready",
                                          b"keyring-progress\n") for index in range(12))
                self.assertEqual(case.marker_reader.call_args_list, expected)
                self.assertNotIn("untrusted inode value", case.output.getvalue())
                self.assertTrue(harness._read_restart_request(old, b"ACKNOWLEDGED\n"))

    def test_wait_failure_kills_and_reaps_test_before_service_and_unmount(self):
        for error in (subprocess.TimeoutExpired("fixed test", 300), ValueError("restart evidence")):
            with self.subTest(error=type(error).__name__), self.stage() as case:
                case.manager.wait.side_effect = error
                case.child.poll.return_value = None
                self.assert_failed(case)
                case.child.kill.assert_called_once_with()
                case.child.wait.assert_called_once_with(timeout=5)
                self.assertLess(case.events.index("test-kill"), case.events.index("test-reap"))
                self.assertLess(case.events.index("test-reap"), case.events.index("service-close"))
                self.assertLess(case.events.index("service-close"), case.events.index("umount"))
                self.assert_failure_marker_reads(case)

    def test_uncertain_test_or_service_cleanup_prevents_unmount_and_success(self):
        for fault in ("test-reap", "service-close"):
            with self.subTest(fault=fault), self.stage() as case:
                if fault == "test-reap":
                    case.manager.wait.side_effect = subprocess.TimeoutExpired("test", 300)
                    case.child.poll.return_value = None
                    case.child.wait.side_effect = subprocess.TimeoutExpired("reap", 5)
                else:
                    case.manager.close.side_effect = subprocess.TimeoutExpired("service", 5)
                self.assert_failed(case)
                case.run.assert_called_once()
                if fault == "test-reap":
                    case.child.kill.assert_called_once_with()
                    case.manager.close.assert_not_called()

    def test_changed_mount_failed_unmount_and_retained_mount_refuse_success(self):
        for fault in ("changed", "unmount", "retained"):
            with self.subTest(fault=fault), self.stage() as case:
                if fault == "changed":
                    case.validate.side_effect = [{"id": "42"}, {"id": "43"}]
                elif fault == "unmount":
                    case.run.side_effect = [SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)]
                else:
                    case.volume_record.side_effect = [None, {"id": "42"}]
                self.assert_failed(case)
                case.manager.close.assert_called_once_with()
                self.assertEqual(case.run.call_count, 1 if fault == "changed" else 2)


class ReplacementEnvironmentTests(NoProcessTests):
    def assert_replacement_starts(self, replacement_type, count):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            test_root, runtime = root / "tests", root / "runtime"
            test_root.mkdir(mode=0o700)
            runtime.mkdir(mode=0o700)
            processes = [mock.Mock(pid=11 + index * 10) for index in range(count + 1)]
            for index, process in enumerate(processes):
                process.poll.return_value = None
                process.stdin = io.BytesIO()
                process.wait.return_value = -9 if index % 2 else 0
            expected = {"XDG_DATA_HOME": str(root / "filesystem"),
                        "XDG_RUNTIME_DIR": str(runtime), "PATH": "private"}
            supplied = expected.copy()
            manager = replacement_type(processes[0], "daemon", "gdbus", root,
                                       test_root, runtime, daemon_env=supplied)
            supplied["XDG_DATA_HOME"] = "changed-after-construction"
            identities = [identity for index in range(count)
                          for identity in ((f":1.{processes[index].pid}", processes[index].pid),
                                           None, (f":1.{processes[index + 1].pid}", processes[index + 1].pid))]
            test = mock.Mock()
            test.poll.return_value = 0
            with mock.patch.object(harness, "_service_identity", side_effect=identities), \
                 mock.patch.object(subprocess, "Popen", side_effect=processes[1:]) as popen, \
                 mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(root / "data")}, clear=True):
                for index in range(count):
                    request = test_root / f"service-restart-{index}.request"
                    request.write_bytes(manager.REQUESTS[index])
                    request.chmod(0o600)
                    manager.poll()
                    self.assertTrue(harness._read_restart_request(
                        test_root / f"service-restart-{index}.ready", manager.ACKS[index]))
                    if index < count - 1:
                        with self.assertRaises(ValueError):
                            manager.wait(test, timeout_seconds=300)
            self.assertEqual(manager.completed, count)
            self.assertEqual(manager.wait(test, timeout_seconds=300), 0)
            for index in range(2, count):
                for suffix in ("request", "ready"):
                    path = test_root / f"service-restart-{index}.{suffix}"
                    original = path.read_bytes()
                    path.write_bytes(b"invalid-later-restart\n")
                    with self.assertRaises(ValueError):
                        manager.wait(test, timeout_seconds=300)
                    path.write_bytes(original)
                    self.assertEqual(manager.wait(test, timeout_seconds=300), 0)
            self.assertIs(manager.process, processes[count])
            self.assertEqual(popen.call_count, count)
            for index, call in enumerate(popen.call_args_list):
                self.assertEqual(call.kwargs["env"], expected)
                self.assertIsNot(call.kwargs["env"], supplied)
                self.assertIsNot(call.kwargs["env"], manager.daemon_env)
                self.assertEqual(call.args[0][-1],
                                 f"--control-directory={runtime / f'kr-{index}'}")
                self.assertFalse(call.kwargs.get("start_new_session", False))
                self.assertNotIn("process_group", call.kwargs)
                if index % 2:
                    processes[index].kill.assert_called_once_with()
                    processes[index].terminate.assert_not_called()
                else:
                    processes[index].terminate.assert_called_once_with()
                    processes[index].kill.assert_not_called()
                processes[index].wait.assert_called_once_with(timeout=5)
            manager.close()
            processes[count].terminate.assert_called_once_with()
            processes[count].wait.assert_called_once_with(timeout=5)

    def test_legacy_two_replacements_keep_daemon_only_environment_override(self):
        self.assertEqual(harness._ServiceReplacement.REQUESTS, (b"replace-term\n", b"replace-kill\n"))
        self.assertEqual(harness._ServiceReplacement.ACKS, (b"replaced-term\n", b"replaced-kill\n"))
        self.assert_replacement_starts(harness._ServiceReplacement, 2)

    def test_four_replacements_preserve_environment_and_require_all_four_receipts(self):
        self.assertTrue(issubclass(fixture._KeyringReplacement, harness._ServiceReplacement))
        self.assertEqual(fixture._KeyringReplacement.REQUESTS,
                         (b"replace-term\n", b"replace-kill\n", b"replace-term\n", b"replace-kill\n"))
        self.assertEqual(fixture._KeyringReplacement.ACKS,
                         (b"replaced-term\n", b"replaced-kill\n", b"replaced-term\n", b"replaced-kill\n"))
        self.assert_replacement_starts(fixture._KeyringReplacement, 4)

    def test_later_restart_wrong_signal_exit_refuses_before_replacement_spawn(self):
        for index, exit_code in ((2, -9), (2, 1), (3, 0), (3, -15)):
            with self.subTest(index=index, exit_code=exit_code), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                test_root, runtime = root / "tests", root / "runtime"
                test_root.mkdir(mode=0o700)
                runtime.mkdir(mode=0o700)
                process = mock.Mock(pid=31)
                process.poll.return_value = None
                process.wait.return_value = exit_code
                manager = fixture._KeyringReplacement(process, "daemon", "gdbus", root,
                                                      test_root, runtime, daemon_env={})
                manager.completed = index
                request = test_root / f"service-restart-{index}.request"
                request.write_bytes(manager.REQUESTS[index])
                request.chmod(0o600)
                with mock.patch.object(harness, "_service_identity", side_effect=[(":1.31", 31), None]) as identity, \
                     mock.patch.object(subprocess, "Popen") as popen:
                    with self.assertRaises(ValueError):
                        manager.poll()
                identity.assert_called_once_with("gdbus")
                popen.assert_not_called()
                process.wait.assert_called_once_with(timeout=5)
                self.assertEqual(manager.completed, index)
                self.assertFalse((test_root / f"service-restart-{index}.ready").exists())

    def test_future_inode_restart_requests_refuse_before_any_process_action(self):
        for index, future in ((0, 2), (0, 3), (1, 3), (2, 3)):
            with self.subTest(index=index, future=future), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                test_root, runtime = root / "tests", root / "runtime"
                test_root.mkdir(mode=0o700)
                runtime.mkdir(mode=0o700)
                process = mock.Mock(pid=31)
                manager = fixture._KeyringReplacement(process, "daemon", "gdbus", root,
                                                      test_root, runtime, daemon_env={})
                manager.completed = index
                for requested in (index, future):
                    path = test_root / f"service-restart-{requested}.request"
                    path.write_bytes(manager.REQUESTS[requested])
                    path.chmod(0o600)
                with mock.patch.object(harness, "_service_identity") as identity:
                    with self.assertRaises(ValueError):
                        manager.poll()
                identity.assert_not_called()
                self.assertEqual(process.mock_calls, [])
                self.assertEqual(manager.completed, index)
                self.assertFalse((test_root / f"service-restart-{index}.ready").exists())


class KeyringCliTests(NoProcessTests):
    def test_internal_cli_preserves_legacy_arguments_and_adds_only_opt_in_keyword(self):
        root = Path("/private-keyring-fixture")
        test_root, runtime, marker = root / "tests", root / "runtime", root / "marker"
        for enabled in (False, True):
            with self.subTest(enabled=enabled), \
                 mock.patch.object(harness, "_child", return_value=7) as child, \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate:
                argv = ["--internal-child", "--root", str(root), "--test-root", str(test_root),
                        "--runtime", str(runtime), "--marker", str(marker), "--offline"]
                if enabled:
                    argv.append("--keyring-exhaustion")
                self.assertEqual(harness.main(argv), 7)
            child.assert_called_once_with(root, test_root, runtime, marker, True, False,
                                          None, None, None, False, False, False, None, False,
                                          **({"keyring_exhaustion": True} if enabled else {}))
            allocate.assert_not_called()

    def test_internal_child_runs_only_fixed_namespace_worker_and_reaps_timeout(self):
        for result in (0, 7, -9, "timeout", "spawn"):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                test_root, runtime, marker = root / "tests", root / "runtime", root / "marker"
                references = [mock.MagicMock(), mock.MagicMock()]
                for descriptor, handle in zip((41, 42), references):
                    handle.__enter__.return_value = handle
                    handle.fileno.return_value = descriptor
                worker = mock.Mock()
                worker.poll.return_value = None if result == "timeout" else result
                worker.wait.side_effect = ([subprocess.TimeoutExpired("namespace", 330), 0]
                                           if result == "timeout" else None)
                worker.wait.return_value = result

                def spawn(_command, **_kwargs):
                    for handle in references:
                        handle.__exit__.assert_not_called()
                    if result == "spawn":
                        raise OSError("fixed worker spawn")
                    return worker

                with mock.patch.object(harness, "_validate_child_paths", return_value=True), \
                     mock.patch.object(harness, "_test_commands", return_value=[["repository"], ["endpoint"]]) as commands, \
                     mock.patch.object(harness, "_which", side_effect=lambda name: name), \
                     mock.patch.object(harness, "open", side_effect=references, create=True) as namespace_open, \
                     mock.patch.object(subprocess, "Popen", side_effect=spawn) as popen, \
                     redirect_stdout(io.StringIO()) as output:
                    actual = harness._child(root, test_root, runtime, marker, True,
                                            prebuilt_dir=root / "artifacts",
                                            repository_digest="a" * 64,
                                            endpoint_digest="b" * 64,
                                            keyring_exhaustion=True)
                self.assertEqual(actual, 1 if result in ("timeout", "spawn") else result)
                self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_KEYRING_STAGE_FAILED\n"
                                 if result in ("timeout", "spawn") else "")
                commands.assert_called_once_with(True, root / "artifacts", "a" * 64,
                                                 "b" * 64, False, None)
                namespace_open.assert_has_calls([mock.call("/proc/self/ns/user", "rb"),
                                                  mock.call("/proc/self/ns/mnt", "rb")])
                for handle in references:
                    handle.__exit__.assert_called_once()
                popen.assert_called_once_with([
                    "unshare", "--user", "--map-current-user", "--keep-caps",
                    "--mount", "--propagation", "private", "--", harness.sys.executable,
                    str(Path(harness.__file__).resolve()), "--internal-keyring",
                    "--root", str(root), "--test-root", str(test_root),
                    "--runtime", str(runtime), "--marker", str(marker), "--offline",
                    "--prebuilt-test-dir", str(root / "artifacts"),
                    "--repository-sha256", "a" * 64, "--endpoint-sha256", "b" * 64,
                    "--namespace-user-fd", "41", "--namespace-mount-fd", "42",
                ], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, pass_fds=(41, 42))
                self.assertFalse((runtime / "keyring-control").exists())
                if result == "timeout":
                    worker.kill.assert_called_once_with()
                    self.assertEqual(worker.wait.call_args_list,
                                     [mock.call(timeout=330), mock.call(timeout=5)])
                elif result == "spawn":
                    worker.wait.assert_not_called()
                    worker.kill.assert_not_called()
                else:
                    worker.wait.assert_called_once_with(timeout=330)
                    worker.kill.assert_not_called()

    def test_conflicting_modes_refuse_before_validation_allocation_or_tools(self):
        for entry in ("--keyring-exhaustion", "--internal-keyring"):
            for conflict in ("--fixture", "--service-replacement", "--filesystem-exhaustion",
                             "--endpoint-crashes", "--service-crashes", "--internal-filesystem"):
                with self.subTest(entry=entry, conflict=conflict), \
                     mock.patch.object(harness, "_validate_child_paths") as validate, \
                     mock.patch.object(harness, "_test_commands") as commands, \
                     mock.patch.object(harness, "_which") as which, \
                     mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                     mock.patch.object(harness, "_run_private_group") as group, \
                     redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(harness.main([entry, conflict]), 1)
                self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_KEYRING_MODE_CONFLICT\n")
                for boundary in (validate, commands, which, allocate, group):
                    boundary.assert_not_called()

    def test_internal_child_rechecks_all_mode_conflicts(self):
        root = Path("/private-keyring-fixture")
        for option in ("fixture", "service_replacement", "filesystem_exhaustion",
                       "endpoint_crashes", "service_crashes"):
            with self.subTest(option=option), \
                 mock.patch.object(harness, "_validate_child_paths") as validate, \
                 mock.patch.object(harness, "_test_commands") as commands, \
                 mock.patch.object(harness, "_which") as which, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness._child(root, root / "tests", root / "runtime",
                                               root / "marker", True, keyring_exhaustion=True,
                                               **{option: True}), 1)
            self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_KEYRING_MODE_CONFLICT\n")
            for boundary in (validate, commands, which):
                boundary.assert_not_called()

    def test_no_caller_selected_test_command_volume_or_size_options(self):
        for option in ("--keyring-command", "--keyring-test", "--keyring-root", "--keyring-bytes"):
            with self.subTest(option=option), \
                 mock.patch.object(harness.tempfile, "TemporaryDirectory") as allocate, \
                 redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                harness.main(["--keyring-exhaustion", option, "untrusted-value"])
            self.assertEqual(error.exception.code, 2)
            allocate.assert_not_called()

    def test_outer_cli_forwards_only_fixed_opt_in_and_scrubs_inherited_worker_flags(self):
        with mock.patch.object(harness, "_test_commands", return_value=[["repository"], ["endpoint"]]), \
             mock.patch.object(harness, "_which", side_effect=lambda name: name), \
             mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
             mock.patch.dict(os.environ, {FLAG: "1", VOLUME_FLAG: "/untrusted"}, clear=True), \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(harness.main(["--offline", "--keyring-exhaustion"]), 0)
        command, environment = group.call_args.args
        self.assertEqual(command.count("--keyring-exhaustion"), 1)
        self.assertEqual(command.count("--offline"), 1)
        for flag in ("--fixture", "--service-replacement", "--filesystem-exhaustion",
                     "--endpoint-crashes", "--service-crashes"):
            self.assertNotIn(flag, command)
        self.assertNotIn(FLAG, environment)
        self.assertNotIn(VOLUME_FLAG, environment)
        self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_RUN_OK\n")


if __name__ == "__main__":
    unittest.main()
