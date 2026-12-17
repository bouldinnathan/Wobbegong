from __future__ import annotations

import io
import os
import signal
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import run_native_custody_tests as harness


class RestartMarkerTests(unittest.TestCase):
    def test_missing_is_false_and_exact_marker_is_true(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            path = Path(value) / "request"
            self.assertFalse(harness._read_restart_request(path, b"x\n"))
            path.write_bytes(b"x\n")
            path.chmod(0o600)
            self.assertTrue(harness._read_restart_request(path, b"x\n"))

    def test_marker_shape_owner_mode_link_and_content_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value)
            expected = b"replace-term\n"
            cases = {
                "wrong": b"replace-kill\n",
                "oversize": expected + b"extra",
            }
            for name, content in cases.items():
                path = root / name
                path.write_bytes(content)
                path.chmod(0o600)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    harness._read_restart_request(path, expected)
            path = root / "mode"
            path.write_bytes(expected)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                harness._read_restart_request(path, expected)
            path.chmod(0o600)
            self.assertTrue(harness._read_restart_request(path, expected))
            hardlink = root / "hardlink"
            hardlink.hardlink_to(path)
            with self.assertRaises(ValueError):
                harness._read_restart_request(path, expected)
            hardlink.unlink()
            with mock.patch.object(harness.os, "getuid", return_value=os.getuid() + 1):
                with self.assertRaises(ValueError):
                    harness._read_restart_request(path, expected)
            path = root / "link"
            path.symlink_to(root / "wrong")
            with self.assertRaises(ValueError):
                harness._read_restart_request(path, expected)
            if hasattr(os, "mkfifo"):
                fifo = root / "fifo"
                os.mkfifo(fifo, 0o600)
                with self.assertRaises(ValueError):
                    harness._read_restart_request(fifo, expected)

    def test_ack_is_exclusive_mode_0600_and_exact(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            path = Path(value) / "ack"
            harness._write_restart_ack(path, b"ack\n")
            self.assertEqual(path.read_bytes(), b"ack\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                harness._write_restart_ack(path, b"other\n")


class ServiceIdentityTests(unittest.TestCase):
    def test_strict_boolean_owner_and_pid_projection(self) -> None:
        with mock.patch.object(
            harness, "_dbus_value",
            side_effect=["(true,)", "(':1.42',)", "(uint32 1234,)"]
        ):
            self.assertEqual(harness._service_identity("gdbus"), (":1.42", 1234))
        for replies in (
            ["(True,)"] , ["(true,)", "('bad',)"],
            ["(true,)", "(':1.2',)", "(uint32 0,)"],
            ["(true,)", "(':1.2',)", "(uint32 12345678901,)"] ,
        ):
            with self.subTest(replies=replies), mock.patch.object(harness, "_dbus_value", side_effect=replies):
                with self.assertRaises(ValueError):
                    harness._service_identity("gdbus")


class ReplacementTests(unittest.TestCase):
    def context(self):
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name)
        test_root, runtime = root / "tests", root / "runtime"
        test_root.mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
        return temporary, root, test_root, runtime

    def process(self, pid: int, poll=None):
        process = mock.Mock(pid=pid)
        process.poll.return_value = poll
        process.stdin = io.BytesIO()
        return process

    def test_owned_pid_mismatch_refuses_before_stop(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            request = test_root / "service-restart-0.request"
            request.write_bytes(harness._ServiceReplacement.REQUESTS[0])
            request.chmod(0o600)
            old = self.process(10)
            replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            with mock.patch.object(harness, "_service_identity", return_value=(":1.1", 11)):
                with self.assertRaises(ValueError):
                    replacement.poll()
            old.terminate.assert_not_called()
        finally:
            temporary.cleanup()

    def test_out_of_order_request_and_preexisting_ack_refuse_before_signal(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            old = self.process(10)
            replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            (test_root / "service-restart-1.request").write_bytes(b"x")
            with self.assertRaises(ValueError):
                replacement.poll()
            old.terminate.assert_not_called()
            (test_root / "service-restart-1.request").unlink()
            request = test_root / "service-restart-0.request"
            request.write_bytes(replacement.REQUESTS[0])
            request.chmod(0o600)
            self.assertTrue(harness._read_restart_request(request, replacement.REQUESTS[0]))
            (test_root / "service-restart-0.ready").write_bytes(b"old")
            with mock.patch.object(harness, "_service_identity", return_value=(":1.1", 10)):
                with self.assertRaises(ValueError):
                    replacement.poll()
            old.terminate.assert_not_called()
        finally:
            temporary.cleanup()

    def test_term_timeout_does_not_spawn_replacement_or_claim_completion(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            old = self.process(10)
            old.wait.side_effect = __import__("subprocess").TimeoutExpired("term", 5)
            replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            (test_root / "service-restart-0.request").write_bytes(b"x")
            with mock.patch.object(harness, "_read_restart_request", return_value=True), \
                 mock.patch.object(harness, "_service_identity", return_value=(":1.1", 10)), \
                 mock.patch.object(harness.subprocess, "Popen") as popen:
                with self.assertRaises(__import__("subprocess").TimeoutExpired):
                    replacement.poll()
            popen.assert_not_called()
            self.assertEqual(replacement.completed, 0)
            old.terminate.assert_called_once_with()
        finally:
            temporary.cleanup()

    def test_term_then_kill_use_newest_owned_child_and_write_acks(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            old = self.process(10)
            new = self.process(20)
            newest = self.process(30)
            old.wait.return_value = 0
            new.wait.return_value = -9
            newest.wait.return_value = 0
            replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            identities = iter([
                (":1.1", 10), None, (":1.2", 20),
                (":1.2", 20), None, (":1.3", 30),
            ])
            with mock.patch.object(harness, "_read_restart_request", side_effect=lambda p, e: p.exists()), \
                 mock.patch.object(harness, "_service_identity", side_effect=lambda g: next(identities)), \
                 mock.patch.object(harness, "_write_restart_ack") as ack, \
                 mock.patch.object(harness.subprocess, "Popen", side_effect=[new, newest]) as popen, \
                 mock.patch.object(harness.time, "sleep"):
                (test_root / "service-restart-0.request").write_bytes(b"x")
                replacement.poll()
                self.assertIs(replacement.process, new)
                old.terminate.assert_called_once_with()
                old.kill.assert_not_called()
                self.assertEqual(replacement.completed, 1)
                (test_root / "service-restart-1.request").write_bytes(b"x")
                replacement.poll()
            new.kill.assert_called_once_with()
            self.assertIs(replacement.process, newest)
            self.assertEqual(replacement.completed, 2)
            self.assertEqual(ack.call_count, 2)
            self.assertEqual(popen.call_count, 2)
            for index, call in enumerate(popen.call_args_list):
                self.assertEqual(call.args[0][-1], f"--control-directory={runtime / f'kr-{index}'}")
                self.assertTrue(harness._control_socket_path_fits(runtime / f"kr-{index}"))
        finally:
            temporary.cleanup()

    def test_replacement_owner_mismatch_refuses_and_retains_child(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            old = self.process(10)
            new = self.process(20)
            old.wait.return_value = 0
            replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            (test_root / "service-restart-0.request").write_bytes(b"x")
            with mock.patch.object(harness, "_read_restart_request", return_value=True), \
                 mock.patch.object(harness, "_service_identity", side_effect=[(":1.1", 10), None, (":1.1", 21)]), \
                 mock.patch.object(harness.subprocess, "Popen", return_value=new) as popen, \
                 mock.patch.object(harness, "_write_restart_ack"):
                with self.assertRaises(ValueError):
                    replacement.poll()
            self.assertEqual(replacement.completed, 0)
            # The manager retains the newest child so its caller can clean it.
            self.assertIs(replacement.process, new)
            popen.assert_called_once()
        finally:
            temporary.cleanup()

    def test_ack_write_failure_keeps_newest_child_and_does_not_advance(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            old = self.process(10)
            new = self.process(20)
            old.wait.return_value = 0
            replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            (test_root / "service-restart-0.request").write_bytes(b"x")
            with mock.patch.object(harness, "_read_restart_request", return_value=True), \
                 mock.patch.object(harness, "_service_identity", side_effect=[(":1.1", 10), None, (":1.2", 20)]), \
                 mock.patch.object(harness.subprocess, "Popen", return_value=new), \
                 mock.patch.object(harness, "_write_restart_ack", side_effect=OSError("ack")):
                with self.assertRaises(OSError):
                    replacement.poll()
            self.assertIs(replacement.process, new)
            self.assertEqual(replacement.completed, 0)
        finally:
            temporary.cleanup()

    def test_close_cleans_newest_child_with_kill_fallback(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            process = self.process(20)
            process.wait.side_effect = [__import__("subprocess").TimeoutExpired("term", 5), 0]
            replacement = harness._ServiceReplacement(process, "daemon", "gdbus", root, test_root, runtime)
            replacement.close()
            process.terminate.assert_called_once_with()
            process.kill.assert_called_once_with()
            self.assertEqual(process.wait.call_count, 2)
        finally:
            temporary.cleanup()

    def test_wait_requires_both_requests_and_acks_and_timeout_is_bounded(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            replacement = harness._ServiceReplacement(self.process(10, 0), "daemon", "gdbus", root, test_root, runtime)
            child = self.process(99, 0)
            with mock.patch.object(harness, "_read_restart_request", return_value=False):
                with self.assertRaises(ValueError):
                    replacement.wait(child)
            replacement.completed = 2
            for missing_index in range(4):
                with self.subTest(missing_index=missing_index), mock.patch.object(
                    harness, "_read_restart_request", side_effect=[True] * missing_index + [False]
                ):
                    with self.assertRaises(ValueError):
                        replacement.wait(child)
            for index in range(2):
                for suffix, content in (("request", replacement.REQUESTS[index]),
                                        ("ready", replacement.ACKS[index])):
                    path = test_root / f"service-restart-{index}.{suffix}"
                    path.write_bytes(content)
                    path.chmod(0o600)
            self.assertEqual(replacement.wait(child), 0)
            child.poll.return_value = None
            with mock.patch.object(harness, "TIMEOUT", 0), mock.patch.object(harness.time, "monotonic", return_value=1):
                with self.assertRaises(__import__("subprocess").TimeoutExpired):
                    replacement.wait(child)
        finally:
            temporary.cleanup()

    def test_unexpected_exit_cannot_acknowledge_or_spawn_replacement(self) -> None:
        for index, code in ((0, 1), (0, -signal.SIGKILL), (1, 0), (1, -signal.SIGTERM)):
            with self.subTest(index=index, code=code):
                temporary, root, test_root, runtime = self.context()
                try:
                    old = self.process(10)
                    old.wait.return_value = code
                    replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
                    replacement.completed = index
                    with mock.patch.object(harness, "_read_restart_request", return_value=True), \
                         mock.patch.object(harness, "_service_identity", return_value=(":1.1", 10)), \
                         mock.patch.object(harness.subprocess, "Popen") as spawn, \
                         mock.patch.object(harness, "_write_restart_ack") as ack:
                        with self.assertRaises(ValueError):
                            replacement.poll()
                    spawn.assert_not_called()
                    ack.assert_not_called()
                    self.assertEqual(replacement.completed, index)
                finally:
                    temporary.cleanup()

    def test_late_observation_or_dead_replacement_never_acknowledges(self) -> None:
        for phase in ("disappearance", "readiness", "dead-child"):
            with self.subTest(phase=phase):
                temporary, root, test_root, runtime = self.context()
                try:
                    old, new = self.process(10), self.process(20)
                    old.wait.return_value = 0
                    identities = [(":1.1", 10), None]
                    times = [0, harness.READY_TIMEOUT + 1]
                    if phase != "disappearance":
                        identities.append((":1.2", 20))
                        times = [0, 0, 0, harness.READY_TIMEOUT + 1]
                    if phase == "dead-child":
                        new.poll.return_value = 0
                    replacement = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
                    with mock.patch.object(harness, "_read_restart_request", return_value=True), \
                         mock.patch.object(harness, "_service_identity", side_effect=identities), \
                         mock.patch.object(harness.time, "monotonic", side_effect=times), \
                         mock.patch.object(harness.subprocess, "Popen", return_value=new) as spawn, \
                         mock.patch.object(harness, "_write_restart_ack") as ack:
                        with self.assertRaises(ValueError):
                            replacement.poll()
                    ack.assert_not_called()
                    self.assertEqual(replacement.completed, 0)
                    if phase == "disappearance":
                        spawn.assert_not_called()
                    else:
                        self.assertIs(replacement.process, new)
                finally:
                    temporary.cleanup()

    def test_child_limits_replacement_flag_to_endpoint_and_cleans_manager(self) -> None:
        for failure in (False, True):
            with self.subTest(failure=failure):
                temporary, root, test_root, runtime = self.context()
                try:
                    daemon, repository, endpoint = self.process(10), self.process(20), self.process(30)
                    repository.wait.return_value = 0
                    manager = mock.Mock()
                    manager.wait.return_value = 0
                    manager.completed = 0
                    manager.process.returncode = None
                    if failure:
                        manager.wait.side_effect = ValueError("synthetic replacement rejection")
                    output = io.StringIO()
                    with mock.patch.object(harness, "_validate_child_paths", return_value=True), \
                         mock.patch.object(harness, "_test_commands", return_value=[["repository"], ["endpoint"]]), \
                         mock.patch.object(harness, "_which", side_effect=lambda name: name), \
                         mock.patch.object(harness, "_wait_for_secret_service", return_value=True), \
                         mock.patch.object(harness.subprocess, "Popen", side_effect=[daemon, repository, endpoint]) as spawn, \
                         mock.patch.object(harness, "_ServiceReplacement", return_value=manager), \
                         mock.patch.dict(os.environ, {"WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST": "inherited"}), \
                         redirect_stdout(output):
                        result = harness._child(root, test_root, runtime, root / "marker", True,
                                                service_replacement=True)
                    self.assertEqual(result, int(failure))
                    self.assertNotIn("WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST", spawn.call_args_list[1].kwargs["env"])
                    self.assertEqual(spawn.call_args_list[2].kwargs["env"]["WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST"], "1")
                    repository.wait.assert_called_once_with(timeout=harness.TIMEOUT)
                    manager.wait.assert_called_once_with(endpoint)
                    manager.close.assert_called_once_with()
                    daemon.terminate.assert_not_called()
                    self.assertEqual("NATIVE_CUSTODY_REPLACEMENT_OK" in output.getvalue(), not failure)
                    if failure:
                        self.assertEqual(output.getvalue().splitlines(), [
                            "NATIVE_CUSTODY_STAGE_OK",
                            "NATIVE_CUSTODY_REPLACEMENT_DETAIL_V1_UNKNOWN_0_PENDING",
                            "NATIVE_CUSTODY_REPLACEMENT_FAILED",
                        ])
                    else:
                        self.assertNotIn("REPLACEMENT_DETAIL", output.getvalue())
                finally:
                    temporary.cleanup()


class ReplacementDiagnosticTests(unittest.TestCase):
    def test_known_reasons_have_fixed_labels(self) -> None:
        pairs = (
            ("private service ownership mismatch", "OWNERSHIP"),
            ("out of order private restart", "ORDER"),
            ("preexisting private restart acknowledgement", "ACK_EXISTS"),
            ("unexpected private service termination", "EXIT"),
            ("private service owner did not disappear", "OWNER_LINGER"),
            ("invalid replacement control directory", "CONTROL"),
            ("replacement service unavailable", "START"),
            ("unexpected replacement service owner", "NEW_OWNER"),
            ("replacement tests did not execute", "SKIPPED"),
            ("replacement evidence missing", "MARKER_MISSING"),
            ("invalid restart request", "MARKER_INVALID"),
            ("private bus observation failed", "BUS"),
            ("invalid private owner observation", "OWNER_BOOLEAN"),
            ("invalid private owner", "OWNER_SHAPE"),
            ("invalid private owner process", "PID_SHAPE"),
            ("private control path too long", "CONTROL_LENGTH"),
        )
        for message, code in pairs:
            with self.subTest(code=code):
                self.assertEqual(
                    harness._replacement_failure_label(ValueError(message), 1, None),
                    f"NATIVE_CUSTODY_REPLACEMENT_DETAIL_V1_{code}_1_PENDING",
                )

    def test_untrusted_exception_values_are_not_formatted_or_echoed(self) -> None:
        class Explosive:
            def __str__(self):
                raise AssertionError("must not format untrusted diagnostic values")

        class DerivedValueError(ValueError):
            def __str__(self):
                raise AssertionError("must not format exception subclasses")

        for error in (ValueError(), ValueError("a", "b"), ValueError(Explosive()),
                      DerivedValueError("private bus observation failed"),
                      ValueError("/synthetic/private?cap=DO_NOT_ECHO\n" * 1000)):
            with self.subTest(error_type=type(error).__name__):
                self.assertEqual(harness._replacement_failure_label(error, 0, None),
                                 "NATIVE_CUSTODY_REPLACEMENT_DETAIL_V1_UNKNOWN_0_PENDING")

    def test_progress_and_exit_values_are_closed_and_bounded(self) -> None:
        for completed, step in ((0, "0"), (1, "1"), (2, "2"), (-1, "X"), (3, "X"),
                                (True, "X"), ("private", "X"), (object(), "X")):
            for code, status in ((None, "PENDING"), (0, "ZERO"), (-signal.SIGTERM, "TERM"),
                                 (-signal.SIGKILL, "KILL"), (-signal.SIGSEGV, "SEGV"),
                                 (-signal.SIGABRT, "ABRT"), (255, "OTHER"),
                                 (True, "UNKNOWN"), ("private", "UNKNOWN"), (object(), "UNKNOWN")):
                with self.subTest(step=step, status=status):
                    label = harness._replacement_failure_label(ValueError("unknown"), completed, code)
                    self.assertEqual(label, f"NATIVE_CUSTODY_REPLACEMENT_DETAIL_V1_UNKNOWN_{step}_{status}")
                    self.assertLess(len(label), 96)
                    self.assertRegex(label, r"^NATIVE_CUSTODY_[A-Z0-9_]{1,64}$")


class ControlPathTests(unittest.TestCase):
    context = ReplacementTests.context
    process = ReplacementTests.process

    def test_encoded_socket_bound_includes_suffix_and_nul_budget(self) -> None:
        self.assertEqual(harness.MAX_CONTROL_SOCKET_PATH_BYTES, 107)
        for control, fits in ((Path("/" + "x" * 98), True),
                              (Path("/" + "x" * 99), False),
                              (Path("/" + "é" * 49), True),
                              (Path("/" + "é" * 49 + "x"), False),
                              (Path("/" + "é" * 50), False),
                              (Path("relative"), False), (Path("/bad\0path"), False)):
            with self.subTest(fits=fits):
                self.assertEqual(harness._control_socket_path_fits(control), fits)

    def test_long_legacy_names_alias_but_short_controls_remain_distinct(self) -> None:
        runtime = Path("/tmp/" + "x" * 33) / ("wobbegong-native-custody-" + "x" * 8) / "runtime"
        legacy = [os.fsencode(runtime / f"keyring-control-replacement-{i}" / "control") for i in range(4)]
        short = [os.fsencode(runtime / f"kr-{i}" / "control") for i in range(4)]
        self.assertTrue(all(len(path) > 107 for path in legacy))
        self.assertEqual(len({path[:107] for path in legacy}), 1)
        self.assertEqual(len(set(short)), 4)
        self.assertTrue(all(harness._control_socket_path_fits(runtime / f"kr-{i}") for i in range(4)))

    def test_overlong_replacement_refuses_before_signal_or_spawn(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            old = self.process(10)
            manager = harness._ServiceReplacement(old, "daemon", "gdbus", root, test_root, runtime)
            request = test_root / "service-restart-0.request"
            request.write_bytes(manager.REQUESTS[0])
            request.chmod(0o600)
            with mock.patch.object(harness, "_control_socket_path_fits", return_value=False), \
                 mock.patch.object(harness, "_service_identity") as identity, \
                 mock.patch.object(harness.subprocess, "Popen") as spawn:
                with self.assertRaisesRegex(ValueError, "^private control path too long$"):
                    manager.poll()
            identity.assert_not_called()
            old.terminate.assert_not_called()
            old.kill.assert_not_called()
            spawn.assert_not_called()
            self.assertEqual(manager.completed, 0)
            self.assertFalse((runtime / "kr-0").exists())
        finally:
            temporary.cleanup()

    def test_initial_overlong_control_refuses_before_daemon(self) -> None:
        temporary, root, test_root, runtime = self.context()
        try:
            with mock.patch.object(harness, "_validate_child_paths", return_value=True), \
                 mock.patch.object(harness, "_test_commands", return_value=[["repository"], ["endpoint"]]), \
                 mock.patch.object(harness, "_which", side_effect=lambda name: name), \
                 mock.patch.object(harness, "_control_socket_path_fits", return_value=False), \
                 mock.patch.object(harness.subprocess, "Popen") as spawn, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness._child(root, test_root, runtime, root / "marker", True), 1)
            self.assertEqual(output.getvalue(), "NATIVE_CUSTODY_CONTROL_PATH_TOO_LONG\n")
            spawn.assert_not_called()
            self.assertFalse((runtime / "keyring-control").exists())
        finally:
            temporary.cleanup()


class CliModeTests(unittest.TestCase):
    def test_fixture_replacement_conflict_before_private_allocation(self) -> None:
        with mock.patch.object(harness.tempfile, "TemporaryDirectory") as temporary:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(harness.main(["--fixture", "--service-replacement"]), 1)
            temporary.assert_not_called()

    def test_replacement_flag_is_forwarded_and_inherited_optin_cleared(self) -> None:
        with mock.patch.object(harness, "_which", return_value="tool"), \
             mock.patch.object(harness, "_run_private_group", return_value=0) as group, \
             mock.patch.dict(os.environ, {"WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST": "stale"}, clear=False), \
             redirect_stdout(io.StringIO()):
            self.assertEqual(harness.main(["--offline", "--service-replacement"]), 0)
        command, env = group.call_args.args
        self.assertIn("--service-replacement", command)
        self.assertNotIn("WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST", env)


if __name__ == "__main__":
    unittest.main()
