"""Mocked harness checks and socket-free owned Python pipe-fixture processes.

No test launches Cargo, D-Bus, a keyring or a desktop operation.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_native_desktop_tests as harness


PREFIX = "integration_evidence::first_device::native_custody::lifecycle::logind::desktop_tests::"
PROBE = "native_desktop_startup_probe"
CASE = "native_desktop_custody_case"
CASES = ("application-idle", "session-lock", "os-idle", "sleep-cycle")
PROBE_MARKERS = (b"NATIVE_DESKTOP_STARTUP_OK",)
CASE_MARKERS = (
    b"NATIVE_DESKTOP_CASE_READY", b"NATIVE_DESKTOP_CUSTODY_RELEASED",
    b"NATIVE_DESKTOP_EXPLICIT_UNLOCK_REQUIRED", b"NATIVE_DESKTOP_CASE_OK",
)


class _Pipe(io.BytesIO):
    def fileno(self):
        # No real descriptor: every descriptor operation is mocked below.
        return 731


class DesktopHarnessTests(unittest.TestCase):
    def setUp(self):
        # Missing boundary mocks must never launch Cargo, D-Bus or a keyring.
        for name in ("Popen", "run"):
            patcher = mock.patch.object(
                harness.subprocess, name,
                side_effect=AssertionError("desktop harness tests must not start processes"),
            )
            patcher.start()
            self.addCleanup(patcher.stop)

    def root(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        root.chmod(0o700)
        return root

    @staticmethod
    def command(test, offline):
        result = ["cargo", "test", "--locked", "-p", "wobbegong-secure-endpoint",
                  "--features", "native-linux-integration-evidence", "--lib"]
        if offline:
            result.append("--offline")
        if test is None:
            return result + ["--no-run"]
        return result + ["--", "--ignored", "--exact", PREFIX + test,
                         "--test-threads=1", "--nocapture"]

    @contextmanager
    def admission(self):
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(harness.sys, "platform", "linux"))
            policy = stack.enter_context(mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL))
            boundaries = {}
            for owner, names in (
                (harness, ("_build", "_child", "_environment")),
                (harness.custody, ("_which", "_run_private_group", "_write_bus_config")),
                (harness.tempfile, ("TemporaryDirectory",)),
            ):
                for name in names:
                    boundaries[name] = stack.enter_context(mock.patch.object(owner, name))
            output = stack.enter_context(redirect_stdout(io.StringIO()))
            errors = stack.enter_context(redirect_stderr(io.StringIO()))
            yield SimpleNamespace(boundaries=boundaries, policy=policy, output=output, errors=errors)

    def assert_no_admitted_work(self, context):
        for boundary in context.boundaries.values():
            boundary.assert_not_called()

    def test_exact_fixed_cases_and_cargo_commands(self):
        self.assertEqual(harness.CASES, CASES)
        self.assertEqual(harness.PREFIX, PREFIX)
        self.assertEqual(harness.PROBE, PROBE)
        self.assertEqual(harness.CASE_TEST, CASE)
        self.assertEqual(harness.PROBE_MARKERS, PROBE_MARKERS)
        self.assertEqual(harness.CASE_MARKERS, CASE_MARKERS)
        for offline in (False, True):
            for test in (None, PROBE, CASE):
                with self.subTest(offline=offline, test=test):
                    self.assertEqual(harness._command(test, offline), self.command(test, offline))
        for test in ("", "--help", "native_custody", PREFIX + PROBE, "other::test"):
            with self.subTest(test=test), self.assertRaises(ValueError):
                harness._command(test, True)

    def test_missing_opt_in_precedes_policy_tools_allocation_and_processes(self):
        for case in CASES:
            with self.subTest(case=case), self.admission() as context:
                self.assertEqual(harness.main(["--case", case, "--offline"]), 1)
                self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_OPT_IN_REQUIRED\n")
                self.assert_no_admitted_work(context)
                context.policy.assert_not_called()

    def test_ambient_opt_in_does_not_replace_cli_confirmation(self):
        with self.admission() as context, mock.patch.dict(os.environ, {
            "WOBBEGONG_RUN_NATIVE_DESKTOP_TEST": "1", "WOBBEGONG_NATIVE_DESKTOP_CASE": CASES[0],
        }):
            self.assertEqual(harness.main(["--case", CASES[0]]), 1)
            self.assert_no_admitted_work(context)

    def test_non_linux_and_changed_child_policy_refuse_before_work(self):
        arguments = ["--disposable-desktop", "--case", CASES[0]]
        with self.admission() as context, mock.patch.object(harness.sys, "platform", "win32"):
            self.assertEqual(harness.main(arguments), 1)
            self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_OPT_IN_REQUIRED\n")
            self.assert_no_admitted_work(context)
        with self.admission() as context:
            context.policy.return_value = signal.SIG_IGN
            self.assertEqual(harness.main(arguments), 1)
            self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_CHILD_POLICY_REFUSED\n")
            self.assert_no_admitted_work(context)

    def test_unknown_fixture_fault_and_arbitrary_case_cli_refuse_before_work(self):
        base = ["--disposable-desktop", "--case", CASES[0]]
        arguments = [
            [], ["--disposable-desktop"], ["--disposable-desktop", "--case", "arbitrary"],
            *[base + [flag] for flag in (
                "--fixture", "--service-replacement", "--filesystem-exhaustion",
                "--keyring-exhaustion", "--endpoint-crashes", "--service-crashes",
                "--internal-filesystem", "--command", "--session-id",
            )],
        ]
        for argv in arguments:
            with self.subTest(argv=argv), self.admission() as context:
                with self.assertRaises(SystemExit) as error:
                    harness.main(argv)
                self.assertEqual(error.exception.code, 2)
                self.assert_no_admitted_work(context)

    def test_root_and_incomplete_internal_modes_refuse_before_work(self):
        base = ["--disposable-desktop", "--case", CASES[0]]
        for extra in (["--root", "/"], ["--internal-child"]):
            with self.subTest(extra=extra), self.admission() as context:
                self.assertEqual(harness.main(base + extra), 1)
                self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED\n")
                self.assert_no_admitted_work(context)
        with self.admission() as context:
            self.assertEqual(harness.main(["--internal-child", "--root", "/", "--case", CASES[0]]), 1)
            self.assert_no_admitted_work(context)

    def test_internal_dispatch_preserves_exact_fixed_arguments_without_build(self):
        root = self.root()
        with self.admission() as context:
            context.boundaries["_child"].return_value = 1
            self.assertEqual(harness.main([
                "--internal-child", "--disposable-desktop", "--case", CASES[2],
                "--root", str(root), "--offline",
            ]), 1)
            context.boundaries["_child"].assert_called_once_with(root, CASES[2], True)
            for name, boundary in context.boundaries.items():
                if name != "_child":
                    boundary.assert_not_called()

    def test_missing_tool_and_failed_build_do_not_allocate_private_state(self):
        base = ["--disposable-desktop", "--case", CASES[0], "--offline"]
        for missing in ("cargo", "dbus-run-session", "gdbus", "gnome-keyring-daemon"):
            with self.subTest(missing=missing), self.admission() as context:
                context.boundaries["_which"].side_effect = lambda name: None if name == missing else name
                self.assertEqual(harness.main(base), 1)
                self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_REQUIRED_TOOL_MISSING\n")
                for name in ("_build", "TemporaryDirectory", "_run_private_group"):
                    context.boundaries[name].assert_not_called()
        with self.admission() as context:
            context.boundaries["_which"].side_effect = lambda name: name
            context.boundaries["_build"].return_value = False
            self.assertEqual(harness.main(base), 1)
            context.boundaries["_build"].assert_called_once_with(True)
            context.boundaries["TemporaryDirectory"].assert_not_called()
            self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_BUILD_FAILED\n")

    def test_outer_private_command_and_directories_are_exact(self):
        for offline, result in ((False, 0), (True, 1)):
            root = self.root()
            with self.subTest(offline=offline), self.admission() as context:
                temporary = context.boundaries["TemporaryDirectory"].return_value
                temporary.__enter__.return_value = str(root)
                context.boundaries["_which"].side_effect = lambda name: "/fixed/" + name
                context.boundaries["_build"].return_value = True
                context.boundaries["_write_bus_config"].return_value = root / "bus.conf"
                env = {"fixed-private": "environment"}
                context.boundaries["_environment"].return_value = env
                events = []
                def group(*_args):
                    self.assertNotIn("NATIVE_DESKTOP_RUN_OK", context.output.getvalue())
                    events.append("group-return")
                    return result
                def cleanup(*_args):
                    self.assertNotIn("NATIVE_DESKTOP_RUN_OK", context.output.getvalue())
                    events.append("cleanup-return")
                    return False
                context.boundaries["_run_private_group"].side_effect = group
                temporary.__exit__.side_effect = cleanup
                argv = ["--disposable-desktop", "--case", CASES[3]] + (["--offline"] if offline else [])
                self.assertEqual(harness.main(argv), result)
                self.assertEqual(events, ["group-return", "cleanup-return"])
                self.assertEqual(context.output.getvalue(),
                                 "NATIVE_DESKTOP_RUN_OK\n" if result == 0 else "NATIVE_DESKTOP_RUN_FAILED\n")
                command = ["/fixed/dbus-run-session", f"--config-file={root / 'bus.conf'}", "--",
                           sys.executable, "-I", "-B", str(Path(harness.__file__).resolve()),
                           "--internal-child", "--disposable-desktop", "--case", CASES[3],
                           "--root", str(root)] + (["--offline"] if offline else [])
                context.boundaries["_run_private_group"].assert_called_once_with(command, env)
                context.boundaries["_environment"].assert_called_once_with(root, CASES[3])
                self.assertEqual({p.name for p in root.iterdir()}, {
                    "data", "config", "cache", "state", "runtime", "tests", "private-marker",
                })
                for name in ("data", "config", "cache", "state", "runtime", "tests"):
                    self.assertEqual((root / name).stat().st_mode & 0o777, 0o700)
                marker = root / "private-marker"
                self.assertEqual(marker.read_text(encoding="ascii"), harness.custody.MARKER_TEXT)
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                self.assertNotIn("NATIVE_DESKTOP_CASE_OK", context.output.getvalue())

    def test_outer_cleanup_failure_after_zero_group_exit_cannot_emit_run_success(self):
        for error in (OSError("private-cleanup-path"), ValueError("private-cleanup-detail")):
            root = self.root()
            with self.subTest(error=type(error).__name__), self.admission() as context:
                temporary = context.boundaries["TemporaryDirectory"].return_value
                temporary.__enter__.return_value = str(root)
                context.boundaries["_which"].side_effect = lambda name: "/fixed/" + name
                context.boundaries["_build"].return_value = True
                context.boundaries["_write_bus_config"].return_value = root / "bus.conf"
                context.boundaries["_environment"].return_value = {}
                context.boundaries["_run_private_group"].return_value = 0
                def cleanup(*_args):
                    self.assertEqual(context.output.getvalue(), "")
                    raise error
                temporary.__exit__.side_effect = cleanup
                self.assertEqual(harness.main(["--disposable-desktop", "--case", CASES[0], "--offline"]), 1)
                context.boundaries["_run_private_group"].assert_called_once()
                temporary.__exit__.assert_called_once()
                self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_RUN_FAILED\n")

    def test_outer_group_exception_still_exits_private_context_without_run_success(self):
        root = self.root()
        with self.admission() as context:
            temporary = context.boundaries["TemporaryDirectory"].return_value
            temporary.__enter__.return_value = str(root)
            context.boundaries["_which"].side_effect = lambda name: "/fixed/" + name
            context.boundaries["_build"].return_value = True
            context.boundaries["_write_bus_config"].return_value = root / "bus.conf"
            context.boundaries["_environment"].return_value = {}
            context.boundaries["_run_private_group"].side_effect = subprocess.TimeoutExpired("private-group", 10)
            temporary.__exit__.return_value = False
            self.assertEqual(harness.main(["--disposable-desktop", "--case", CASES[0]]), 1)
            temporary.__exit__.assert_called_once()
            self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_RUN_FAILED\n")

    def test_environment_strips_ambient_and_fault_controls_preserves_home_and_display(self):
        root = self.root()
        ambient = {
            "HOME": "/fixed-operator-home", "PATH": "/fixed-tool-path",
            "DISPLAY": ":fixed", "WAYLAND_DISPLAY": "wayland-fixed",
            "XDG_SESSION_ID": "fixed-session", "XDG_SESSION_TYPE": "wayland",
            "GNOME_KEYRING_CONTROL": "ambient", "SSH_AUTH_SOCK": "ambient",
            "DBUS_SESSION_BUS_ADDRESS": "ambient", "DBUS_STARTER_ADDRESS": "ambient",
            "DBUS_STARTER_BUS_TYPE": "ambient", "WOBBEGONG_NATIVE_CUSTODY_FIXTURE": "1",
            "WOBBEGONG_RUN_NATIVE_CUSTODY_TEST": "1", "WOBBEGONG_RUN_OTHER_TEST": "1",
            "WOBBEGONG_NATIVE_CRASH_PHASE_WORKER": "1", "WOBBEGONG_NATIVE_FILESYSTEM_ROOT": "ambient",
            "WOBBEGONG_NATIVE_KEYRING_WORKER": "1", "WOBBEGONG_SERVICE_CRASH_WORKER": "1",
            "WOBBEGONG_NATIVE_UNRECOGNIZED": "1", "WOBBEGONG_NATIVE_TEST_ROOT": "ambient",
        }
        with mock.patch.dict(os.environ, ambient, clear=True):
            before = dict(os.environ)
            actual = harness._environment(root, CASES[1])
            self.assertEqual(dict(os.environ), before)
        expected = {name: ambient[name] for name in (
            "HOME", "PATH", "DISPLAY", "WAYLAND_DISPLAY", "XDG_SESSION_ID", "XDG_SESSION_TYPE",
        )}
        expected.update({
            "XDG_DATA_HOME": str(root / "data"), "XDG_CONFIG_HOME": str(root / "config"),
            "XDG_CACHE_HOME": str(root / "cache"), "XDG_STATE_HOME": str(root / "state"),
            "XDG_RUNTIME_DIR": str(root / "runtime"),
            "WOBBEGONG_NATIVE_TEST_ROOT": str(root / "tests"),
            "WOBBEGONG_RUN_NATIVE_DESKTOP_TEST": "1", "WOBBEGONG_NATIVE_DESKTOP_CASE": CASES[1],
        })
        self.assertEqual(actual, expected)
        self.assertEqual(list(root.iterdir()), [])
        with mock.patch.object(harness.custody, "_private_env") as private:
            with self.assertRaises(ValueError):
                harness._environment(root, "arbitrary")
            private.assert_not_called()

    def test_markers_are_exact_ordered_chunked_and_do_not_echo_raw_output(self):
        oracle = harness._Markers(CASE_MARKERS)
        transcript = b"raw-private-message\n" + b"\n".join(CASE_MARKERS) + b"\n"
        with redirect_stdout(io.StringIO()) as output:
            for byte in transcript:
                oracle.feed(bytes([byte]))
            self.assertTrue(oracle.complete())
        self.assertEqual(output.getvalue(), b"\n".join(CASE_MARKERS[:-1]).decode() + "\n")
        self.assertNotIn("raw-private-message", output.getvalue())
        self.assertNotIn(CASE_MARKERS[-1].decode(), output.getvalue())
        probe = harness._Markers(PROBE_MARKERS)
        with redirect_stdout(io.StringIO()) as output:
            probe.feed(PROBE_MARKERS[0] + b"\n")
            self.assertTrue(probe.complete())
        self.assertEqual(output.getvalue(), "")

    def test_missing_partial_prefixed_markers_never_complete(self):
        for transcript in (b"", b"running 0 tests\n", PROBE_MARKERS[0],
                           b"test prefix " + PROBE_MARKERS[0] + b"\n",
                           PROBE_MARKERS[0] + b"\ntruncated"):
            with self.subTest(transcript=transcript), redirect_stdout(io.StringIO()):
                oracle = harness._Markers(PROBE_MARKERS)
                oracle.feed(transcript)
                self.assertFalse(oracle.complete())

    def test_duplicate_out_of_order_unknown_and_altered_markers_refuse(self):
        transcripts = (
            CASE_MARKERS[1] + b"\n",
            CASE_MARKERS[0] + b"\n" + CASE_MARKERS[0] + b"\n",
            b"NATIVE_DESKTOP_RAW_UNKNOWN\n",
            CASE_MARKERS[0] + b" suffix\n", CASE_MARKERS[0] + b"\r\n",
            b"\n".join(CASE_MARKERS) + b"\n" + CASE_MARKERS[-1] + b"\n",
        )
        for transcript in transcripts:
            with self.subTest(transcript=transcript), redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(ValueError):
                    harness._Markers(CASE_MARKERS).feed(transcript)
                self.assertNotIn("RAW_UNKNOWN", output.getvalue())
                self.assertNotIn(CASE_MARKERS[-1].decode(), output.getvalue())

    def test_marker_line_partial_and_aggregate_bounds(self):
        self.assertEqual(harness.MAX_OUTPUT, 2 * 1024 * 1024)
        self.assertEqual(harness.MAX_LINE, 4096)
        for payload in (b"x" * (harness.MAX_LINE + 1), b"x" * (harness.MAX_LINE + 1) + b"\n"):
            with self.subTest(terminated=payload.endswith(b"\n")), self.assertRaises(ValueError):
                harness._Markers(PROBE_MARKERS).feed(payload)
        with mock.patch.object(harness, "MAX_OUTPUT", 16):
            oracle = harness._Markers(PROBE_MARKERS)
            oracle.feed(b"x\n" * 8)
            with self.assertRaises(ValueError):
                oracle.feed(b"\n")

    @contextmanager
    def run_context(self, chunks, *, returncode=0, live=False, times=None):
        process = mock.Mock()
        process.stdout = _Pipe()
        process.wait.return_value = returncode
        process.poll.return_value = None if live else returncode
        selector = mock.MagicMock()
        selector.__enter__.return_value = selector
        selector.select.return_value = [(mock.Mock(), harness.selectors.EVENT_READ)]
        with ExitStack() as stack:
            popen = stack.enter_context(mock.patch.object(harness.subprocess, "Popen", return_value=process))
            stack.enter_context(mock.patch.object(harness.selectors, "DefaultSelector", return_value=selector))
            blocking = stack.enter_context(mock.patch.object(harness.os, "set_blocking"))
            read = stack.enter_context(mock.patch.object(harness.os, "read", side_effect=[*chunks, b""]))
            clock = stack.enter_context(mock.patch.object(harness.time, "monotonic", return_value=0.0))
            if times is not None:
                clock.side_effect = times
            output = stack.enter_context(redirect_stdout(io.StringIO()))
            yield SimpleNamespace(process=process, popen=popen, selector=selector,
                                  blocking=blocking, read=read, output=output)

    def test_run_test_exact_spawn_and_success_only_after_zero_exit(self):
        for test, expected in ((PROBE, PROBE_MARKERS), (CASE, CASE_MARKERS)):
            transcript = b"raw-private-message\n" + b"\n".join(expected) + b"\n"
            with self.subTest(test=test), self.run_context([transcript]) as context:
                def wait(*, timeout):
                    self.assertEqual(timeout, 5)
                    if context.process.wait.call_count == 1:
                        self.assertNotIn(expected[-1].decode(), context.output.getvalue())
                    return 0
                context.process.wait.side_effect = wait
                env = {"fixed": "private"}
                self.assertTrue(harness._run_test(test, True, env))
                context.popen.assert_called_once_with(
                    self.command(test, True), cwd=harness.ROOT, env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
                context.blocking.assert_called_once_with(731, False)
                self.assertEqual(context.output.getvalue(), b"\n".join(expected).decode() + "\n")
                self.assertTrue(context.process.stdout.closed)
                context.selector.__exit__.assert_called_once()
                context.process.kill.assert_not_called()
                self.assertTrue(all(call == mock.call(timeout=5) for call in context.process.wait.call_args_list))

    def test_run_test_nonzero_zero_tests_and_malformed_stdout_never_succeed(self):
        for chunks, returncode in (
            ([b"\n".join(CASE_MARKERS) + b"\n"], 7),
            ([b"running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored\n"], 0),
            ([CASE_MARKERS[0] + b"\nNATIVE_DESKTOP_UNKNOWN-private-data\n"], 0),
            ([b"\n".join(CASE_MARKERS) + b"\ntrailing-partial"], 0),
            ([b"x" * (harness.MAX_LINE + 1)], 0),
        ):
            with self.subTest(returncode=returncode, size=sum(map(len, chunks))), \
                 self.run_context(chunks, returncode=returncode, live=True) as context:
                self.assertFalse(harness._run_test(CASE, False, {}))
                self.assertNotIn(CASE_MARKERS[-1].decode(), context.output.getvalue())
                self.assertNotIn("private-data", context.output.getvalue())
                self.assertTrue(context.process.stdout.closed)
                context.process.kill.assert_called_once_with()
                self.assertEqual(context.process.wait.call_args, mock.call(timeout=5))

    def test_run_test_timeout_kills_and_reaps_owned_process_and_closes_pipes(self):
        for test, limit in ((PROBE, 60), (CASE, 11 * 60)):
            with self.subTest(test=test), self.run_context([], live=True, times=[0, limit]) as context:
                self.assertFalse(harness._run_test(test, False, {}))
                context.read.assert_not_called()
                self.assertEqual(context.output.getvalue(), "")
                self.assertTrue(context.process.stdout.closed)
                context.selector.__exit__.assert_called_once()
                context.process.kill.assert_called_once_with()
                context.process.wait.assert_called_once_with(timeout=5)

    def test_run_test_wait_timeout_and_read_failure_are_cleaned_without_echo(self):
        for failure in ("wait", "read"):
            with self.subTest(failure=failure), self.run_context([PROBE_MARKERS[0] + b"\n"], live=True) as context:
                if failure == "wait":
                    context.process.wait.side_effect = [subprocess.TimeoutExpired("private-command", 5), 0]
                else:
                    context.read.side_effect = OSError("private-diagnostic")
                self.assertFalse(harness._run_test(PROBE, False, {}))
                self.assertEqual(context.output.getvalue(), "")
                self.assertTrue(context.process.stdout.closed)
                context.process.kill.assert_called_once_with()
                self.assertEqual(context.process.wait.call_args, mock.call(timeout=5))

    def test_run_test_failed_spawn_and_arbitrary_selector_do_not_emit_success(self):
        with mock.patch.object(harness.subprocess, "Popen", side_effect=OSError("private-path")), \
             redirect_stdout(io.StringIO()) as output:
            self.assertFalse(harness._run_test(PROBE, False, {}))
            self.assertEqual(output.getvalue(), "")
        with mock.patch.object(harness.subprocess, "Popen") as popen, redirect_stdout(io.StringIO()) as output:
            self.assertFalse(harness._run_test("arbitrary", False, {}))
            popen.assert_not_called()
            self.assertEqual(output.getvalue(), "")

    def test_build_signals_reserved_group_before_any_reaping(self):
        for offline, code in ((False, 0), (True, 4)):
            events = []
            process = mock.Mock(pid=31731)
            process.poll.side_effect = AssertionError("build leader must remain unreaped before signal")
            process.wait.side_effect = lambda **kwargs: events.append(("wait", kwargs)) or code
            with self.subTest(offline=offline), \
                 mock.patch.object(harness.subprocess, "Popen", return_value=process) as popen, \
                 mock.patch.object(harness.custody, "_wait_unreaped", side_effect=lambda *args: events.append(("observe", args))) as observe, \
                 mock.patch.object(harness.os, "killpg", side_effect=lambda *args: events.append(("signal", args))):
                self.assertEqual(harness._build(offline), code == 0)
                popen.assert_called_once_with(
                    self.command(None, offline), cwd=harness.ROOT, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                )
                observe.assert_called_once_with(process.pid, 15 * 60)
                self.assertEqual(events, [("observe", (process.pid, 15 * 60)),
                                          ("signal", (process.pid, signal.SIGKILL)),
                                          ("wait", {"timeout": 5})])
                process.poll.assert_not_called()

    def test_build_timeout_still_signals_then_reaps_and_missing_group_is_reaped(self):
        for timeout in (False, True):
            events = []
            process = mock.Mock(pid=31732)
            process.wait.side_effect = lambda **kwargs: events.append("wait") or 0
            def observe(*_args):
                events.append("observe")
                if timeout:
                    raise subprocess.TimeoutExpired("fixed-build", 900)
            def kill(*args):
                self.assertEqual(args, (process.pid, signal.SIGKILL))
                events.append("signal")
                if not timeout:
                    raise ProcessLookupError()
            with self.subTest(timeout=timeout), \
                 mock.patch.object(harness.subprocess, "Popen", return_value=process), \
                 mock.patch.object(harness.custody, "_wait_unreaped", side_effect=observe), \
                 mock.patch.object(harness.os, "killpg", side_effect=kill):
                if timeout:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        harness._build(True)
                else:
                    self.assertTrue(harness._build(True))
                self.assertEqual(events, ["observe", "signal", "wait"])
                process.poll.assert_not_called()
                process.wait.assert_called_once_with(timeout=5)

    @contextmanager
    def child_context(self):
        root = self.root()
        (root / "runtime").mkdir(mode=0o700)
        (root / "tests").mkdir(mode=0o700)
        events = []
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = 0
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {
                "HOME": "/fixed-home", "WOBBEGONG_RUN_NATIVE_DESKTOP_TEST": "1",
                "WOBBEGONG_NATIVE_DESKTOP_CASE": CASES[0],
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={root / 'bus'}",
            }, clear=True))
            validation = stack.enter_context(mock.patch.object(
                harness.custody, "_validate_child_paths", side_effect=lambda *_args: events.append("validate") or True,
            ))
            which = stack.enter_context(mock.patch.object(
                harness.custody, "_which", side_effect=lambda name: events.append(name) or "/fixed/" + name,
            ))
            run = stack.enter_context(mock.patch.object(
                harness, "_run_test", side_effect=lambda test, *_args: events.append(test) or True,
            ))
            popen = stack.enter_context(mock.patch.object(
                harness.subprocess, "Popen", side_effect=lambda *_args, **_kwargs: events.append("daemon") or process,
            ))
            ready = stack.enter_context(mock.patch.object(
                harness.custody, "_wait_for_secret_service", side_effect=lambda *_args: events.append("ready") or True,
            ))
            output = stack.enter_context(redirect_stdout(io.StringIO()))
            yield SimpleNamespace(root=root, events=events, process=process, validation=validation,
                                  which=which, run=run, popen=popen, ready=ready, output=output,
                                  invoke=lambda: harness._child(root, CASES[0], True))

    def test_child_invalid_context_and_case_refuse_before_probe_or_daemon(self):
        with self.child_context() as context:
            context.validation.side_effect = None
            context.validation.return_value = False
            self.assertEqual(context.invoke(), 1)
            context.validation.assert_called_once_with(
                context.root, context.root / "tests", context.root / "runtime", context.root / "private-marker",
            )
            self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED\n")
            for boundary in (context.run, context.which, context.popen, context.ready):
                boundary.assert_not_called()
        with self.child_context() as context:
            self.assertEqual(harness._child(context.root, "arbitrary", True), 1)
            context.validation.assert_not_called()
            context.run.assert_not_called()
            context.popen.assert_not_called()

    def test_child_real_path_validator_rejects_root_relative_or_unprepared_context(self):
        for root in (Path("/"), Path("relative"), self.root()):
            with self.subTest(kind="absolute" if root.is_absolute() else "relative"), \
                 mock.patch.object(harness, "_run_test") as run, \
                 mock.patch.object(harness.custody, "_which") as which, \
                 redirect_stdout(io.StringIO()) as output:
                self.assertEqual(harness._child(root, CASES[0], False), 1)
                self.assertEqual(output.getvalue(), "NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED\n")
                run.assert_not_called()
                which.assert_not_called()

    def test_child_missing_mismatched_or_fixture_opt_in_refuses_without_store(self):
        for changed in (
            {"WOBBEGONG_RUN_NATIVE_DESKTOP_TEST": "0"},
            {"WOBBEGONG_RUN_NATIVE_DESKTOP_TEST": ""},
            {"WOBBEGONG_NATIVE_DESKTOP_CASE": CASES[1]},
            {"WOBBEGONG_NATIVE_CUSTODY_FIXTURE": "0"},
            {"WOBBEGONG_NATIVE_CUSTODY_FIXTURE": ""},
        ):
            with self.subTest(changed=changed), self.child_context() as context, mock.patch.dict(os.environ, changed):
                self.assertEqual(context.invoke(), 1)
                self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_OPT_IN_REQUIRED\n")
                context.run.assert_not_called()
                context.which.assert_not_called()
                context.popen.assert_not_called()
                self.assertEqual(list((context.root / "tests").iterdir()), [])
                self.assertEqual(list((context.root / "runtime").iterdir()), [])

    def test_failed_startup_probe_never_starts_daemon_or_creates_store(self):
        with self.child_context() as context:
            context.run.side_effect = None
            context.run.return_value = False
            self.assertEqual(context.invoke(), 1)
            self.assertEqual(context.output.getvalue(), "NATIVE_DESKTOP_CALLER_REFUSED\n")
            context.run.assert_called_once()
            test, offline, env = context.run.call_args.args
            self.assertEqual((test, offline), (PROBE, True))
            self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], f"unix:path={context.root / 'bus'}")
            self.assertEqual(env["HOME"], "/fixed-home")
            self.assertEqual(env["WOBBEGONG_NATIVE_TEST_ROOT"], str(context.root / "tests"))
            context.which.assert_not_called()
            context.popen.assert_not_called()
            context.ready.assert_not_called()
            self.assertEqual(list((context.root / "runtime").iterdir()), [])
            self.assertEqual(list((context.root / "tests").iterdir()), [])

    def test_child_probe_precedes_owned_daemon_and_only_then_fixed_case(self):
        with self.child_context() as context:
            self.assertEqual(context.invoke(), 0)
            self.assertEqual(context.events, ["validate", PROBE, "gnome-keyring-daemon", "gdbus", "daemon", "ready", CASE])
            self.assertEqual(context.run.call_count, 2)
            env = context.run.call_args_list[0].args[2]
            self.assertEqual(context.run.call_args_list, [mock.call(PROBE, True, env), mock.call(CASE, True, env)])
            control = context.root / "runtime" / "keyring-control"
            context.popen.assert_called_once_with(
                ["/fixed/gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets",
                 f"--control-directory={control}"], stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
            )
            self.assertEqual(control.stat().st_mode & 0o777, 0o700)
            context.ready.assert_called_once_with("/fixed/gdbus")
            context.process.stdin.write.assert_called_once_with(b"wobbegong-disposable-custody-password\n")
            context.process.stdin.close.assert_called_once_with()
            context.process.terminate.assert_called_once_with()
            context.process.wait.assert_called_once_with(timeout=5)
            self.assertEqual(context.output.getvalue(), "")

    def test_child_failed_readiness_case_and_daemon_io_are_redacted_and_cleaned(self):
        for failure, code in (
            ("ready", "NATIVE_DESKTOP_PRIVATE_KEYRING_NOT_READY"),
            ("case", "NATIVE_DESKTOP_CASE_FAILED"),
            ("write", "NATIVE_DESKTOP_PRIVATE_STAGE_FAILED"),
        ):
            with self.subTest(failure=failure), self.child_context() as context:
                if failure == "ready":
                    context.ready.side_effect = None
                    context.ready.return_value = False
                elif failure == "case":
                    context.run.side_effect = [True, False]
                else:
                    context.process.stdin.write.side_effect = OSError("private-daemon-path")
                self.assertEqual(context.invoke(), 1)
                self.assertEqual(context.output.getvalue(), code + "\n")
                self.assertEqual(context.run.call_count, 2 if failure == "case" else 1)
                context.process.terminate.assert_called_once_with()
                context.process.wait.assert_called_once_with(timeout=5)

    def test_child_daemon_cleanup_escalates_only_owned_process_after_timeout(self):
        with self.child_context() as context:
            context.process.wait.side_effect = [subprocess.TimeoutExpired("fixed-daemon", 5), 0]
            self.assertEqual(context.invoke(), 0)
            context.process.terminate.assert_called_once_with()
            context.process.kill.assert_called_once_with()
            self.assertEqual(context.process.wait.call_args_list, [mock.call(timeout=5), mock.call(timeout=5)])

    def test_child_missing_tool_or_invalid_control_does_not_spawn_daemon(self):
        for failure in ("missing", "control"):
            with self.subTest(failure=failure), self.child_context() as context, \
                 mock.patch.object(harness.custody, "_private_directory", return_value=False):
                if failure == "missing":
                    context.which.side_effect = None
                    context.which.return_value = None
                self.assertEqual(context.invoke(), 1)
                context.run.assert_called_once()
                context.popen.assert_not_called()
                context.ready.assert_not_called()
                code = "NATIVE_DESKTOP_REQUIRED_TOOL_MISSING" if failure == "missing" else "NATIVE_DESKTOP_PRIVATE_CONTEXT_REFUSED"
                self.assertEqual(context.output.getvalue(), code + "\n")


@unittest.skipUnless(sys.platform.startswith("linux"), "fixed Linux runner pipe fixtures")
class DesktopHarnessPipeTests(unittest.TestCase):
    # Closed source literals only. All children exit by themselves within three
    # seconds even if a malformed-marker regression stops early termination.
    FIXTURES = {
        "probe-success": "import os; os.write(1, b'NATIVE_DESKTOP_STARTUP_OK\\n')",
        "case-success": (
            "import os; os.write(1, b'NATIVE_DESKTOP_CASE_READY\\n"
            "NATIVE_DESKTOP_CUSTODY_RELEASED\\nNATIVE_DESKTOP_EXPLICIT_UNLOCK_REQUIRED\\n"
            "NATIVE_DESKTOP_CASE_OK\\n')"
        ),
        "zero-tests": "import os; os.write(1, b'running 0 tests\\ntest result: ok. 0 passed; 0 failed; 0 ignored\\n')",
        "missing-marker": "import os; os.write(1, b'private-output-must-not-escape\\n')",
        "nonzero": "import os; os.write(1, b'NATIVE_DESKTOP_STARTUP_OK\\n'); raise SystemExit(7)",
        "duplicate-sleep": (
            "import os, time; os.write(1, b'NATIVE_DESKTOP_CASE_READY\\n"
            "NATIVE_DESKTOP_CASE_READY\\n'); time.sleep(3)"
        ),
    }

    def run_fixture(self, fixture, test):
        command = [str(Path(sys.executable).resolve()), "-I", "-B", "-c", self.FIXTURES[fixture]]
        processes = []
        real_popen = subprocess.Popen

        def spawn(args, **kwargs):
            self.assertEqual(args, command)
            self.assertEqual(kwargs, {
                "cwd": harness.ROOT, "env": {}, "stdin": subprocess.DEVNULL,
                "stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL,
            })
            process = real_popen(args, **kwargs)
            processes.append(process)
            return process

        with mock.patch.object(harness, "_command", return_value=command) as selector, \
             mock.patch.object(harness.subprocess, "Popen", side_effect=spawn), \
             redirect_stdout(io.StringIO()) as output:
            try:
                result = harness._run_test(test, True, {})
                selector.assert_called_once_with(test, True)
                self.assertEqual(len(processes), 1)
                process = processes[0]
                # Inspect before fallback cleanup: the runner itself must close
                # its pipe and reap this direct child, not just arrange an exit.
                self.assertIsNotNone(process.returncode)
                self.assertTrue(process.stdout.closed)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(process.pid, os.WNOHANG)
                return result, output.getvalue(), process.returncode
            finally:
                for process in processes:
                    if process.poll() is None:
                        process.kill()
                    try:
                        process.wait(timeout=5)
                    finally:
                        if process.stdout is not None:
                            process.stdout.close()

    def test_actual_exact_markers_and_zero_exit_succeed(self):
        for fixture, test, expected in (
            ("probe-success", PROBE, PROBE_MARKERS), ("case-success", CASE, CASE_MARKERS),
        ):
            with self.subTest(fixture=fixture):
                passed, output, code = self.run_fixture(fixture, test)
                self.assertTrue(passed)
                self.assertEqual(code, 0)
                self.assertEqual(output, b"\n".join(expected).decode("ascii") + "\n")
                self.assertNotIn("NATIVE_DESKTOP_RUN_OK", output)

    def test_actual_zero_tests_and_missing_marker_refuse_without_echo(self):
        for fixture in ("zero-tests", "missing-marker"):
            with self.subTest(fixture=fixture):
                passed, output, code = self.run_fixture(fixture, PROBE)
                self.assertFalse(passed)
                self.assertEqual(code, 0)
                self.assertEqual(output, "")

    def test_actual_nonzero_exit_with_exact_marker_does_not_publish_success(self):
        passed, output, code = self.run_fixture("nonzero", PROBE)
        self.assertFalse(passed)
        self.assertEqual(code, 7)
        self.assertEqual(output, "")

    def test_actual_duplicate_marker_kills_and_reaps_sleeping_owned_child(self):
        passed, output, code = self.run_fixture("duplicate-sleep", CASE)
        self.assertFalse(passed)
        self.assertEqual(code, -signal.SIGKILL)
        self.assertEqual(output, "NATIVE_DESKTOP_CASE_READY\n")


if __name__ == "__main__":
    unittest.main()
