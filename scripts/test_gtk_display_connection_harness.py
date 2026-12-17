from __future__ import annotations

import io
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from scripts import run_gtk_display_connection_tests as harness


class Pipe:
    def __init__(self, fd: int) -> None:
        self.fd = fd
        self.close = mock.Mock()

    def fileno(self) -> int:
        return self.fd


class GtkDisplayConnectionHarnessTests(unittest.TestCase):
    def test_fixed_cases_and_case_numbers(self) -> None:
        self.assertEqual(
            harness.CASES,
            (
                "normal",
                "wrong-peer",
                "two-displays",
                "display-close",
                "path-replaced",
                "stalled",
                "environment",
            ),
        )
        self.assertEqual(
            harness.CASE_NUMBER,
            {"wrong-peer": 1, "two-displays": 2, "display-close": 3},
        )
        self.assertEqual(
            harness.SOURCE,
            harness.ROOT / "testing/gtk_display_connection/probe.c",
        )

    def test_compile_uses_fixed_source_defines_and_compiler_without_shell(self) -> None:
        work = Path("/tmp/fixed-gtk-work")
        endpoint = work / "display/wayland-0"
        with (
            mock.patch.object(harness.owned, "_prefix", return_value=work) as prefix,
            mock.patch.object(
                harness, "_tool", side_effect=[b"-I/fixed/include -lgtk-4\n", b""]
            ) as tool,
        ):
            binary = harness._compile(work, endpoint, 413, "display-close")
        self.assertEqual(binary, work / "gtk-display-probe")
        prefix.assert_called_once_with(str(work))
        self.assertEqual(
            tool.call_args_list[0].args,
            (
                [
                    "/usr/bin/pkg-config",
                    "--cflags",
                    "--libs",
                    "gtk4",
                    "wayland-client",
                ],
                work,
                "compiler-flags",
            ),
        )
        command, command_work, name = tool.call_args_list[1].args
        self.assertEqual(command[0], "/usr/bin/cc")
        self.assertEqual(command_work, work)
        self.assertEqual(name, "compile-output")
        self.assertIn(f'-DWBG_SOCKET="{endpoint}"', command)
        self.assertIn("-DWBG_PEER=413", command)
        self.assertIn("-DWBG_CASE=3", command)
        self.assertEqual(command.count(str(harness.SOURCE)), 1)
        self.assertEqual(command[-3:], ["-isystem", "/fixed/include", "-lgtk-4"])
        self.assertNotIn("sh", command)
        self.assertNotIn("-c", command)

    def test_compile_rejects_case_peer_endpoint_and_flag_bounds(self) -> None:
        work = Path("/tmp/fixed-gtk-work")
        endpoint = work / "display/wayland-0"
        invalid = [
            (work, endpoint, 1, "normal"),
            (work, endpoint, 2**31, "normal"),
            (work, endpoint, True, "normal"),
            (work, work / "wayland-0", 2, "normal"),
            (work, endpoint, 2, "unknown"),
        ]
        for args in invalid:
            with self.subTest(args=args), mock.patch.object(harness, "_tool") as tool:
                with self.assertRaises(harness.FixtureError):
                    harness._compile(*args)
                tool.assert_not_called()

        bad_flags = [b"", b"\xff", b"x\0y", b"x " * 257, b"x" * 4097, b"-I", b'"unterminated']
        for flags in bad_flags:
            with (
                self.subTest(length=len(flags)),
                mock.patch.object(harness.owned, "_prefix", return_value=work),
                mock.patch.object(harness, "_tool", return_value=flags),
                self.assertRaises(harness.FixtureError),
            ):
                harness._compile(work, endpoint, 2, "normal")

    def test_compile_refuses_invalid_work_prefix(self) -> None:
        work = Path("/tmp/fixed-gtk-work")
        with (
            mock.patch.object(
                harness.owned, "_prefix", side_effect=harness.FixtureError()
            ) as prefix,
            mock.patch.object(harness, "_tool") as tool,
            self.assertRaises(harness.FixtureError),
        ):
            harness._compile(work, work / "display/wayland-0", 2, "normal")
        prefix.assert_called_once_with(str(work))
        tool.assert_not_called()

    def test_tool_is_bounded_isolated_and_always_stopped(self) -> None:
        child = types.SimpleNamespace(pid=71)
        command = ["/usr/bin/pkg-config", "--version"]
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            with (
                mock.patch.object(subprocess, "Popen", return_value=child) as popen,
                mock.patch.object(harness.owned, "_observe", return_value=object()),
                mock.patch.object(harness.connection, "_status") as status,
                mock.patch.object(harness.owned, "_stop") as stop,
            ):
                self.assertEqual(harness._tool(command, work, "output"), b"")
            call = popen.call_args
            self.assertEqual(call.args, (command,))
            self.assertEqual(call.kwargs["env"], {"PATH": "/usr/bin"})
            self.assertEqual(call.kwargs["cwd"], harness.ROOT)
            self.assertIs(call.kwargs["stdin"], subprocess.DEVNULL)
            self.assertIs(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertTrue(call.kwargs["close_fds"])
            self.assertTrue(call.kwargs["start_new_session"])
            self.assertNotIn("shell", call.kwargs)
            status.assert_called_once()
            stop.assert_called_once_with(child)
            mode = (work / "output").stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_tool_rejects_live_and_terminal_deadlines_and_output_bounds(self) -> None:
        for outcome, now, size in [
            (None, 40.0, 0),
            (object(), 40.0, 0),
            (None, 10.0, 1024 * 1024 + 1),
            (object(), 10.0, 1024 * 1024 + 1),
        ]:
            child = types.SimpleNamespace(pid=71)
            with self.subTest(live=outcome is None, now=now, size=size), \
                    tempfile.TemporaryDirectory() as temporary:
                with (
                    mock.patch.object(subprocess, "Popen", return_value=child),
                    mock.patch.object(harness.owned, "_observe", return_value=outcome),
                    mock.patch.object(harness.connection, "_status"),
                    mock.patch.object(harness.time, "monotonic", side_effect=[10.0, now]),
                    mock.patch.object(harness.os, "fstat", return_value=types.SimpleNamespace(st_size=size)),
                    mock.patch.object(harness.owned, "_stop") as stop,
                    self.assertRaises(harness.FixtureError),
                ):
                    harness._tool(["/usr/bin/cc"], Path(temporary), "output")
                stop.assert_called_once_with(child)

    def test_spawn_has_no_arguments_or_environment_except_negative_case(self) -> None:
        binary = Path("/tmp/fixed-gtk-probe")
        child = object()
        with mock.patch.object(subprocess, "Popen", return_value=child) as popen:
            self.assertIs(harness._spawn(binary, "normal"), child)
            self.assertIs(harness._spawn(binary, "environment"), child)
            with self.assertRaises(harness.FixtureError):
                harness._spawn(binary, "unknown")
        ordinary, negative = popen.call_args_list
        self.assertEqual(ordinary.args, ([str(binary)],))
        self.assertEqual(ordinary.kwargs["cwd"], "/")
        self.assertEqual(ordinary.kwargs["env"], {})
        self.assertIs(ordinary.kwargs["stdin"], subprocess.PIPE)
        self.assertIs(ordinary.kwargs["stdout"], subprocess.PIPE)
        self.assertIs(ordinary.kwargs["stderr"], subprocess.DEVNULL)
        self.assertTrue(ordinary.kwargs["close_fds"])
        self.assertTrue(ordinary.kwargs["start_new_session"])
        self.assertEqual(ordinary.kwargs["bufsize"], 0)
        self.assertEqual(negative.args, ([str(binary)],))
        self.assertEqual(negative.kwargs["env"], {"WAYLAND_DISPLAY": "invalid"})
        for key, value in ordinary.kwargs.items():
            if key != "env":
                self.assertEqual(negative.kwargs[key], value)

    def test_observed_accepts_only_one_exact_byte_while_child_is_live(self) -> None:
        child = types.SimpleNamespace(stdout=Pipe(17))
        with (
            mock.patch.object(harness.time, "monotonic", return_value=1.0),
            mock.patch.object(harness.owned, "_observe", return_value=None),
            mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])),
            mock.patch.object(harness.os, "read", return_value=b"O") as read,
        ):
            harness._observed(child, 2.0)
        read.assert_called_once_with(17, 2)

        for payload, outcome, now in [
            (b"", None, 1.0),
            (b"X", None, 1.0),
            (b"OO", None, 1.0),
            (b"O", object(), 1.0),
            (b"O", None, 2.0),
        ]:
            with (
                self.subTest(payload=payload, outcome=outcome),
                mock.patch.object(harness.time, "monotonic", return_value=now),
                mock.patch.object(harness.owned, "_observe", return_value=outcome),
                mock.patch.object(
                    harness.select, "select", return_value=([child.stdout], [], [])
                ),
                mock.patch.object(harness.os, "read", return_value=payload),
                self.assertRaises(harness.FixtureError),
                ):
                    harness._observed(child, 2.0)

        with (
            mock.patch.object(harness.time, "monotonic", side_effect=[1.0, 2.0]),
            mock.patch.object(harness.owned, "_observe", return_value=None),
            mock.patch.object(
                harness.select, "select", return_value=([child.stdout], [], [])
            ),
            mock.patch.object(harness.os, "read", return_value=b"O"),
            self.assertRaises(harness.FixtureError),
        ):
            harness._observed(child, 2.0)

    def test_finish_requires_exact_status_then_stdout_eof(self) -> None:
        child = types.SimpleNamespace(stdout=Pipe(18))
        with (
            mock.patch.object(harness.connection, "_status") as status,
            mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])),
            mock.patch.object(harness.os, "read", return_value=b""),
            mock.patch.object(harness.time, "monotonic", side_effect=[1.0, 1.0, 1.0]),
        ):
            harness._finish(child, -signal.SIGKILL, 9.0)
        status.assert_called_once_with(child, -signal.SIGKILL, 9.0)

        for ready, payload in [([], b""), ([child.stdout], b"X")]:
            with (
                self.subTest(ready=bool(ready), payload=payload),
                mock.patch.object(harness.connection, "_status"),
                mock.patch.object(harness.select, "select", return_value=(ready, [], [])),
                mock.patch.object(harness.os, "read", return_value=payload),
                mock.patch.object(harness.time, "monotonic", return_value=1.0),
                self.assertRaises(harness.FixtureError),
            ):
                harness._finish(child, 0, 9.0)

        status = mock.Mock()
        with (
            mock.patch.object(harness.connection, "_status", status),
            mock.patch.object(harness.time, "monotonic", return_value=9.0),
            self.assertRaises(harness.FixtureError),
        ):
            harness._finish(child, 0, 9.0)
        status.assert_not_called()

        for times, label in [([1.0, 9.0], "after-status"), ([1.0, 1.0, 9.0], "after-eof")]:
            with (
                self.subTest(label=label),
                mock.patch.object(harness.connection, "_status"),
                mock.patch.object(
                    harness.select, "select", return_value=([child.stdout], [], [])
                ),
                mock.patch.object(harness.os, "read", return_value=b""),
                mock.patch.object(harness.time, "monotonic", side_effect=times),
                self.assertRaises(harness.FixtureError),
            ):
                harness._finish(child, 0, 9.0)

    def test_limits_require_live_child_and_exact_hard_caps(self) -> None:
        child = types.SimpleNamespace(pid=919)
        caps = {
            resource.RLIMIT_CORE: 0,
            resource.RLIMIT_CPU: 2,
            resource.RLIMIT_AS: 1024 * 1024 * 1024,
            resource.RLIMIT_NOFILE: 128,
        }
        with (
            mock.patch.object(harness.owned, "_observe", return_value=None),
            mock.patch.object(
                harness.resource, "prlimit", side_effect=lambda _pid, kind: (caps[kind], caps[kind])
            ) as prlimit,
        ):
            harness._limits(child)
        self.assertEqual(prlimit.call_count, 4)

        for outcome, limits in [(object(), (0, 0)), (None, (3, 3)), (None, (1, 2))]:
            with (
                self.subTest(outcome=outcome, limits=limits),
                mock.patch.object(harness.owned, "_observe", return_value=outcome),
                mock.patch.object(harness.resource, "prlimit", return_value=limits),
                self.assertRaises(harness.FixtureError),
            ):
                harness._limits(child)

    def test_cleanup_closes_both_pipes_even_when_pair_cleanup_or_stdin_fails(self) -> None:
        for pair_error, stdin_error in [(True, False), (False, True)]:
            stdin = Pipe(20)
            stdout = Pipe(21)
            if stdin_error:
                stdin.close.side_effect = OSError("fixed close failure")
            child = types.SimpleNamespace(stdin=stdin, stdout=stdout)
            compositor = object()
            effect = OSError("fixed pair failure") if pair_error else None
            with (
                self.subTest(pair_error=pair_error, stdin_error=stdin_error),
                mock.patch.object(harness.connection, "_stop_pair", side_effect=effect) as stop,
                self.assertRaises(OSError),
            ):
                harness._cleanup(child, compositor)
            stop.assert_called_once_with(child, compositor)
            stdin.close.assert_called_once_with()
            stdout.close.assert_called_once_with()

    def test_stop_pair_attempts_compositor_after_child_stop_error(self) -> None:
        child = object()
        compositor = object()
        with (
            mock.patch.object(
                harness.owned,
                "_stop",
                side_effect=[OSError("fixed child stop failure"), None],
            ) as stop,
            self.assertRaises(OSError),
        ):
            harness.connection._stop_pair(child, compositor)
        self.assertEqual(stop.call_args_list, [mock.call(child), mock.call(compositor)])

    def test_native_flow_observes_then_writes_exact_continue_and_checks_exit(self) -> None:
        compositor = types.SimpleNamespace(pid=733)
        child = types.SimpleNamespace(stdin=Pipe(22), stdout=Pipe(23))
        decoy = mock.MagicMock()
        socket_context = mock.MagicMock()
        socket_context.__enter__.return_value = decoy
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            prefix = Path("/fixed/weston")
            binary = work / "gtk-display-probe"
            with (
                mock.patch.object(harness.socket, "socket", return_value=socket_context),
                mock.patch.object(
                    harness.owned, "_commands", return_value=(["weston"], {"X": "fixed"})
                ),
                mock.patch.object(subprocess, "Popen", return_value=compositor) as popen,
                mock.patch.object(harness.owned, "_ready") as ready,
                mock.patch.object(harness, "_compile", return_value=binary) as compile_fixture,
                mock.patch.object(harness.owned, "_observe", return_value=None),
                mock.patch.object(harness, "_spawn", return_value=child) as spawn,
                mock.patch.object(harness, "_observed") as observed,
                mock.patch.object(harness, "_limits") as limits,
                mock.patch.object(harness.os, "write", return_value=1) as write,
                mock.patch.object(harness, "_finish") as finish,
                mock.patch.object(harness, "_cleanup") as cleanup,
                mock.patch.object(harness.time, "monotonic", return_value=10.0),
            ):
                harness._native(work, prefix, "normal")
            self.assertEqual(popen.call_args.args, (["weston"],))
            self.assertEqual(popen.call_args.kwargs["env"], {"X": "fixed"})
            self.assertTrue(popen.call_args.kwargs["close_fds"])
            self.assertTrue(popen.call_args.kwargs["start_new_session"])
            ready.assert_called_once_with(compositor, work / "display/wayland-0", 15.0)
            compile_fixture.assert_called_once_with(
                work, work / "display/wayland-0", compositor.pid, "normal"
            )
            spawn.assert_called_once_with(binary, "normal")
            observed.assert_called_once_with(child, 15.0)
            limits.assert_called_once_with(child)
            write.assert_called_once_with(22, b"C")
            child.stdin.close.assert_called_once_with()
            finish.assert_called_once_with(child, 0, 15.0)
            cleanup.assert_called_once_with(child, compositor)

    def test_stall_dwell_starts_after_protocol_output_and_keeps_outer_deadline(self) -> None:
        for output_time, succeeds in [(2.5, True), (4.5, False)]:
            clock = [0.0]
            child = types.SimpleNamespace(pid=733, stdin=Pipe(30), stdout=Pipe(31))
            server = mock.MagicMock()
            stream = mock.MagicMock()
            server.accept.return_value = (stream, None)
            stream.__enter__.return_value = stream
            def received(_limit):
                clock[0] = output_time
                return b"fixed-public-request"
            stream.recv.side_effect = received
            context = mock.MagicMock()
            context.__enter__.return_value = server
            def waited(*_args):
                clock[0] += 0.1
                return ([], [], [])
            with self.subTest(output_time=output_time), \
                    tempfile.TemporaryDirectory() as temporary:
                with (
                    mock.patch.object(harness.socket, "socket", return_value=context),
                    mock.patch.object(harness, "_compile", return_value=Path("/fixed/probe")),
                    mock.patch.object(harness, "_spawn", return_value=child),
                    mock.patch.object(harness.time, "monotonic", side_effect=lambda: clock[0]),
                    mock.patch.object(harness.owned, "_observe", return_value=None),
                    mock.patch.object(harness.select, "select", side_effect=waited),
                    mock.patch.object(harness, "_limits"),
                    mock.patch.object(harness.os, "kill") as kill,
                    mock.patch.object(harness, "_finish") as finish,
                    mock.patch.object(harness, "_cleanup") as cleanup,
                ):
                    if succeeds:
                        harness._stalled(Path(temporary))
                        self.assertGreaterEqual(clock[0], output_time + 1)
                        self.assertLess(clock[0], 5)
                        kill.assert_called_once_with(child.pid, signal.SIGKILL)
                        finish.assert_called_once_with(child, -signal.SIGKILL, 5.0)
                    else:
                        with self.assertRaises(harness.FixtureError):
                            harness._stalled(Path(temporary))
                        kill.assert_not_called()
                        finish.assert_not_called()
                    cleanup.assert_called_once_with(child, None)

    def test_run_rejects_admission_before_temporary_directory_or_native_work(self) -> None:
        with (
            mock.patch.object(harness.tempfile, "mkdtemp") as temporary,
            mock.patch.object(harness, "_native") as native,
            mock.patch.object(harness, "_stalled") as stalled,
        ):
            for platform, uid, disposition, case, prefix in [
                ("darwin", 1000, signal.SIG_DFL, "normal", Path("/fixed")),
                ("linux", 0, signal.SIG_DFL, "normal", Path("/fixed")),
                ("linux", 1000, signal.SIG_IGN, "normal", Path("/fixed")),
                ("linux", 1000, signal.SIG_DFL, "unknown", Path("/fixed")),
                ("linux", 1000, signal.SIG_DFL, "normal", None),
            ]:
                with (
                    self.subTest(platform=platform, uid=uid, case=case),
                    mock.patch.object(harness.sys, "platform", platform),
                    mock.patch.object(harness.os, "getuid", return_value=uid),
                    mock.patch.object(harness.signal, "getsignal", return_value=disposition),
                    self.assertRaises(harness.FixtureError),
                ):
                    harness.run(case, prefix)
            temporary.assert_not_called()
            native.assert_not_called()
            stalled.assert_not_called()

    def test_run_has_fixed_content_free_nonproduction_results(self) -> None:
        prefix = Path("/fixed/weston")
        with (
            mock.patch.object(harness.sys, "platform", "linux"),
            mock.patch.object(harness.os, "getuid", return_value=1000),
            mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL),
            mock.patch.object(
                harness.tempfile, "mkdtemp", return_value="/tmp/fixed-gtk-work"
            ),
            mock.patch.object(harness, "_native") as native,
            mock.patch.object(harness, "_stalled") as stalled,
        ):
            normal = harness.run("normal", prefix)
            stalled_result = harness.run("stalled", None)
        self.assertEqual(
            normal,
            {
                "case": "normal",
                "passed": True,
                "gtk_connection_observed": True,
                "window_mapped": False,
                "production_display_authorized": False,
            },
        )
        self.assertEqual(
            stalled_result,
            {
                "case": "stalled",
                "passed": True,
                "gtk_connection_observed": False,
                "window_mapped": False,
                "production_display_authorized": False,
            },
        )
        native.assert_called_once_with(Path("/tmp/fixed-gtk-work"), prefix, "normal")
        stalled.assert_called_once_with(Path("/tmp/fixed-gtk-work"))
        for result in [normal, stalled_result]:
            self.assertNotIn("path", result)
            self.assertNotIn("output", result)
            self.assertNotIn("content", result)

    def test_main_emits_only_fixed_success_or_failure_json(self) -> None:
        success = {
            "case": "normal",
            "passed": True,
            "gtk_connection_observed": True,
            "window_mapped": False,
            "production_display_authorized": False,
        }
        with (
            mock.patch.object(harness.sys, "argv", ["runner", "--case", "normal"]),
            mock.patch.object(harness, "run", return_value=success),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(harness.main(), 0)
            self.assertEqual(output.getvalue(), json.dumps(success, sort_keys=True) + "\n")
        with (
            mock.patch.object(harness.sys, "argv", ["runner", "--case", "normal"]),
            mock.patch.object(harness, "run", side_effect=harness.FixtureError()),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(harness.main(), 1)
            self.assertEqual(
                output.getvalue(),
                json.dumps(
                    {
                        "case": "normal",
                        "passed": False,
                        "production_display_authorized": False,
                    },
                    sort_keys=True,
                )
                + "\n",
            )


if __name__ == "__main__":
    unittest.main()
