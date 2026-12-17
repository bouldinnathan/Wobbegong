from __future__ import annotations

from pathlib import Path
import os
import signal
import struct
import tempfile
import types
import unittest
from unittest import mock

from scripts import run_gtk_inherited_display_tests as harness


class Stream:
    def __init__(self, fd: int) -> None:
        self.fd = fd

    def fileno(self) -> int:
        return self.fd


class InheritedDisplayHarnessTests(unittest.TestCase):
    def test_cases_environment_descriptor_and_selector_boundaries(self) -> None:
        self.assertEqual(harness.CASES, (
            "normal", "path-replaced", "missing-fd", "wrong-type", "extra-fd",
            "environment", "negative-selector", "raw-negative-fallback", "stalled"))
        for case in harness.CASES:
            if case == "stalled":
                continue
            value = harness._environment(3, case)
            self.assertEqual(value["WAYLAND_SOCKET"], "-1" if case in ("negative-selector", "raw-negative-fallback") else "3")
            if case == "environment":
                self.assertEqual(value["WAYLAND_DISPLAY"], "forbidden")
            else:
                self.assertNotIn("WAYLAND_DISPLAY", value)
        for descriptor in (True, 2, 64, -1):
            with self.assertRaises(harness.FixtureError):
                harness._environment(descriptor, "normal")
        with self.assertRaises(harness.FixtureError):
            harness._environment(3, "unknown")

    def test_compile_uses_fixed_source_defines_flags_and_no_shell(self) -> None:
        work = Path("/tmp/inherited-work")
        with (
            mock.patch.object(harness.owned, "_prefix", return_value=work),
            mock.patch.object(harness.previous, "_tool", side_effect=[b"-I/fixed -lgtk-4\n", b""]) as tool,
        ):
            binary = harness._compile(work, 413, 17, "normal")
        self.assertEqual(binary, work / "gtk-inherited-probe")
        command = tool.call_args_list[1].args[0]
        self.assertEqual(command[:2], ["/usr/bin/cc", "-std=c11"])
        self.assertIn("-DWBG_PEER=413", command)
        self.assertIn("-DWBG_FD=17", command)
        self.assertIn('-DWBG_SOCKET="/tmp/inherited-work/display/wayland-0"', command)
        self.assertIn("-DWBG_CASE=0", command)
        self.assertEqual(command.count(str(harness.SOURCE)), 1)
        self.assertIn("-isystem", command)
        self.assertNotIn("-c", command)
        self.assertNotIn("shell", tool.call_args_list[1].args)

    def test_compile_distinguishes_raw_negative_case_and_rejects_bad_flags(self) -> None:
        work = Path("/tmp/inherited-work")
        with (
            mock.patch.object(harness.owned, "_prefix"),
            mock.patch.object(harness.previous, "_tool", side_effect=[b"-lgtk-4", b""]) as tool,
        ):
            harness._compile(work, 413, 17, "raw-negative-fallback")
        self.assertIn("-DWBG_CASE=1", tool.call_args_list[1].args[0])
        for flags in (b"", b"x\0y", b"x " * 257, b"-I", b'"unterminated'):
            with self.subTest(flags=flags), mock.patch.object(harness.owned, "_prefix"), \
                    mock.patch.object(harness.previous, "_tool", return_value=flags):
                with self.assertRaises((harness.FixtureError, ValueError)):
                    harness._compile(work, 413, 17, "normal")

    def test_spawn_has_only_numeric_selector_and_intended_inherited_fds(self) -> None:
        binary = Path("/tmp/probe")
        child = object()
        with mock.patch.object(harness.subprocess, "Popen", return_value=child) as popen:
            self.assertIs(harness._spawn(binary, 7, "normal"), child)
            self.assertIs(harness._spawn(binary, 7, "missing-fd"), child)
            self.assertIs(harness._spawn(binary, 7, "extra-fd", 8), child)
        ordinary, missing, extra = popen.call_args_list
        self.assertEqual(ordinary.args, ([str(binary)],))
        self.assertEqual(ordinary.kwargs["env"], {"WAYLAND_SOCKET": "7", "GSK_RENDERER": "cairo"})
        self.assertEqual(ordinary.kwargs["pass_fds"], (7,))
        self.assertEqual(missing.kwargs["pass_fds"], ())
        self.assertEqual(extra.kwargs["pass_fds"], (7, 8))
        self.assertTrue(ordinary.kwargs["close_fds"])
        self.assertTrue(ordinary.kwargs["start_new_session"])
        self.assertNotIn("shell", ordinary.kwargs)
        for args in ((7, "normal", 8), (7, "extra-fd", 7), (7, "extra-fd", 2)):
            with self.assertRaises(harness.FixtureError):
                harness._spawn(binary, *args)

    def test_observed_accepts_exact_byte_and_rejects_eof_decoy_deadline(self) -> None:
        child = types.SimpleNamespace(stdout=Stream(17))
        with (
            mock.patch.object(harness.time, "monotonic", side_effect=[1.0, 1.0]),
            mock.patch.object(harness.owned, "_observe", return_value=None),
            mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])),
            mock.patch.object(harness.os, "read", return_value=b"O"),
        ):
            harness._observed(child, b"O", 2.0)
        for payload, ready, clock in ((b"", [child.stdout], [1.0]), (b"F", [child.stdout], [1.0]),
                                      (b"OF", [child.stdout], [1.0]),
                                      (b"O", [], [1.0, 2.0]), (b"O", [child.stdout], [2.0]),
                                      (b"O", [child.stdout], [1.0, 2.0])):
            with self.subTest(payload=payload, ready=ready), \
                    mock.patch.object(harness.time, "monotonic", side_effect=clock), \
                    mock.patch.object(harness.owned, "_observe", return_value=None), \
                    mock.patch.object(harness.select, "select", return_value=(ready, [], [])), \
                    mock.patch.object(harness.os, "read", return_value=payload), \
                    self.assertRaises(harness.FixtureError):
                harness._observed(child, b"O", 2.0)
        decoy = Stream(18)
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                mock.patch.object(harness.owned, "_observe", return_value=None), \
                mock.patch.object(harness.select, "select", return_value=([decoy], [], [])), \
                self.assertRaises(harness.FixtureError):
            harness._observed(child, b"O", 2.0, decoy)

    def test_drain_eof_enforces_deadline_and_byte_ceiling(self) -> None:
        class Server:
            def __init__(self, values):
                self.values = iter(values)
                self.timeouts = []
            def settimeout(self, value):
                self.timeouts.append(value)
            def recv(self, _size):
                return next(self.values)

        server = Server([b"buffered", b""])
        with mock.patch.object(harness.time, "monotonic", side_effect=[1.0, 1.1, 1.2, 1.3]):
            harness._drain_eof(server, 2.0)
        self.assertEqual(len(server.timeouts), 2)
        server = Server([b""])
        with mock.patch.object(harness.time, "monotonic", side_effect=[1.0, 2.0]), \
                self.assertRaises(harness.FixtureError):
            harness._drain_eof(server, 2.0)
        server = Server([b"x" * 65536, b"y"])
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                self.assertRaises(harness.FixtureError):
            harness._drain_eof(server, 2.0)
        server = Server([b"unexpected"])
        with mock.patch.object(harness.time, "monotonic", return_value=2.0), \
                mock.patch.object(server, "recv") as recv, \
                self.assertRaises(harness.FixtureError):
            harness._drain_eof(server, 2.0)
        recv.assert_not_called()
        server = Server([])
        server.recv = mock.Mock(side_effect=OSError("closed"))
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                self.assertRaises(OSError):
            harness._drain_eof(server, 2.0)

    def test_run_dispatches_every_case_without_authorizing_a_display(self) -> None:
        prefix = Path("/tmp/weston")
        for case in harness.CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(harness.os, "getuid", return_value=1000), \
                    mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
                    mock.patch.object(harness.tempfile, "mkdtemp", return_value=directory), \
                    mock.patch.object(harness.previous, "_tool", return_value=b"4.0.0\n1.0.0\n"), \
                    mock.patch.object(harness, "_native") as native, \
                    mock.patch.object(harness, "_stalled") as stalled:
                result = harness.run(case, prefix)
            self.assertTrue(result["passed"])
            self.assertFalse(result["production_display_authorized"])
            self.assertEqual(result["inherited_display_adopted"], case in ("normal", "path-replaced"))
            self.assertEqual(result["window_mapped"], case in ("normal", "path-replaced", "raw-negative-fallback"))
            self.assertEqual(result["fallback_demonstrated"], case == "raw-negative-fallback")
            if case == "stalled":
                stalled.assert_called_once()
                native.assert_not_called()
            else:
                native.assert_called_once()
                stalled.assert_not_called()

    def test_native_rejected_cases_finish_with_72_and_always_cleanup(self) -> None:
        class FakeSocket:
            def __init__(self, *_args):
                self.fd = os.open("/dev/null", os.O_RDWR)
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                self.close()
                return False
            def close(self):
                if self.fd is not None:
                    descriptor, self.fd = self.fd, None
                    os.close(descriptor)
            def fileno(self):
                return self.fd
            def settimeout(self, _value):
                pass
            def connect(self, _path):
                pass
            def getsockopt(self, *_args):
                return struct.pack("3i", 701, os.getuid(), os.getgid())
            def bind(self, _path):
                pass
            def listen(self, _value):
                pass
            def setblocking(self, _value):
                pass

        for case in harness.REJECTED:
            compositor = types.SimpleNamespace(pid=701)
            child = object()
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(harness.socket, "socket", side_effect=FakeSocket), \
                    mock.patch.object(harness.subprocess, "Popen", return_value=compositor), \
                    mock.patch.object(harness.owned, "_commands", return_value=([], {})), \
                    mock.patch.object(harness.owned, "_ready"), \
                    mock.patch.object(harness, "_compile", return_value=Path(directory) / "probe"), \
                    mock.patch.object(harness, "_spawn", return_value=child) as spawn, \
                    mock.patch.object(harness.owned, "_observe", return_value=None), \
                    mock.patch.object(harness.previous, "_finish", side_effect=(harness.FixtureError() if case == "missing-fd" else None)) as finish, \
                    mock.patch.object(harness.previous, "_cleanup") as cleanup, \
                    mock.patch.object(harness.time, "monotonic", return_value=1.0):
                if case == "missing-fd":
                    with self.assertRaises(harness.FixtureError):
                        harness._native(Path(directory), Path("/tmp/weston"), case)
                else:
                    harness._native(Path(directory), Path("/tmp/weston"), case)
            spawn.assert_called_once()
            finish.assert_called_once_with(child, 72, 6.0)
            cleanup.assert_called_once_with(child, compositor)

    def test_native_observation_failure_reaches_cleanup_without_finish(self) -> None:
        class FakeSocket:
            def __init__(self, *_args):
                self.fd = os.open("/dev/null", os.O_RDWR)
            def __enter__(self): return self
            def __exit__(self, *_args):
                self.close()
                return False
            def close(self):
                if self.fd is not None:
                    descriptor, self.fd = self.fd, None
                    os.close(descriptor)
            def fileno(self): return self.fd
            def settimeout(self, _value): pass
            def connect(self, _path): pass
            def getsockopt(self, *_args): return struct.pack("3i", 701, os.getuid(), os.getgid())
        child = object()
        compositor = types.SimpleNamespace(pid=701)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(harness.socket, "socket", side_effect=FakeSocket), \
                mock.patch.object(harness.subprocess, "Popen", return_value=compositor), \
                mock.patch.object(harness.owned, "_commands", return_value=([], {})), \
                mock.patch.object(harness.owned, "_ready"), \
                mock.patch.object(harness, "_compile", return_value=Path(directory) / "probe"), \
                mock.patch.object(harness, "_spawn", return_value=child) as spawn, \
                mock.patch.object(harness.owned, "_observe", return_value=None), \
                mock.patch.object(harness, "_observed", side_effect=harness.FixtureError()) as observed, \
                mock.patch.object(harness.previous, "_finish") as finish, \
                mock.patch.object(harness.previous, "_cleanup") as cleanup, \
                self.assertRaises(harness.FixtureError):
            harness._native(Path(directory), Path("/tmp/weston"), "normal")
        spawn.assert_called_once()
        observed.assert_called_once_with(child, b"O", mock.ANY, None)
        finish.assert_not_called()
        cleanup.assert_called_once_with(child, compositor)

    def test_run_refuses_invalid_cases_root_and_signal_handler_without_tools(self) -> None:
        for case, prefix in (("bad", Path("/tmp/weston")), ("normal", None)):
            with self.subTest(case=case), mock.patch.object(harness.subprocess, "Popen") as popen, \
                    mock.patch.object(harness.os, "getuid", return_value=1000):
                with self.assertRaises(harness.FixtureError):
                    harness.run(case, prefix)
                popen.assert_not_called()
        with mock.patch.object(harness.os, "getuid", return_value=0), \
                mock.patch.object(harness.subprocess, "Popen") as popen:
            with self.assertRaises(harness.FixtureError):
                harness.run("normal", Path("/tmp/weston"))
            popen.assert_not_called()
        with mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_IGN), \
                mock.patch.object(harness.os, "getuid", return_value=1000), \
                mock.patch.object(harness.subprocess, "Popen") as popen:
            with self.assertRaises(harness.FixtureError):
                harness.run("normal", Path("/tmp/weston"))
            popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
