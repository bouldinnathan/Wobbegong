from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from scripts import run_gtk_owned_display_tests as harness


class Stream:
    def __init__(self, fd: int) -> None:
        self.fd = fd

    def fileno(self) -> int:
        return self.fd


def private_build(root: Path) -> None:
    for relative in (
        "gtk-4.22.4/gdk/wayland/gdkwaylanddisplay.h",
        "gtk-4.22.4/gsk/gskrenderer.h",
        "build-isolated/gdk/gdkconfig.h",
        "build-isolated/gtk/libgtk-4.so.1.2200.4",
    ):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.touch()


class OwnedDisplayHarnessTests(unittest.TestCase):
    def test_cases_entry_environment_and_case_numbers_are_exact(self) -> None:
        self.assertEqual(
            harness.CASES,
            (
                "normal",
                "path-replaced",
                "missing-fd",
                "extra-fd",
                "environment",
                "wrong-peer",
                "api-pipe",
                "api-datagram",
                "api-unconnected",
                "api-negative",
                "api-closed",
                "reentrant-close",
                "peer-eof",
                "stalled",
                "cairo-normal",
                "cairo-path-replaced",
                "cairo-rerealize",
                "cairo-popover",
                "cairo-late",
                "cairo-closed",
                "cairo-second-window",
                "cairo-ref-control",
                "cairo-ref-surface-close",
                "cairo-ref-display-close",
            ),
        )
        self.assertEqual(
            harness.GUARD_REFUSALS,
            ("missing-fd", "extra-fd", "environment", "wrong-peer"),
        )
        self.assertEqual(
            harness.API_REFUSALS,
            (
                "api-pipe",
                "api-datagram",
                "api-unconnected",
                "api-negative",
                "api-closed",
                "reentrant-close",
                "peer-eof",
                "cairo-closed",
            ),
        )
        for case in harness.CASES:
            with self.subTest(case=case):
                expected = {"WAYLAND_SOCKET": "17"} if case == "environment" else {}
                self.assertEqual(harness._entry(17, case), expected)
        self.assertEqual(
            harness.CASE_NUMBER,
            {
                "api-negative": 1,
                "api-closed": 2,
                "api-pipe": 3,
                "api-datagram": 3,
                "api-unconnected": 3,
                "reentrant-close": 4,
                "peer-eof": 5,
                "cairo-normal": 6,
                "cairo-path-replaced": 6,
                "cairo-rerealize": 7,
                "cairo-popover": 8,
                "cairo-late": 9,
                "cairo-closed": 10,
                "cairo-second-window": 11,
                "cairo-ref-control": 12,
                "cairo-ref-surface-close": 13,
                "cairo-ref-display-close": 14,
            },
        )
        cairo_mapped = (
            "cairo-normal", "cairo-path-replaced", "cairo-rerealize",
            "cairo-popover", "cairo-late", "cairo-second-window",
        )
        self.assertEqual(harness.CAIRO_MAPPED_CASES, cairo_mapped)
        references = ("cairo-ref-control", "cairo-ref-surface-close", "cairo-ref-display-close")
        self.assertEqual(harness.CAIRO_REFERENCE_CASES, references)
        self.assertEqual(harness.MAPPED_CASES, ("normal", "path-replaced", *cairo_mapped))
        self.assertEqual(harness.PATH_CASES, ("path-replaced", "cairo-path-replaced"))
        for case in references:
            self.assertNotIn(case, harness.MAPPED_CASES)
            self.assertNotIn(case, harness.API_REFUSALS)
        self.assertEqual(harness.PHASES, {
            b"": "ENTRY", b"I": "INITIALIZING", b"IA": "CONSTRUCTED",
            b"IAW": "WINDOW_CONFIGURED", b"IAWM": "MAPPED", b"IAWMO": "ACKNOWLEDGED",
            b"IAWMOT": "TEARDOWN_COMPLETE", b"IR": "API_REFUSED",
            b"IAQ": "RENDERER_CHECKED", b"IAQT": "RENDERER_TEARDOWN_COMPLETE",
        })
        for descriptor in (True, False, -1, 0, 2, 64, 1.0, "3"):
            with self.subTest(descriptor=descriptor), self.assertRaises(harness.FixtureError):
                harness._entry(descriptor, "normal")
        with self.assertRaises(harness.FixtureError):
            harness._entry(3, "unknown")

    def test_build_requires_exact_private_build_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private_build(root)
            with mock.patch.object(harness.owned, "_prefix", return_value=root) as prefix:
                self.assertEqual(
                    harness._build(root),
                    (root / "gtk-4.22.4", root / "build-isolated"),
                )
            prefix.assert_called_once_with(str(root))
            for relative in (
                "gtk-4.22.4/gdk/wayland/gdkwaylanddisplay.h",
                "gtk-4.22.4/gsk/gskrenderer.h",
                "build-isolated/gdk/gdkconfig.h",
                "build-isolated/gtk/libgtk-4.so.1.2200.4",
            ):
                target = root / relative
                target.unlink()
                with mock.patch.object(harness.owned, "_prefix", return_value=root), \
                        self.assertRaises(harness.FixtureError):
                    harness._build(root)
                target.touch()

    def test_compile_selects_private_gtk_and_removes_system_gtk_link_flag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "gtk"
            work = Path(directory) / "work"
            root.mkdir()
            work.mkdir()
            private_build(root)
            with (
                mock.patch.object(harness.owned, "_prefix", return_value=work),
                mock.patch.object(
                    harness.previous,
                    "_tool",
                    side_effect=[b"-I/fixed -pthread -lgtk-4 -lwayland-client\n", b""],
                ) as tool,
            ):
                binary = harness._compile(work, 413, 17, "api-negative", root)
        self.assertEqual(binary, work / "gtk-owned-probe")
        command = tool.call_args_list[1].args[0]
        self.assertEqual(command[:2], ["/usr/bin/cc", "-std=c11"])
        self.assertIn("-DWBG_PEER=413", command)
        self.assertIn("-DWBG_FD=17", command)
        self.assertIn("-DWBG_CASE=1", command)
        self.assertEqual(command.count(str(harness.SOURCE)), 1)
        self.assertIn(str(root / "build-isolated/gtk/libgtk-4.so.1.2200.4"), command)
        self.assertIn(
            f"-Wl,--disable-new-dtags,-rpath,{root / 'build-isolated/gtk'}",
            command,
        )
        self.assertNotIn("-lgtk-4", command)
        self.assertNotIn("shell", tool.call_args_list[1].args)

    def test_compile_refuses_unbounded_malformed_or_ambiguous_flags(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "gtk"
            work = Path(directory) / "work"
            root.mkdir()
            work.mkdir()
            private_build(root)
            for flags in (
                b"",
                b"-lwayland-client",
                b"-lgtk-4 -lgtk-4",
                b"-lgtk-4 x\0y",
                b"-lgtk-4 " + b"x " * 256,
                b"-lgtk-4 -I",
                b"-lgtk-4 \"unterminated",
                b"-lgtk-4 -l:libgtk-4.so",
                b"-lgtk-4 /usr/lib/libgtk-4.so",
                b"-lgtk-4 -Wl,-lgtk-4",
                b"-lgtk-4 -L/unreviewed",
                b"-lgtk-4 -Xlinker /usr/lib/libgtk-4.so",
                b"-lgtk-4 @response-file",
                b"-lgtk-4 -include/unreviewed.h",
            ):
                with self.subTest(flags=flags), \
                        mock.patch.object(harness.owned, "_prefix"), \
                        mock.patch.object(harness.previous, "_tool", return_value=flags), \
                        self.assertRaises(harness.FixtureError):
                    harness._compile(work, 413, 17, "normal", root)
            for peer in (True, 1, 2**31, "3"):
                with self.subTest(peer=peer), \
                        mock.patch.object(harness.owned, "_prefix"), \
                        self.assertRaises(harness.FixtureError):
                    harness._compile(work, peer, 17, "normal", root)

    def test_cairo_cases_compile_fixed_numbers_without_a_renderer_environment(self) -> None:
        cases = (
            ("cairo-normal", 6), ("cairo-path-replaced", 6), ("cairo-rerealize", 7),
            ("cairo-popover", 8), ("cairo-late", 9), ("cairo-closed", 10),
            ("cairo-second-window", 11),
            ("cairo-ref-control", 12), ("cairo-ref-surface-close", 13),
            ("cairo-ref-display-close", 14),
        )
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            source, build = work / "source", work / "build"
            for case, number in cases:
                with self.subTest(case=case), \
                        mock.patch.object(harness.owned, "_prefix"), \
                        mock.patch.object(harness, "_build", return_value=(source, build)), \
                        mock.patch.object(harness.previous, "_tool", side_effect=[
                            b"-lgtk-4 -lwayland-client -pthread", b"",
                        ]) as tool, \
                        mock.patch.object(harness.subprocess, "Popen") as popen:
                    binary = harness._compile(work, 413, 17, case, work)
                    harness._spawn(binary, 17, case)
                command = tool.call_args_list[1].args[0]
                self.assertEqual(
                    [flag for flag in command if flag.startswith("-DWBG_")],
                    ["-DWBG_PEER=413", "-DWBG_FD=17", f"-DWBG_CASE={number}"],
                )
                self.assertEqual(command.count(str(harness.SOURCE)), 1)
                self.assertEqual(command.count(str(build / "gtk/libgtk-4.so.1.2200.4")), 1)
                self.assertNotIn("-lgtk-4", command)
                self.assertEqual(popen.call_args.args, ([str(binary)],))
                self.assertEqual(popen.call_args.kwargs["env"], {})
                self.assertEqual(popen.call_args.kwargs["pass_fds"], (17,))
                self.assertTrue(popen.call_args.kwargs["close_fds"])
                self.assertTrue(popen.call_args.kwargs["start_new_session"])
                self.assertEqual(popen.call_args.kwargs["cwd"], "/")
                self.assertIs(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)

    def test_spawn_has_no_arguments_empty_environment_and_only_selected_fds(self) -> None:
        child = object()
        binary = Path("/tmp/private-owned-probe")
        with mock.patch.object(harness.subprocess, "Popen", return_value=child) as popen:
            self.assertIs(harness._spawn(binary, 7, "normal"), child)
            self.assertIs(harness._spawn(binary, 7, "missing-fd"), child)
            self.assertIs(harness._spawn(binary, 7, "extra-fd", 8), child)
            self.assertIs(harness._spawn(binary, 7, "environment"), child)
        normal, missing, extra, environment = popen.call_args_list
        self.assertEqual(normal.args, ([str(binary)],))
        self.assertEqual(normal.kwargs["env"], {})
        self.assertEqual(normal.kwargs["pass_fds"], (7,))
        self.assertEqual(missing.kwargs["pass_fds"], ())
        self.assertEqual(extra.kwargs["pass_fds"], (7, 8))
        self.assertEqual(environment.kwargs["env"], {"WAYLAND_SOCKET": "7"})
        self.assertEqual(normal.kwargs["cwd"], "/")
        self.assertIs(normal.kwargs["stderr"], harness.subprocess.DEVNULL)
        self.assertIs(normal.kwargs["stdin"], harness.subprocess.PIPE)
        self.assertIs(normal.kwargs["stdout"], harness.subprocess.PIPE)
        self.assertTrue(normal.kwargs["close_fds"])
        self.assertTrue(normal.kwargs["start_new_session"])
        self.assertNotIn("shell", normal.kwargs)
        for args in ((7, "normal", 8), (7, "extra-fd", 7), (7, "extra-fd", 2)):
            with self.subTest(args=args), self.assertRaises(harness.FixtureError):
                harness._spawn(binary, *args)

    def test_progress_accepts_fragmented_or_coalesced_exact_sequences(self) -> None:
        for expected, fragments in (
            (b"I", [b"I"]),
            (b"IR", [b"I", b"R"]),
            (b"IR", [b"IR"]),
            (b"IAWMO", [b"I", b"A", b"W", b"M", b"O"]),
            (b"IAWMO", [b"IA", b"WMO"]),
            (b"IAWMOT", [b"IAWMOT"]),
            (b"IAWMOT", [b"I", b"AW", b"M", b"OT"]),
            (b"IAQ", [b"I", b"A", b"Q"]),
            (b"IAQ", [b"IAQ"]),
            (b"IAQT", [b"IAQT"]),
            (b"IAQT", [b"I", b"AQ", b"T"]),
        ):
            with self.subTest(expected=expected, fragments=fragments):
                progress = harness.Progress()
                for fragment in fragments:
                    progress.feed(fragment, expected)
                self.assertEqual(progress.data, expected)
                self.assertEqual(progress.phase, harness.PHASES[expected])

    def test_progress_rejects_reordered_duplicate_trailing_and_wrong_grammar(self) -> None:
        for expected in (b"", b"R", b"O", b"IA", b"IAWM", b"IAWMOTX"):
            with self.subTest(expected=expected), self.assertRaises(harness.FixtureError):
                harness.Progress().feed(b"I", expected)
        for payload in (b"", b"A", b"II", b"IW", b"IAM", b"IAWW", b"IAWMOOT", b"IAWMOTX"):
            with self.subTest(payload=payload), self.assertRaises(harness.ObservationError) as caught:
                harness.Progress().feed(payload, b"IAWMOT")
            self.assertEqual(caught.exception.phase, "ENTRY")
            self.assertEqual(caught.exception.terminal, "OUTPUT_INVALID")
        progress = harness.Progress()
        progress.feed(b"IAWMO", b"IAWMOT")
        with self.assertRaises(harness.ObservationError) as caught:
            progress.feed(b"OT", b"IAWMOT")
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "OUTPUT_INVALID")

    def test_observed_reads_fragmented_and_coalesced_sequences(self) -> None:
        child = types.SimpleNamespace(stdout=Stream(17))
        for payloads in ([b"I", b"A", b"W", b"M", b"O"], [b"IA", b"WMO"], [b"IAWMO"]):
            with self.subTest(payloads=payloads), \
                    mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                    mock.patch.object(harness.owned, "_observe", return_value=None), \
                    mock.patch.object(
                        harness.select, "select", return_value=([child.stdout], [], [])
                    ), mock.patch.object(harness.os, "read", side_effect=payloads):
                progress = harness._observed(child, b"IAWMO", 2.0)
            self.assertEqual(progress.data, b"IAWMO")
            self.assertEqual(progress.phase, "ACKNOWLEDGED")
        progress = harness.Progress()
        progress.feed(b"IAWMO", b"IAWMOT")
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                mock.patch.object(harness.owned, "_observe", return_value=None), \
                mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                mock.patch.object(harness.os, "read", return_value=b"T"):
            returned = harness._observed(child, b"IAWMOT", 2.0, progress=progress)
        self.assertIs(returned, progress)
        self.assertEqual(progress.phase, "TEARDOWN_COMPLETE")

    def test_incomplete_progress_never_passes_on_clean_exit(self) -> None:
        child = types.SimpleNamespace(stdout=Stream(17))
        exited = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        for prefix in (b"", b"I", b"IA", b"IAW", b"IAWM", b"IAWMO"):
            progress = harness.Progress()
            if prefix:
                progress.feed(prefix, b"IAWMOT")
            with self.subTest(prefix=prefix), \
                    mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                    mock.patch.object(harness.select, "select", return_value=([], [], [])), \
                    mock.patch.object(harness.owned, "_observe", return_value=exited), \
                    self.assertRaises(harness.ObservationError) as caught:
                harness._observed(child, b"IAWMOT", 2.0, progress=progress)
            self.assertEqual(caught.exception.phase, harness.PHASES[prefix])
            self.assertEqual(caught.exception.terminal, "EXIT_0")
        progress = harness.Progress()
        progress.feed(b"I", b"IR")
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                mock.patch.object(harness.select, "select", return_value=([], [], [])), \
                mock.patch.object(harness.owned, "_observe", return_value=exited), \
                self.assertRaises(harness.ObservationError) as caught:
            harness._observed(child, b"IR", 2.0, progress=progress)
        self.assertEqual(caught.exception.phase, "INITIALIZING")
        self.assertEqual(caught.exception.terminal, "EXIT_0")

    def test_observed_classifies_deadline_decoy_io_and_drains_before_exit(self) -> None:
        child = types.SimpleNamespace(stdout=Stream(17))
        decoy = Stream(18)
        cases = (
            (2.0, ([], [], []), None, None, "DEADLINE"),
            (1.0, ([decoy], [], []), None, None, "DECOY_ACTIVITY"),
            (1.0, ([child.stdout], [], []), None, OSError("private"), "IO_FAILURE"),
        )
        for clock, ready, status, payload, terminal in cases:
            with self.subTest(terminal=terminal), \
                    mock.patch.object(harness.time, "monotonic", return_value=clock), \
                    mock.patch.object(harness.select, "select", return_value=ready), \
                    mock.patch.object(harness.owned, "_observe", return_value=status), \
                    mock.patch.object(harness.os, "read", side_effect=payload), \
                    self.assertRaises(harness.ObservationError) as caught:
                harness._observed(child, b"I", 2.0, decoy)
            self.assertEqual(caught.exception.phase, "ENTRY")
            self.assertEqual(caught.exception.terminal, terminal)

        # Buffered fixed output is consumed before a terminal child is classified.
        exited = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=71)
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                mock.patch.object(harness.owned, "_observe", return_value=exited), \
                mock.patch.object(harness.os, "read", return_value=b"I"):
            progress = harness._observed(child, b"I", 2.0)
        self.assertEqual(progress.phase, "INITIALIZING")

    def test_release_is_exact_and_deadline_bound_without_releasing_guards(self) -> None:
        child = types.SimpleNamespace(stdin=Stream(19))
        for case in harness.GUARD_REFUSALS:
            with mock.patch.object(harness.os, "write") as write:
                harness._release(child, case, 7.0)
            write.assert_not_called()
        with mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                mock.patch.object(harness.os, "write", return_value=1) as write:
            harness._release(child, "normal", 7.0)
        write.assert_called_once_with(19, b"B")
        with mock.patch.object(harness.time, "monotonic", return_value=7.0), \
                mock.patch.object(harness.os, "write") as write, self.assertRaises(harness.FixtureError):
            harness._release(child, "normal", 7.0)
        write.assert_not_called()
        with mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                mock.patch.object(harness.os, "write", return_value=0), self.assertRaises(harness.FixtureError):
            harness._release(child, "normal", 7.0)

    def test_terminal_and_finish_classify_fixed_status_and_exact_eof(self) -> None:
        def outcome(code, status):
            return types.SimpleNamespace(si_code=code, si_status=status)

        self.assertEqual(harness._terminal(outcome(os.CLD_EXITED, 0)), "EXIT_0")
        for status in (71, 72, 73, 74, 75, 76):
            self.assertEqual(harness._terminal(outcome(os.CLD_EXITED, status)), f"EXIT_{status}")
        self.assertEqual(harness._terminal(outcome(os.CLD_EXITED, 77)), "EXIT_OTHER")
        self.assertEqual(harness._terminal(outcome(os.CLD_KILLED, signal.SIGSEGV)), "SIGSEGV")
        self.assertEqual(harness._terminal(outcome(os.CLD_DUMPED, signal.SIGABRT)), "SIGABRT")
        self.assertEqual(harness._terminal(outcome(os.CLD_KILLED, signal.SIGKILL)), "SIGNAL")
        self.assertEqual(harness._terminal(outcome(999, 0)), "OBSERVATION_UNAVAILABLE")

        child = types.SimpleNamespace(stdout=Stream(17))
        progress = harness.Progress()
        progress.feed(b"IAWMOT", b"IAWMOT")
        with mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                mock.patch.object(harness.owned, "_observe", return_value=outcome(os.CLD_EXITED, 0)), \
                mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                mock.patch.object(harness.os, "read", return_value=b""):
            harness._finish(child, 0, 2.0, progress)
        for terminal_outcome, expected, ready, payload, terminal in (
            (outcome(os.CLD_EXITED, 71), 0, [child.stdout], b"", "EXIT_71"),
            (outcome(os.CLD_DUMPED, signal.SIGABRT), 0, [child.stdout], b"", "SIGABRT"),
            (outcome(os.CLD_KILLED, signal.SIGKILL), -signal.SIGKILL, [], b"", "OUTPUT_EOF"),
            (outcome(os.CLD_EXITED, 0), 0, [child.stdout], b"X", "OUTPUT_INVALID"),
        ):
            with self.subTest(terminal=terminal), \
                    mock.patch.object(harness.time, "monotonic", return_value=1.0), \
                    mock.patch.object(harness.owned, "_observe", return_value=terminal_outcome), \
                    mock.patch.object(harness.select, "select", return_value=(ready, [], [])), \
                    mock.patch.object(harness.os, "read", return_value=payload), \
                    self.assertRaises(harness.ObservationError) as caught:
                harness._finish(child, expected, 2.0, progress)
            self.assertEqual(caught.exception.phase, "TEARDOWN_COMPLETE")
            self.assertEqual(caught.exception.terminal, terminal)

    def test_observation_errors_and_complete_failures_remain_fixed_and_redacted(self) -> None:
        for phase, terminal in (("unknown", "DEADLINE"), ("ENTRY", "private")):
            with self.subTest(phase=phase, terminal=terminal), self.assertRaises(harness.FixtureError):
                harness.ObservationError(phase, terminal)
        child = types.SimpleNamespace(stdin=Stream(19))
        progress = harness.Progress()
        progress.feed(b"IAWMO", b"IAWMO")
        with mock.patch.object(harness.owned, "_observe", side_effect=OSError("private-value")), \
                self.assertRaises(harness.ObservationError) as caught:
            harness._outcome(child, progress)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "OBSERVATION_UNAVAILABLE")
        self.assertNotIn("private-value", str(caught.exception))
        with mock.patch.object(harness, "_observed", return_value=progress), \
                mock.patch.object(harness, "_outcome", return_value=None), \
                mock.patch.object(harness.previous, "_limits", side_effect=OSError("private")), \
                self.assertRaises(harness.ObservationError) as caught:
            harness._complete(child, "normal", 7.0)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "LIMITS_INVALID")
        with mock.patch.object(harness, "_observed", return_value=progress), \
                mock.patch.object(harness, "_outcome", return_value=None), \
                mock.patch.object(harness.previous, "_limits"), \
                mock.patch.object(harness.time, "monotonic", return_value=7.0), \
                self.assertRaises(harness.ObservationError) as caught:
            harness._complete(child, "normal", 7.0)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "DEADLINE")

    def test_complete_reports_observed_status_races_before_fallback_labels(self) -> None:
        child = types.SimpleNamespace(stdin=Stream(19))
        progress = harness.Progress()
        progress.feed(b"IAWMO", b"IAWMO")
        exited = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=71)
        aborted = types.SimpleNamespace(si_code=os.CLD_DUMPED, si_status=signal.SIGABRT)

        with mock.patch.object(harness, "_observed", return_value=progress), \
                mock.patch.object(harness, "_outcome", return_value=exited), \
                mock.patch.object(harness.previous, "_limits") as limits, \
                self.assertRaises(harness.ObservationError) as caught:
            harness._complete(child, "normal", 7.0)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "EXIT_71")
        limits.assert_not_called()

        with mock.patch.object(harness, "_observed", return_value=progress), \
                mock.patch.object(harness, "_outcome", side_effect=[None, aborted]), \
                mock.patch.object(harness.previous, "_limits", side_effect=OSError("private")), \
                self.assertRaises(harness.ObservationError) as caught:
            harness._complete(child, "normal", 7.0)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "SIGABRT")

        with mock.patch.object(harness, "_observed", return_value=progress), \
                mock.patch.object(harness, "_outcome", side_effect=[None, exited]), \
                mock.patch.object(harness.previous, "_limits"), \
                mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                mock.patch.object(harness.os, "write", side_effect=OSError("private")), \
                self.assertRaises(harness.ObservationError) as caught:
            harness._complete(child, "normal", 7.0)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "EXIT_71")

    def test_complete_distinguishes_guard_api_and_full_teardown_sequences(self) -> None:
        child = types.SimpleNamespace(stdin=Stream(19))
        for case in harness.GUARD_REFUSALS:
            with self.subTest(case=case), \
                    mock.patch.object(harness, "_finish") as finish, \
                    mock.patch.object(harness, "_observed") as observed, \
                    mock.patch.object(harness.previous, "_limits") as limits:
                harness._complete(child, case, 7.0)
            finish.assert_called_once()
            self.assertEqual(finish.call_args.args[:3], (child, 72, 7.0))
            self.assertEqual(finish.call_args.args[3].phase, "ENTRY")
            observed.assert_not_called()
            limits.assert_not_called()
        for case, witness in (
            ("normal", b"IAWMO"),
            ("path-replaced", b"IAWMO"),
            ("api-pipe", b"IR"),
            ("peer-eof", b"IR"),
            ("cairo-normal", b"IAWMO"),
            ("cairo-path-replaced", b"IAWMO"),
            ("cairo-rerealize", b"IAWMO"),
            ("cairo-popover", b"IAWMO"),
            ("cairo-late", b"IAWMO"),
            ("cairo-closed", b"IR"),
            ("cairo-second-window", b"IAWMO"),
            ("cairo-ref-control", b"IAQ"),
            ("cairo-ref-surface-close", b"IAQ"),
            ("cairo-ref-display-close", b"IAQ"),
        ):
            child.stdin = Stream(19)
            progress = harness.Progress()
            progress.feed(witness, witness)
            with self.subTest(case=case), \
                    mock.patch.object(harness, "_observed", return_value=progress) as observed, \
                    mock.patch.object(harness, "_outcome", return_value=None) as outcome, \
                    mock.patch.object(harness.previous, "_limits") as limits, \
                    mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                    mock.patch.object(harness.os, "write", return_value=1) as write, \
                    mock.patch.object(child.stdin, "close", create=True) as close, \
                    mock.patch.object(harness, "_finish") as finish:
                harness._complete(child, case, 7.0)
            first = observed.call_args_list[0]
            self.assertEqual(first.args, (child, witness, 7.0, None))
            if witness in (b"IAWMO", b"IAQ"):
                self.assertEqual(len(observed.call_args_list), 2)
                expected_end = b"IAQT" if witness == b"IAQ" else b"IAWMOT"
                self.assertEqual(observed.call_args_list[1].args, (child, expected_end, 7.0, None, progress))
            else:
                self.assertEqual(len(observed.call_args_list), 1)
            outcome.assert_called_once_with(child, progress)
            limits.assert_called_once_with(child)
            write.assert_called_once_with(19, b"C")
            close.assert_called_once_with()
            finish.assert_called_once_with(child, 0, 7.0, progress)
        progress = harness.Progress()
        progress.feed(b"IAWMO", b"IAWMO")
        with mock.patch.object(harness, "_observed", return_value=progress), \
                mock.patch.object(harness, "_outcome", return_value=None), \
                mock.patch.object(harness.previous, "_limits"), \
                mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                mock.patch.object(harness.os, "write", return_value=0), \
                mock.patch.object(child.stdin, "close", create=True) as close, \
                mock.patch.object(harness, "_finish") as finish, \
                self.assertRaises(harness.ObservationError) as caught:
            harness._complete(child, "normal", 7.0)
        self.assertEqual(caught.exception.phase, "ACKNOWLEDGED")
        self.assertEqual(caught.exception.terminal, "IO_FAILURE")
        close.assert_not_called()
        finish.assert_not_called()

    def test_cairo_mapping_cases_require_full_phases_exact_exit_and_eof(self) -> None:
        # Only the fixed byte grammar is synthetic; this is not GTK evidence.
        for case in harness.CAIRO_MAPPED_CASES:
            for label, payloads, status, expected in (
                ("complete", [b"IAWMO", b"T", b""], 0, None),
                ("api-refusal", [b"IR"], 0, "OUTPUT_INVALID"),
                ("reference-result", [b"IAQ"], 0, "OUTPUT_INVALID"),
                ("missing-teardown", [b"IAWMO", b""], 0, "EXIT_0"),
                ("wrong-teardown", [b"IAWMO", b"X"], 0, "OUTPUT_INVALID"),
                ("trailing", [b"IAWMO", b"T", b"X"], 0, "OUTPUT_INVALID"),
                ("wrong-exit", [b"IAWMO", b"T"], 71, "EXIT_71"),
            ):
                child = types.SimpleNamespace(stdin=mock.Mock(), stdout=Stream(17), returncode=None)
                child.stdin.fileno.return_value = 19
                terminal = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=status)
                with self.subTest(case=case, cut=label), \
                        mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                        mock.patch.object(harness.os, "read", side_effect=payloads), \
                        mock.patch.object(harness.os, "write", return_value=1) as write, \
                        mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                        mock.patch.object(harness, "_outcome", side_effect=[None, terminal]), \
                        mock.patch.object(harness.previous, "_limits") as limits:
                    if expected is None:
                        harness._complete(child, case, 7.0)
                    else:
                        with self.assertRaises(harness.ObservationError) as caught:
                            harness._complete(child, case, 7.0)
                        self.assertEqual(caught.exception.terminal, expected)
                if label in ("api-refusal", "reference-result"):
                    limits.assert_not_called()
                    write.assert_not_called()
                    child.stdin.close.assert_not_called()
                else:
                    limits.assert_called_once_with(child)
                    write.assert_called_once_with(19, b"C")
                    child.stdin.close.assert_called_once_with()
                self.assertIsNone(child.returncode, "completion must leave reaping to cleanup")

    def test_reference_parser_has_exact_prefixes_and_no_cross_family_acceptance(self) -> None:
        for expected in (b"IAQ", b"IAQT"):
            # Enumerate every partition into nonempty input fragments.
            for split_mask in range(1 << (len(expected) - 1)):
                progress = harness.Progress()
                first = 0
                for offset in range(1, len(expected) + 1):
                    if offset == len(expected) or split_mask & (1 << (offset - 1)):
                        progress.feed(expected[first:offset], expected)
                        first = offset
                self.assertEqual(progress.data, expected)
                self.assertEqual(progress.phase, harness.PHASES[expected])
        for payload in (b"", b"Q", b"A", b"II", b"IQ", b"IAT", b"IAQQ",
                        b"IAQTT", b"IAQT!", b"IR", b"IAWMO", b"IAq", b"IA\x00Q"):
            with self.subTest(payload=payload), self.assertRaises(harness.ObservationError):
                harness.Progress().feed(payload, b"IAQT")
        for prefix, original, foreign in (
            (b"IAQ", b"IAQT", b"IAWMOT"),
            (b"IAQ", b"IAQT", b"IR"),
            (b"IAW", b"IAWMOT", b"IAQT"),
            (b"IR", b"IR", b"IAQT"),
        ):
            progress = harness.Progress()
            progress.feed(prefix, original)
            child = types.SimpleNamespace(stdout=Stream(17))
            with self.subTest(prefix=prefix, foreign=foreign), \
                    mock.patch.object(harness.os, "read") as read, \
                    mock.patch.object(harness.select, "select") as select_call, \
                    self.assertRaises(harness.FixtureError):
                harness._observed(child, foreign, 7.0, progress=progress)
            read.assert_not_called()
            select_call.assert_not_called()
            self.assertEqual(progress.data, prefix)

    def test_reference_cases_require_exact_callback_teardown_and_exit(self) -> None:
        # Synthetic fixed-byte protocol only: no callback, renderer or GTK proof.
        for case in harness.CAIRO_REFERENCE_CASES:
            for label, payloads, status, expected, released in (
                ("complete", [b"IAQ", b"T", b""], 0, None, True),
                ("fragmented", [b"I", b"A", b"Q", b"T", b""], 0, None, True),
                ("api-refusal", [b"IR"], 0, ("ENTRY", "OUTPUT_INVALID"), False),
                ("mapped", [b"IAWMO"], 0, ("ENTRY", "OUTPUT_INVALID"), False),
                ("early-teardown", [b"IAQT"], 0, ("ENTRY", "OUTPUT_INVALID"), False),
                ("missing-callback", [b"IA", b""], 0, ("CONSTRUCTED", "EXIT_0"), False),
                ("stale-renderer", [b"IA", b""], 76, ("CONSTRUCTED", "EXIT_76"), False),
                ("missing-teardown", [b"IAQ", b""], 0, ("RENDERER_CHECKED", "EXIT_0"), True),
                ("duplicate-callback", [b"IAQ", b"Q"], 0,
                 ("RENDERER_CHECKED", "OUTPUT_INVALID"), True),
                ("trailing", [b"IAQ", b"T", b"!"], 0,
                 ("RENDERER_TEARDOWN_COMPLETE", "OUTPUT_INVALID"), True),
                ("missing-eof", [b"IAQ", b"T"], 0,
                 ("RENDERER_TEARDOWN_COMPLETE", "OUTPUT_EOF"), True),
                ("wrong-exit", [b"IAQ", b"T"], 71,
                 ("RENDERER_TEARDOWN_COMPLETE", "EXIT_71"), True),
                ("stale-after-teardown", [b"IAQ", b"T"], 76,
                 ("RENDERER_TEARDOWN_COMPLETE", "EXIT_76"), True),
            ):
                child = types.SimpleNamespace(stdin=mock.Mock(), stdout=Stream(17), returncode=None)
                child.stdin.fileno.return_value = 19
                terminal = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=status)
                with self.subTest(case=case, cut=label), \
                        mock.patch.object(harness.select, "select",
                                          return_value=([child.stdout], [], []),
                                          side_effect=([([child.stdout], [], []),
                                                        ([child.stdout], [], []), ([], [], [])]
                                                       if label == "missing-eof" else None)), \
                        mock.patch.object(harness.os, "read", side_effect=payloads), \
                        mock.patch.object(harness.os, "write", return_value=1) as write, \
                        mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                        mock.patch.object(harness.time, "sleep"), \
                        mock.patch.object(harness, "_outcome", side_effect=[None, terminal]), \
                        mock.patch.object(harness.previous, "_limits") as limits:
                    if expected is None:
                        harness._complete(child, case, 7.0)
                    else:
                        with self.assertRaises(harness.ObservationError) as caught:
                            harness._complete(child, case, 7.0)
                        self.assertEqual((caught.exception.phase, caught.exception.terminal), expected)
                if released:
                    limits.assert_called_once_with(child)
                    write.assert_called_once_with(19, b"C")
                    child.stdin.close.assert_called_once_with()
                else:
                    limits.assert_not_called()
                    write.assert_not_called()
                    child.stdin.close.assert_not_called()
                self.assertIsNone(child.returncode, "completion must not reap the owned child")

    def test_reference_callback_bytes_from_an_exited_child_cannot_release_teardown(self) -> None:
        for case in harness.CAIRO_REFERENCE_CASES:
            for code in (0, 76):
                child = types.SimpleNamespace(stdin=mock.Mock(), stdout=Stream(17))
                terminal = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=code)
                with self.subTest(case=case, code=code), \
                        mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                        mock.patch.object(harness.os, "read", return_value=b"IAQ"), \
                        mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                        mock.patch.object(harness, "_outcome", return_value=terminal), \
                        mock.patch.object(harness.previous, "_limits") as limits, \
                        mock.patch.object(harness.os, "write") as write, \
                        self.assertRaises(harness.ObservationError) as caught:
                    harness._complete(child, case, 7.0)
                self.assertEqual((caught.exception.phase, caught.exception.terminal),
                                 ("RENDERER_CHECKED", f"EXIT_{code}"))
                limits.assert_not_called()
                write.assert_not_called()
                child.stdin.close.assert_not_called()

    def test_cairo_closed_requires_api_refusal_not_guard_or_mapping(self) -> None:
        for payloads, code, expected in (
            ([b"IR", b""], 0, None),
            ([b"", b""], 72, "EXIT_72"),
            ([b"IAWMO"], 0, "OUTPUT_INVALID"),
            ([b"IAQ"], 0, "OUTPUT_INVALID"),
            ([b"IR", b"T"], 0, "OUTPUT_INVALID"),
            ([b"IR"], 75, "EXIT_75"),
        ):
            child = types.SimpleNamespace(stdin=mock.Mock(), stdout=Stream(17), returncode=None)
            child.stdin.fileno.return_value = 19
            terminal = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=code)
            with self.subTest(status=code, expected=expected), \
                    mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                    mock.patch.object(harness.os, "read", side_effect=payloads), \
                    mock.patch.object(harness.os, "write", return_value=1) as write, \
                    mock.patch.object(harness.time, "monotonic", return_value=6.0), \
                    mock.patch.object(harness, "_outcome", side_effect=[None, terminal]), \
                    mock.patch.object(harness.previous, "_limits") as limits:
                if expected is None:
                    harness._complete(child, "cairo-closed", 7.0)
                    limits.assert_called_once_with(child)
                    write.assert_called_once_with(19, b"C")
                else:
                    with self.assertRaises(harness.ObservationError) as caught:
                        harness._complete(child, "cairo-closed", 7.0)
                    self.assertEqual(caught.exception.terminal, expected)
            self.assertIsNone(child.returncode)

    def test_all_cairo_cases_preserve_deadline_across_parent_release(self) -> None:
        for case in (*harness.CAIRO_MAPPED_CASES, *harness.CAIRO_REFERENCE_CASES, "cairo-closed"):
            child = types.SimpleNamespace(stdin=mock.Mock(), stdout=Stream(17))
            child.stdin.fileno.return_value = 19
            current = [6.0]

            def release(_fd, payload):
                self.assertEqual(payload, b"C")
                current[0] = 7.0
                return 1

            first = (b"IR" if case == "cairo-closed" else
                     b"IAQ" if case in harness.CAIRO_REFERENCE_CASES else b"IAWMO")
            with self.subTest(case=case), \
                    mock.patch.object(harness.select, "select", return_value=([child.stdout], [], [])), \
                    mock.patch.object(harness.os, "read", return_value=first) as read, \
                    mock.patch.object(harness.os, "write", side_effect=release), \
                    mock.patch.object(harness.time, "monotonic", side_effect=lambda: current[0]), \
                    mock.patch.object(harness, "_outcome", return_value=None), \
                    mock.patch.object(harness.previous, "_limits"), \
                    self.assertRaises(harness.ObservationError) as caught:
                harness._complete(child, case, 7.0)
            self.assertEqual(caught.exception.terminal, "DEADLINE")
            self.assertEqual(read.call_count, 1, "expired teardown must not consume further output")

    def test_all_cairo_cases_refuse_failed_limits_before_parent_release(self) -> None:
        for case in (*harness.CAIRO_MAPPED_CASES, *harness.CAIRO_REFERENCE_CASES, "cairo-closed"):
            child = types.SimpleNamespace(stdin=mock.Mock())
            progress = harness.Progress()
            first = (b"IR" if case == "cairo-closed" else
                     b"IAQ" if case in harness.CAIRO_REFERENCE_CASES else b"IAWMO")
            progress.feed(first, first)
            with self.subTest(case=case), \
                    mock.patch.object(harness, "_observed", return_value=progress) as observed, \
                    mock.patch.object(harness, "_outcome", return_value=None), \
                    mock.patch.object(harness.previous, "_limits", side_effect=harness.FixtureError()), \
                    mock.patch.object(harness.os, "write") as write, \
                    mock.patch.object(harness, "_finish") as finish, \
                    self.assertRaises(harness.ObservationError) as caught:
                harness._complete(child, case, 7.0)
            self.assertEqual(caught.exception.terminal, "LIMITS_INVALID")
            self.assertEqual(observed.call_count, 1)
            write.assert_not_called()
            finish.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "waitid"),
                         "Linux owned-child waitid/resource fixture")
    def test_real_owned_python_children_require_teardown_and_classify_abort(self) -> None:
        limit_setup = (
            "import os,resource,signal\n"
            "resource.setrlimit(resource.RLIMIT_CORE,(0,0))\n"
            "resource.setrlimit(resource.RLIMIT_CPU,(2,2))\n"
            f"resource.setrlimit(resource.RLIMIT_AS,({1024 * 1024 * 1024},"
            f"{1024 * 1024 * 1024}))\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))\n"
            "os.write(1,b'IAWMO')\n"
            "command=os.read(0,1)\n"
            "if command != b'C': raise SystemExit(70)\n"
        )
        scripts = {
            "success": limit_setup + "os.write(1,b'T')\n",
            "missing-teardown": limit_setup,
            "trailing": limit_setup + "os.write(1,b'T!')\n",
            "abort": limit_setup + "os.kill(os.getpid(),signal.SIGABRT)\n",
            "hung-teardown": limit_setup + "signal.pause()\n",
        }
        expected = {
            "success": None,
            "missing-teardown": ("ACKNOWLEDGED", "EXIT_0"),
            "trailing": ("ACKNOWLEDGED", "OUTPUT_INVALID"),
            "abort": ("ACKNOWLEDGED", "SIGABRT"),
            "hung-teardown": ("ACKNOWLEDGED", "DEADLINE"),
        }
        for name, script in scripts.items():
            child = subprocess.Popen(
                [sys.executable, "-c", script],
                cwd="/",
                env={},
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
                bufsize=0,
            )
            began = time.monotonic()
            try:
                if expected[name] is None:
                    harness._complete(child, "normal", began + 3)
                else:
                    with self.assertRaises(harness.ObservationError) as caught:
                        harness._complete(child, "normal", began + 3)
                    self.assertEqual(
                        (caught.exception.phase, caught.exception.terminal), expected[name]
                    )
                self.assertIsNone(child.returncode, "waitid diagnostic reaped owned child")
                if name == "hung-teardown":
                    self.assertGreaterEqual(time.monotonic(), began + 3)
                else:
                    self.assertLess(time.monotonic(), began + 3)
            finally:
                harness.previous._cleanup(child, None)
            self.assertIsNotNone(child.returncode, "owned cleanup did not reap child")

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "waitid"),
                         "Linux owned-child waitid/resource fixture")
    def test_reference_protocol_real_children_require_teardown_and_checked_cleanup(self) -> None:
        # These children emit only synthetic governance bytes, never GTK results.
        setup = (
            "import os,resource,signal\n"
            "resource.setrlimit(resource.RLIMIT_CORE,(0,0))\n"
            "resource.setrlimit(resource.RLIMIT_CPU,(2,2))\n"
            f"resource.setrlimit(resource.RLIMIT_AS,({1024 * 1024 * 1024},"
            f"{1024 * 1024 * 1024}))\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))\n"
            "os.write(1,b'IAQ')\n"
            "if os.read(0,1) != b'C': raise SystemExit(70)\n"
        )
        for case in harness.CAIRO_REFERENCE_CASES:
            for label, tail, expected in (
                ("complete", "os.write(1,b'T')\n", None),
                ("missing", "", ("RENDERER_CHECKED", "EXIT_0")),
                ("stale", "raise SystemExit(76)\n", ("RENDERER_CHECKED", "EXIT_76")),
                ("trailing", "os.write(1,b'T!')\n", ("RENDERER_CHECKED", "OUTPUT_INVALID")),
                ("hung", "signal.pause()\n", ("RENDERER_CHECKED", "DEADLINE")),
            ):
                with self.subTest(case=case, cut=label):
                    child = subprocess.Popen(
                        [sys.executable, "-c", setup + tail], cwd="/", env={},
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                        close_fds=True, start_new_session=True, bufsize=0,
                    )
                    began = time.monotonic()
                    try:
                        if expected is None:
                            harness._complete(child, case, began + 3)
                        else:
                            with self.assertRaises(harness.ObservationError) as caught:
                                harness._complete(child, case, began + 3)
                            self.assertEqual((caught.exception.phase, caught.exception.terminal), expected)
                        self.assertIsNone(child.returncode, "observation must not reap the owned child")
                        if label == "hung":
                            self.assertGreaterEqual(time.monotonic(), began + 3)
                        else:
                            self.assertLess(time.monotonic(), began + 3)
                    finally:
                        harness.previous._cleanup(child, None)
                    self.assertIsNotNone(child.returncode, "owned cleanup did not reap child")
                    if label == "hung":
                        self.assertLess(child.returncode, 0, "hung child was not terminated")
                    elif label == "stale":
                        self.assertEqual(child.returncode, 76)

    def test_run_dispatches_cases_and_never_claims_upstream_or_production(self) -> None:
        prefix = Path("/tmp/weston")
        gtk = Path("/tmp/private-gtk")
        for case in harness.CASES:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(harness.os, "getuid", return_value=1000), \
                    mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
                    mock.patch.object(harness, "_build") as build, \
                    mock.patch.object(harness.tempfile, "mkdtemp", return_value=directory), \
                    mock.patch.object(harness, "_native") as native, \
                    mock.patch.object(harness, "_socketpair") as socketpair:
                result = harness.run(case, prefix, gtk)
            build.assert_called_once_with(gtk)
            self.assertEqual(result["case"], case)
            self.assertTrue(result["passed"])
            self.assertTrue(result["patched_gtk_required"])
            self.assertFalse(result["production_display_authorized"])
            self.assertFalse(result["upstream_api_available"])
            reference = case in harness.CAIRO_REFERENCE_CASES
            mapped = case in harness.MAPPED_CASES
            adopted = mapped or reference
            self.assertEqual(result["window_mapped"], mapped)
            self.assertEqual(result["owned_display_adopted"], adopted)
            self.assertEqual(result["cairo_renderer_verified"],
                             case in harness.CAIRO_MAPPED_CASES or case == "cairo-ref-control")
            self.assertEqual(result["renderer_callback_checked"], reference)
            self.assertEqual(set(result), {
                "case", "passed", "patched_gtk_required", "window_mapped",
                "owned_display_adopted", "cairo_renderer_verified", "renderer_callback_checked",
                "production_display_authorized", "upstream_api_available",
            })
            if case in ("stalled", "peer-eof"):
                socketpair.assert_called_once_with(Path(directory), case, gtk)
                native.assert_not_called()
            else:
                native.assert_called_once_with(Path(directory), prefix, case, gtk)
                socketpair.assert_not_called()

    def test_run_refuses_bad_context_before_build_or_scratch(self) -> None:
        gtk = Path("/tmp/private-gtk")
        cases = (
            ("unknown", Path("/tmp/weston"), 1000, signal.SIG_DFL),
            ("normal", None, 1000, signal.SIG_DFL),
            ("normal", Path("/tmp/weston"), 0, signal.SIG_DFL),
            ("normal", Path("/tmp/weston"), 1000, signal.SIG_IGN),
        )
        for case, prefix, uid, disposition in cases:
            with self.subTest(case=case, uid=uid, disposition=disposition), \
                    mock.patch.object(harness.os, "getuid", return_value=uid), \
                    mock.patch.object(harness.signal, "getsignal", return_value=disposition), \
                    mock.patch.object(harness, "_build") as build, \
                    mock.patch.object(harness.tempfile, "mkdtemp") as mkdtemp, \
                    self.assertRaises(harness.FixtureError):
                harness.run(case, prefix, gtk)
            build.assert_not_called()
            mkdtemp.assert_not_called()

    def test_native_early_failure_always_cleans_owned_compositor(self) -> None:
        class FakeSocket:
            def __init__(self, *_args):
                self.fd = os.open("/dev/null", os.O_RDONLY)

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                self.close()
                return False

            def close(self):
                if self.fd is not None:
                    fd, self.fd = self.fd, None
                    os.close(fd)

            def fileno(self):
                return self.fd

        compositor = types.SimpleNamespace(pid=701)
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(harness.socket, "socket", side_effect=FakeSocket), \
                mock.patch.object(harness.owned, "_commands", return_value=([], {})), \
                mock.patch.object(harness.subprocess, "Popen", return_value=compositor), \
                mock.patch.object(harness.owned, "_ready", side_effect=harness.FixtureError()), \
                mock.patch.object(harness.previous, "_cleanup") as cleanup, \
                self.assertRaises(harness.FixtureError):
            harness._native(
                Path(directory), Path("/tmp/weston"), "normal", Path("/tmp/private-gtk")
            )
        cleanup.assert_called_once_with(None, compositor)

    @contextlib.contextmanager
    def mocked_native(self, case, failure=None):
        """No socket/process operations; exercise only the actual routing body."""
        work, prefix, gtk = Path("/tmp/fixed-work"), Path("/tmp/fixed-weston"), Path("/tmp/fixed-gtk")
        endpoint = work / "display/wayland-0"
        stream, decoy = mock.MagicMock(), mock.MagicMock()
        for connection in (stream, decoy):
            connection.__enter__.return_value = connection
            connection.__exit__.return_value = False
        stream.fileno.return_value = 17
        stream.getsockopt.return_value = harness.struct.pack("3i", 701, 1000, 1000)
        child, compositor = types.SimpleNamespace(pid=702), types.SimpleNamespace(pid=701)
        events = []

        def release(actual_child, actual_case, deadline):
            self.assertIs(actual_child, child)
            self.assertEqual((actual_case, deadline), (case, 105.0))
            stream.close.assert_called_once_with()
            events.append("release")

        def complete(actual_child, actual_case, deadline, actual_decoy):
            self.assertIs(actual_child, child)
            self.assertEqual((actual_case, deadline), (case, 105.0))
            self.assertIs(actual_decoy, decoy if case in harness.PATH_CASES else None)
            events.append("complete")
            if failure == "completion":
                raise harness.ObservationError("WINDOW_CONFIGURED", "SIGSEGV")
            if failure == "stale-renderer":
                raise harness.ObservationError("CONSTRUCTED", "EXIT_76")

        def cleanup(actual_child, actual_compositor):
            self.assertIs(actual_child, child)
            self.assertIs(actual_compositor, compositor)
            events.append("cleanup")

        exited = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=0)
        with mock.patch.object(harness.Path, "mkdir") as mkdir, \
                mock.patch.object(harness.Path, "rename", autospec=True) as rename, \
                mock.patch.object(harness.socket, "socket", side_effect=[stream, decoy]), \
                mock.patch.object(harness.os, "getuid", return_value=1000), \
                mock.patch.object(harness.os, "getgid", return_value=1000), \
                mock.patch.object(harness.owned, "_commands", return_value=(["fixed-compositor"], {})), \
                mock.patch.object(harness.subprocess, "Popen", return_value=compositor), \
                mock.patch.object(harness.owned, "_ready"), \
                mock.patch.object(harness.owned, "_observe", side_effect=[
                    None, exited if failure == "compositor" else None,
                ]), \
                mock.patch.object(harness, "_compile", return_value=work / "probe") as compile_call, \
                mock.patch.object(harness, "_spawn", return_value=child) as spawn, \
                mock.patch.object(harness, "_release", side_effect=release), \
                mock.patch.object(harness, "_complete", side_effect=complete), \
                mock.patch.object(harness.select, "select", return_value=(
                    [decoy] if failure == "decoy" else [], [], [],
                )) as readiness, \
                mock.patch.object(harness.time, "monotonic", return_value=100.0), \
                mock.patch.object(harness.previous, "_cleanup", side_effect=cleanup) as cleanup_call:
            yield types.SimpleNamespace(
                work=work, prefix=prefix, gtk=gtk, endpoint=endpoint, stream=stream, decoy=decoy,
                events=events, rename=rename, mkdir=mkdir, compile=compile_call,
                spawn=spawn, readiness=readiness, cleanup=cleanup_call, child=child, compositor=compositor,
            )

    def test_cairo_and_original_path_cases_route_the_decoy_and_retire_parent_alias(self) -> None:
        for case in ("path-replaced", "cairo-path-replaced"):
            with self.subTest(case=case), self.mocked_native(case) as fixture:
                harness._native(fixture.work, fixture.prefix, case, fixture.gtk)
            fixture.mkdir.assert_called_once_with(mode=0o700)
            fixture.rename.assert_called_once_with(
                fixture.endpoint, fixture.work / "display/original-display",
            )
            fixture.decoy.bind.assert_called_once_with(str(fixture.endpoint))
            fixture.decoy.listen.assert_called_once_with(1)
            fixture.decoy.setblocking.assert_called_once_with(False)
            fixture.compile.assert_called_once_with(fixture.work, 701, 17, case, fixture.gtk)
            fixture.spawn.assert_called_once_with(fixture.work / "probe", 17, case, None)
            fixture.readiness.assert_called_once_with([fixture.decoy], [], [], 0)
            fixture.cleanup.assert_called_once_with(fixture.child, fixture.compositor)
            self.assertEqual(fixture.events, ["release", "complete", "cleanup"])

    def test_cairo_and_original_path_cases_refuse_faults_and_still_clean_both_children(self) -> None:
        for case in ("path-replaced", "cairo-path-replaced"):
            for failure in ("completion", "decoy", "compositor"):
                with self.subTest(case=case, failure=failure), \
                        self.mocked_native(case, failure) as fixture, \
                        self.assertRaises(harness.FixtureError) as caught:
                    harness._native(fixture.work, fixture.prefix, case, fixture.gtk)
                fixture.cleanup.assert_called_once_with(fixture.child, fixture.compositor)
                self.assertEqual(fixture.events, ["release", "complete", "cleanup"])
                if failure == "completion":
                    self.assertIsInstance(caught.exception, harness.ObservationError)
                    self.assertEqual(caught.exception.terminal, "SIGSEGV")
                    fixture.readiness.assert_not_called()
                else:
                    fixture.readiness.assert_called_once_with([fixture.decoy], [], [], 0)

    def test_nonpath_cairo_cases_do_not_create_a_path_decoy(self) -> None:
        for case in ("normal", "cairo-normal", "cairo-rerealize", "cairo-popover",
                     "cairo-late", "cairo-closed", "cairo-second-window",
                     *harness.CAIRO_REFERENCE_CASES):
            with self.subTest(case=case), self.mocked_native(case) as fixture:
                harness._native(fixture.work, fixture.prefix, case, fixture.gtk)
            fixture.rename.assert_not_called()
            fixture.decoy.bind.assert_not_called()
            fixture.decoy.listen.assert_not_called()
            fixture.readiness.assert_not_called()
            fixture.cleanup.assert_called_once_with(fixture.child, fixture.compositor)

    def test_reference_native_paths_retain_exact_cleanup_on_refusal_or_cleanup_failure(self) -> None:
        for case in harness.CAIRO_REFERENCE_CASES:
            with self.subTest(case=case, cut="stale-renderer"), \
                    self.mocked_native(case, "stale-renderer") as fixture, \
                    self.assertRaises(harness.ObservationError) as caught:
                harness._native(fixture.work, fixture.prefix, case, fixture.gtk)
            self.assertEqual((caught.exception.phase, caught.exception.terminal),
                             ("CONSTRUCTED", "EXIT_76"))
            fixture.cleanup.assert_called_once_with(fixture.child, fixture.compositor)
            self.assertEqual(fixture.events, ["release", "complete", "cleanup"])
            with self.subTest(case=case, cut="cleanup-failed"), self.mocked_native(case) as fixture:
                fixture.cleanup.side_effect = harness.FixtureError()
                with self.assertRaises(harness.FixtureError):
                    harness._native(fixture.work, fixture.prefix, case, fixture.gtk)
            fixture.cleanup.assert_called_once_with(fixture.child, fixture.compositor)

    def test_new_cairo_cases_cannot_report_success_after_native_failure(self) -> None:
        for case in (*harness.CAIRO_MAPPED_CASES, *harness.CAIRO_REFERENCE_CASES, "cairo-closed"):
            failure = (harness.ObservationError("CONSTRUCTED", "EXIT_76")
                       if case in harness.CAIRO_REFERENCE_CASES else
                       harness.ObservationError("WINDOW_CONFIGURED", "SIGSEGV"))
            with self.subTest(case=case), \
                    mock.patch.object(harness.os, "getuid", return_value=1000), \
                    mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
                    mock.patch.object(harness, "_build"), \
                    mock.patch.object(harness.tempfile, "mkdtemp", return_value="/tmp/fixed-work"), \
                    mock.patch.object(harness, "_native", side_effect=failure), \
                    mock.patch.object(harness, "_socketpair") as socketpair:
                with self.assertRaises(harness.ObservationError) as caught:
                    harness.run(case, Path("/tmp/fixed-weston"), Path("/tmp/fixed-gtk"))
                self.assertIs(caught.exception, failure)
            socketpair.assert_not_called()

    def test_stale_renderer_exit_reports_only_closed_failure_metadata(self) -> None:
        for case in harness.CAIRO_REFERENCE_CASES:
            argv = ["run_gtk_owned_display_tests.py", "--case", case,
                    "--gtk-build-root", "/tmp/fixed-gtk", "--weston-prefix", "/tmp/fixed-weston"]
            failure = harness.ObservationError("CONSTRUCTED", "EXIT_76")
            with self.subTest(case=case), \
                    mock.patch.object(harness.sys, "argv", argv), \
                    mock.patch.object(harness.owned, "_prefix", side_effect=Path), \
                    mock.patch.object(harness, "run", side_effect=failure), \
                    mock.patch("sys.stdout", new_callable=io.StringIO) as stdout, \
                    mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
                self.assertEqual(harness.main(), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(json.loads(stderr.getvalue()), {
                "error": "GTK_OWNED_DISPLAY_TEST_FAILED", "phase": "CONSTRUCTED",
                "terminal": "EXIT_76",
            })
            self.assertNotIn("renderer_callback_checked", stderr.getvalue())
            self.assertNotIn("passed", stderr.getvalue())

    def test_main_has_fixed_redacted_success_and_failure_outputs(self) -> None:
        success = {
            "case": "normal",
            "passed": True,
            "patched_gtk_required": True,
            "window_mapped": True,
            "owned_display_adopted": True,
            "cairo_renderer_verified": False,
            "renderer_callback_checked": False,
            "production_display_authorized": False,
            "upstream_api_available": False,
        }
        argv = [
            "run_gtk_owned_display_tests.py",
            "--case",
            "normal",
            "--gtk-build-root",
            "/tmp/private-gtk",
            "--weston-prefix",
            "/tmp/weston",
        ]
        with mock.patch.object(harness.sys, "argv", argv), \
                mock.patch.object(harness.owned, "_prefix", side_effect=Path), \
                mock.patch.object(harness, "run", return_value=success), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout, \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(harness.main(), 0)
        self.assertEqual(json.loads(stdout.getvalue()), success)
        self.assertEqual(stderr.getvalue(), "")

        hostile = "/tmp/private-content-do-not-report"
        argv[4] = hostile
        with mock.patch.object(harness.sys, "argv", argv), \
                mock.patch.object(harness.owned, "_prefix", side_effect=Path), \
                mock.patch.object(harness, "run", side_effect=OSError(hostile)), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout, \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(harness.main(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "GTK_OWNED_DISPLAY_TEST_FAILED\n")
        self.assertNotIn(hostile, stderr.getvalue())

        diagnostic = harness.ObservationError("WINDOW_CONFIGURED", "SIGSEGV")
        with mock.patch.object(harness.sys, "argv", argv), \
                mock.patch.object(harness.owned, "_prefix", side_effect=Path), \
                mock.patch.object(harness, "run", side_effect=diagnostic), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as stdout, \
                mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            self.assertEqual(harness.main(), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(
            json.loads(stderr.getvalue()),
            {
                "error": "GTK_OWNED_DISPLAY_TEST_FAILED",
                "phase": "WINDOW_CONFIGURED",
                "terminal": "SIGSEGV",
            },
        )
        self.assertNotIn(hostile, stderr.getvalue())


@unittest.skipUnless(sys.platform == "linux", "Linux descriptor observation fixture")
class OwnedDescriptorHelperTests(unittest.TestCase):
    """Compile the probe's actual metadata predicates, not GTK or its constructor.

    Each child is single-threaded and creates only its own local descriptors.
    Fault injection affects fstat results only; it grants no display authority.
    """

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        temporary = tempfile.TemporaryDirectory(prefix="wobbegong-fd-helpers-")
        cls.addClassCleanup(temporary.cleanup)
        root = Path(temporary.name)
        source_path = Path(__file__).resolve().parents[1] / "testing/gtk_owned_display/probe.c"
        source = source_path.read_text(encoding="utf-8")

        def exact_section(start: str, end: str) -> str:
            if source.count(start) != 1 or source.count(end) != 1:
                raise AssertionError("descriptor helper source boundaries changed")
            first, last = source.index(start), source.index(end)
            if first >= last:
                raise AssertionError("descriptor helper source order changed")
            return source[first:last]

        helpers = exact_section("struct identity {", "static bool socket_identity(")
        helpers += exact_section("static bool aliases(", "static unsigned closed_during_open;")
        # Only these exact source sections are compiled. No reimplementation of
        # same/file_identity/aliases can silently stand in for the probe helpers.
        prefix = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int fault_fd = -1;
static int fault_error = 0;
static unsigned stat_calls;

static int fixture_fstat(int fd, struct stat *info)
{
    stat_calls++;
    if (fault_fd >= 0 && fd == fault_fd) {
        errno = fault_error;
        return -1;
    }
    return fstat(fd, info);
}

#define fstat fixture_fstat
"""
        suffix = r"""
#undef fstat

static bool close_slot(int *fd)
{
    int owned = *fd;
    *fd = -1;
    return owned < 0 || close(owned) == 0;
}

static bool make_pair(int kind, int pair[2])
{
    if (kind == 1)
        return pipe2(pair, O_CLOEXEC) == 0;
    return socketpair(AF_UNIX,
                      (kind == 2 ? SOCK_DGRAM : SOCK_STREAM) | SOCK_CLOEXEC,
                      0, pair) == 0;
}

static bool counts(int kind)
{
    int pair[2] = {-1, -1}, duplicate = -1;
    bool valid = false;
    struct identity original = {0};
    unsigned initial = kind == 1 ? 2U : 1U;
    if (!make_pair(kind, pair) || pair[0] >= 128 || pair[1] >= 128 ||
        !file_identity(pair[0], &original) ||
        original.kind != (kind == 1 ? S_IFIFO : S_IFSOCK) ||
        aliases(original, 0) || !aliases(original, initial) ||
        aliases(original, initial + 1U))
        goto done;
    duplicate = fcntl(pair[0], F_DUPFD_CLOEXEC, 0);
    if (duplicate < 0 || duplicate >= 128 ||
        !aliases(original, initial + 1U) || aliases(original, initial) ||
        !close_slot(&pair[0]) || !aliases(original, initial) ||
        !close_slot(&duplicate) || !aliases(original, initial - 1U) ||
        !close_slot(&pair[1]) || !aliases(original, 0))
        goto done;
    valid = true;
done:
    valid = close_slot(&duplicate) && valid;
    valid = close_slot(&pair[0]) && valid;
    valid = close_slot(&pair[1]) && valid;
    return valid;
}

static bool number_reuse(bool retain_duplicate)
{
    int pair[2] = {-1, -1}, replacement[2] = {-1, -1}, duplicate = -1;
    bool valid = false;
    struct identity original = {0}, different = {0};
    if (!make_pair(0, pair) || !file_identity(pair[0], &original))
        goto done;
    int old_number = pair[0];
    if (retain_duplicate) {
        duplicate = fcntl(pair[0], F_DUPFD_CLOEXEC, 0);
        if (duplicate < 0 || duplicate >= 128)
            goto done;
    }
    if (!close_slot(&pair[0]) || !make_pair(1, replacement) ||
        replacement[0] != old_number || replacement[1] >= 128 ||
        fcntl(old_number, F_GETFD) < 0 ||
        !file_identity(old_number, &different) || same(original, different) ||
        !aliases(different, 2))
        goto done;
    /* Opening the pipe reuses the lowest free number. No dup2 or ambient FD
     * overwrite is used, and the retained duplicate remains independently owned.
     */
    if (retain_duplicate) {
        if (aliases(original, 0) || !aliases(original, 1) ||
            !close_slot(&duplicate) || !aliases(original, 0))
            goto done;
    } else if (!aliases(original, 0) || aliases(original, 1)) {
        goto done;
    }
    valid = true;
done:
    valid = close_slot(&duplicate) && valid;
    valid = close_slot(&replacement[0]) && valid;
    valid = close_slot(&replacement[1]) && valid;
    valid = close_slot(&pair[0]) && valid;
    valid = close_slot(&pair[1]) && valid;
    return valid;
}

static bool uncaptured_or_invalid_kind(void)
{
    const mode_t invalid[] = {0, S_IFREG, S_IFDIR, S_IFCHR, S_IFBLK, S_IFLNK};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        struct identity absent = {0, 0, invalid[i]};
        stat_calls = 0;
        if (aliases(absent, 0) || aliases(absent, 1) || stat_calls != 0)
            return false;
    }
    struct identity absent = {0};
    return !file_identity(-1, &absent) && !aliases(absent, 0);
}

static bool exact_identity(void)
{
    int pair[2] = {-1, -1};
    bool valid = false;
    struct identity original = {0};
    if (!make_pair(0, pair) || !file_identity(pair[0], &original) ||
        !same(original, original))
        goto done;
    struct identity changed = original;
    changed.kind = S_IFIFO;
    if (same(original, changed) || aliases(changed, 1))
        goto done;
    changed = original;
    changed.device ^= (dev_t)1;
    if (same(original, changed) || aliases(changed, 1))
        goto done;
    changed = original;
    changed.inode ^= (ino_t)1;
    if (same(original, changed))
        goto done;
    valid = true;
done:
    valid = close_slot(&pair[0]) && valid;
    valid = close_slot(&pair[1]) && valid;
    return valid;
}

static bool stat_faults(int which)
{
    int pair[2] = {-1, -1};
    bool valid = false;
    struct identity original = {0};
    if (!make_pair(0, pair) || !file_identity(pair[0], &original))
        goto done;
    errno = 0;
    if (fcntl(127, F_GETFD) != -1 || errno != EBADF)
        goto done;
    fault_fd = which == 9 ? pair[0] : 127;
    if (which == 7) {
        fault_error = EBADF;
        stat_calls = 0;
        if (!aliases(original, 1) || stat_calls != 128)
            goto done;
    } else {
        const int errors[] = {EIO, EINTR, EACCES};
        for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
            fault_error = errors[i];
            if (which == 9) {
                struct identity output = original;
                if (file_identity(pair[0], &output) || !same(output, original))
                    goto done;
            } else if (aliases(original, 1)) {
                goto done;
            }
        }
        if (which == 8) {
            if (!close_slot(&pair[0]))
                goto done;
            /* Now zero really is the correct count: ignoring an unexpected
             * error must not turn the absent-object observation into a pass.
             */
            for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
                fault_error = errors[i];
                if (aliases(original, 0))
                    goto done;
            }
        }
    }
    fault_fd = -1;
    if (!aliases(original, which == 8 ? 0U : 1U))
        goto done;
    valid = true;
done:
    fault_fd = -1;
    valid = close_slot(&pair[0]) && valid;
    valid = close_slot(&pair[1]) && valid;
    return valid;
}

int main(int argc, char **argv)
{
    struct rlimit core = {0, 0}, files = {128, 128}, cpu = {2, 2};
    if (setrlimit(RLIMIT_CORE, &core) != 0 ||
        setrlimit(RLIMIT_NOFILE, &files) != 0 ||
        setrlimit(RLIMIT_CPU, &cpu) != 0 ||
        argc != 2 || argv[1][0] < '0' || argv[1][0] > '9' || argv[1][1] != '\0')
        return 70;
    int which = argv[1][0] - '0';
    bool valid = false;
    if (which <= 2)
        valid = counts(which);
    else if (which <= 4)
        valid = number_reuse(which == 4);
    else if (which == 5)
        valid = uncaptured_or_invalid_kind();
    else if (which == 6)
        valid = exact_identity();
    else
        valid = stat_faults(which);
    return valid ? 0 : 71;
}
"""
        fixture = root / "descriptor-helper.c"
        cls.binary = root / "descriptor-helper"
        fixture.write_text(prefix + helpers + suffix, encoding="utf-8")
        try:
            result = subprocess.run(
                ["/usr/bin/cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-Wpedantic", "-Wconversion", "-Wsign-conversion",
                 str(fixture), "-o", str(cls.binary)],
                cwd=root, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, timeout=20, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise AssertionError("descriptor helper compilation failed") from None
        if result.returncode != 0 or result.stdout or result.stderr:
            raise AssertionError("descriptor helper strict compilation failed")

    def run_case(self, case: int) -> None:
        if type(case) is not int or not 0 <= case <= 9:
            raise AssertionError("invalid fixed descriptor helper case")
        try:
            result = subprocess.run(
                [str(self.binary), str(case)], cwd=self.binary.parent, env={},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, start_new_session=True, timeout=3, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise AssertionError("descriptor helper execution failed") from None
        self.assertEqual(result.returncode, 0, "descriptor helper case failed")
        self.assertTrue(not result.stdout, "descriptor helper emitted unexpected output")
        self.assertTrue(not result.stderr, "descriptor helper emitted unexpected output")

    def test_stream_socket_alias_counts_track_every_owned_duplicate(self) -> None:
        self.run_case(0)

    def test_pipe_identity_counts_both_ends_and_owned_duplicate(self) -> None:
        self.run_case(1)

    def test_datagram_identity_has_real_retained_and_zero_alias_controls(self) -> None:
        self.run_case(2)

    def test_consumed_object_accepts_old_number_reused_by_another_owned_object(self) -> None:
        self.run_case(3)

    def test_old_number_reuse_does_not_hide_a_retained_original_duplicate(self) -> None:
        self.run_case(4)

    def test_missing_capture_and_non_socket_non_fifo_kinds_refuse(self) -> None:
        self.run_case(5)

    def test_identity_comparison_includes_device_inode_and_kind(self) -> None:
        self.run_case(6)

    def test_alias_scan_tolerates_ebadf_and_visits_the_full_descriptor_ceiling(self) -> None:
        self.run_case(7)

    def test_alias_scan_refuses_unexpected_fstat_errors_even_for_zero_count(self) -> None:
        self.run_case(8)

    def test_failed_identity_capture_never_publishes_partial_metadata(self) -> None:
        self.run_case(9)


if __name__ == "__main__":
    unittest.main()
