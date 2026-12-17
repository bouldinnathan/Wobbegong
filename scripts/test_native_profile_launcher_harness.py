"""Pure predicate regressions for the native-parent namespace fixture."""

import io
import hashlib
import tempfile
from pathlib import Path
import types
import unittest
from unittest import mock

from scripts import native_profile_launcher_fixture as fixture
from scripts import run_native_profile_launcher_tests as runner
from scripts.native_profile_launcher_fixture import _process_status
from scripts.native_profile_launcher_namespace import _mapping, _private_mounts
from scripts.native_profile_launcher_namespace import _fresh_ledger
from scripts.native_profile_launcher_namespace import _library_alias
from scripts import native_profile_authentication_fixture as authentication


class NativeProfileLauncherHarnessTests(unittest.TestCase):
    def test_parent_capture_bound_fails_before_pump_predicate(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "parent-term")
        predicate = mock.Mock()
        fake_repository = types.ModuleType("gi.repository")
        fake_repository.GLib = mock.Mock()
        fake_gi = types.ModuleType("gi")
        fake_gi.repository = fake_repository
        with tempfile.TemporaryFile() as output:
            output.write(b"x" * (fixture.MAX_CAPTURE + 1))
            output.flush()
            case.parent_output = output
            with mock.patch.dict("sys.modules", {"gi": fake_gi, "gi.repository": fake_repository}):
                with self.assertRaisesRegex(ValueError, "parent output bound"):
                    case.pump(predicate)
        predicate.assert_not_called()

    def test_private_root_library_alias_preserves_ordinary_and_authentication_loaders(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(_library_alias(root, "lib64"), "usr/lib")
            (root / "hostusr/lib64").mkdir(parents=True)
            self.assertEqual(_library_alias(root, "lib64"), "hostusr/lib64")
            (root / "usr/lib64").mkdir(parents=True)
            self.assertEqual(_library_alias(root, "lib64"), "usr/lib64")
            self.assertEqual(_library_alias(root, "lib"), "usr/lib")

    def test_parent_feedback_requires_exact_fallback_and_failure_status_text(self):
        expected = fixture.UNKNOWN_CLOSURE + b"\n" + fixture.FINAL_FAILURE + b"\n"
        fixture._parent_feedback(expected, False)
        fixture._parent_feedback(b"", True)
        for output in (b"", fixture.FINAL_FAILURE + b"\n", expected * 2,
                       expected[:-1], b"private-looking diagnostic\n", b"x" * (fixture.MAX_CAPTURE + 1)):
            with self.subTest(length=len(output)), self.assertRaisesRegex(ValueError, "fixed feedback"):
                fixture._parent_feedback(output, False)
        with self.assertRaises(ValueError):
            fixture._parent_feedback(expected, True)

    def test_parent_feedback_capture_closes_even_after_child_cleanup_failure(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "parent-term")
        output = io.BytesIO(b"temporary fixed output")
        case.parent_output = output
        case.children = [types.SimpleNamespace(pid=71, returncode=None,
                                              wait=mock.Mock(side_effect=TimeoutError()))]
        with mock.patch.object(fixture.os, "killpg", side_effect=ProcessLookupError()):
            self.assertFalse(case.cleanup())
        self.assertTrue(output.closed)
        self.assertIsNone(case.parent_output)

    def assert_accepts(self, function, *args):
        function(*args)

    def assert_rejects(self, function, *args):
        with self.assertRaises(ValueError):
            function(*args)

    def test_current_user_mapping_accepts_two_or_three_disjoint_rows(self):
        self.assert_accepts(_mapping, "0 100000 1000\n1000 1000 1\n", 1000)
        self.assert_accepts(
            _mapping,
            "0 100000 1000\n1000 1000 1\n1001 101000 64536\n",
            1000,
        )

    def test_mapping_rejects_missing_identity_root_and_bad_ranges(self):
        valid = "0 100000 1000\n1000 1000 1\n"
        for text, current in (
            ("0 100000 1000\n", 1000),
            ("0 100000 1000\n1001 101000 1\n", 1000),
            ("0 0 1\n1000 1000 1\n", 1000),
            ("0 100000 1000\n1000 1000 1\n1001 1000 1\n", 1000),
            ("0 100000 1000\n1000 1000 1\n1000 2000 1\n", 1000),
            ("0 100000 4294967296\n1000 1000 1\n", 1000),
            (valid, 0),
            (valid, 2**31),
        ):
            self.assert_rejects(_mapping, text, current)

    def test_mapping_rejects_malformed_overlapping_and_oversize_input(self):
        for text in (
            "0 100000 x\n1000 1000 1\n",
            "0 100000 1000\n1000 1000\n",
            "0 100000 1000\n1000 1000 1\n1001 101000 1\n1002 101001 1\n",
            "0 100000 1000\n1000 1000 1\n" + "x" * 1025,
        ):
            self.assert_rejects(_mapping, text, 1000)

    def test_mountinfo_accepts_bounded_private_grammar(self):
        line = "24 20 0:23 / / rw,nosuid,nodev - tmpfs tmpfs rw\n"
        self.assert_accepts(_private_mounts, line)
        self.assert_accepts(_private_mounts, line + line.replace("24 20", "25 20"))

    def test_mountinfo_rejects_empty_malformed_propagated_and_oversize(self):
        valid = "24 20 0:23 / / rw,nosuid,nodev - tmpfs tmpfs rw\n"
        for text in (
            "",
            "24 20 0:23 / / rw - tmpfs tmpfs\n",
            "24 20 0:23 / / rw shared:1 - tmpfs tmpfs rw\n",
            "24 20 0:23 / / rw master:1 - tmpfs tmpfs rw\n",
            "24 20 0:23 / / rw propagate_from:1 - tmpfs tmpfs rw\n",
            valid * 4097,
            "x" * (2 * 1024 * 1024 + 1),
        ):
            self.assert_rejects(_private_mounts, text)

    def test_process_status_accepts_exact_live_identity(self):
        text = (
            "Name:\tclient\nPid:\t1234\nPPid:\t99\nUid:\t1000\t1000\t1000\t1000\n"
            "NSpid:\t1234\nState:\tR (running)\n"
        )
        self.assert_accepts(_process_status, text, 1234, 99, 1000)

    def test_process_status_rejects_identity_duplicates_missing_and_dead(self):
        base = "Pid: 1234\nPPid: 99\nUid: 1000 1000 1000 1000\nNSpid: 1234\nState: R\n"
        mutations = (
            base.replace("Pid: 1234", "Pid: 1235"),
            base.replace("PPid: 99", "PPid: 98"),
            base.replace("Uid: 1000 1000 1000 1000", "Uid: 1000 1001 1000 1000"),
            base.replace("NSpid: 1234", "NSpid: 1235"),
            base.replace("State: R", "State: Z"),
            base.replace("State: R", "State: X"),
            base.replace("State: R", "State: x"),
            base.replace("Uid: 1000 1000 1000 1000", "Uid: 1000 1000 1000"),
            base.replace("NSpid: 1234", "NSpid: 1234 1234"),
            base.replace("Pid: 1234", "Pid: 1234\nPid: 1234"),
            base.replace("PPid: 99", "PPid: 99\nPPid: 99"),
            base.replace("Uid: 1000 1000 1000 1000", "Uid: 1000 1000 1000 1000\nUid: 1000 1000 1000 1000"),
            base.replace("NSpid: 1234", "NSpid: 1234\nNSpid: 1234"),
            base.replace("State: R", "State: R\nState: R"),
            base + "Pid: 1234\n",
            base.replace("Pid: 1234\n", ""),
            base.replace("PPid: 99\n", ""),
            base.replace("Uid: 1000 1000 1000 1000\n", ""),
            base.replace("NSpid: 1234\n", ""),
            base.replace("State: R\n", ""),
            "PPid: 99\nUid: 1000 1000 1000 1000\nNSpid: 1234\nState: R\n",
        )
        for text in mutations:
            with self.subTest(text=text):
                self.assertNotEqual(text, base)
                self.assert_rejects(_process_status, text, 1234, 99, 1000)

    def test_process_status_rejects_truncated_or_oversize_and_bad_arguments(self):
        base = "Pid: 1234\nPPid: 99\nUid: 1000 1000 1000 1000\nNSpid: 1234\nState: R\n"
        for text, args in (
            (base[:-2], (1234, 99, 1000)),
            (base + "x" * 16385, (1234, 99, 1000)),
            (base, (0, 99, 1000)),
            (base, (1234, 0, 1000)),
            (base, (1234, 99, 0)),
        ):
            self.assert_rejects(_process_status, text, *args)

    def test_close_fds_attempts_every_descriptor_after_failure(self):
        descriptors = [3, 4, 5]
        with mock.patch.object(runner.os, "close", side_effect=[OSError(), None, None]) as close:
            with self.assertRaises(runner.window.FixtureError):
                runner._close_fds(descriptors)
        self.assertEqual(descriptors, [])
        self.assertEqual(close.call_args_list, [mock.call(5), mock.call(4), mock.call(3)])

    def test_cleanup_stops_every_child_after_fd_and_child_failures(self):
        children = [object(), object(), object()]
        with mock.patch.object(runner, "_close_fds", side_effect=ValueError()), \
             mock.patch.object(runner.window, "_stop", side_effect=[ValueError(), None, None]) as stop:
            with self.assertRaises(runner.window.FixtureError):
                runner._cleanup(children, [8])
        self.assertEqual(stop.call_args_list, [mock.call(children[2]), mock.call(children[1]), mock.call(children[0])])

    def test_pump_refuses_before_predicate_and_when_predicate_crosses_deadline(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "inspect")
        case.deadline = 50
        predicate = mock.Mock(return_value=True)
        fake_glib = types.SimpleNamespace(MainContext=types.SimpleNamespace(default=lambda: None))
        fake_gi = types.ModuleType("gi")
        fake_repository = types.ModuleType("gi.repository")
        fake_repository.GLib = fake_glib
        fake_gi.repository = fake_repository
        with mock.patch.dict("sys.modules", {"gi": fake_gi, "gi.repository": fake_repository}):
            with mock.patch.object(fixture.time, "monotonic", return_value=60):
                with self.assertRaises(ValueError):
                    case.pump(predicate)
        predicate.assert_not_called()

        case.deadline = 100
        clock = iter((0, 4, 6))
        predicate = mock.Mock(return_value=True)
        with mock.patch.dict("sys.modules", {"gi": fake_gi, "gi.repository": fake_repository}), \
             mock.patch.object(fixture.time, "monotonic", side_effect=lambda: next(clock)):
            with self.assertRaises(ValueError):
                case.pump(predicate, seconds=5)
        predicate.assert_called_once_with()

    def test_pump_callback_crossing_original_deadline_cannot_run_again(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "inspect")
        case.deadline = 5
        now = [0]
        def dispatch(_blocking):
            now[0] = 6
            return True
        iteration = mock.Mock(side_effect=dispatch)
        context = types.SimpleNamespace(iteration=iteration)
        repository = types.ModuleType("gi.repository")
        repository.GLib = types.SimpleNamespace(MainContext=types.SimpleNamespace(default=lambda: context))
        gi = types.ModuleType("gi")
        gi.repository = repository
        with mock.patch.dict("sys.modules", {"gi": gi, "gi.repository": repository}), \
             mock.patch.object(fixture.time, "monotonic", side_effect=lambda: now[0]), \
             mock.patch.object(fixture.time, "sleep") as sleep:
            with self.assertRaises(ValueError):
                case.pump(lambda: False, seconds=20)
        iteration.assert_called_once_with(False)
        sleep.assert_not_called()

    def test_capture_honors_caller_deadline_and_rejects_output_bounds(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "inspect")
        case.deadline = 100
        output = mock.MagicMock()
        output.__enter__.return_value = output
        output.__exit__.return_value = False
        with mock.patch.object(fixture.tempfile, "TemporaryFile", return_value=output), \
             mock.patch.object(fixture.time, "monotonic", return_value=10), \
             mock.patch.object(case, "spawn"), mock.patch.object(case, "pump", side_effect=ValueError()) as pump:
            with self.assertRaises(ValueError):
                case.capture(["helper"], {}, deadline=12)
        self.assertEqual(pump.call_args.kwargs["deadline"], 12)

        status = types.SimpleNamespace(si_code=fixture.os.CLD_EXITED, si_status=0)
        output.read.return_value = b"x" * (fixture.MAX_CAPTURE + 1)
        output.fileno.return_value = 7
        with mock.patch.object(fixture.tempfile, "TemporaryFile", return_value=output), \
             mock.patch.object(fixture.time, "monotonic", return_value=10), \
             mock.patch.object(fixture.os, "fstat", return_value=types.SimpleNamespace(st_size=0)), \
             mock.patch.object(case, "spawn"), mock.patch.object(case, "pump"), \
             mock.patch.object(case, "observation", return_value=status):
            with self.assertRaises(ValueError):
                case.capture(["helper"], {})
        output.read.return_value = b"x"
        case.capture_bytes = 2 * 1024 * 1024
        with mock.patch.object(fixture.tempfile, "TemporaryFile", return_value=output), \
             mock.patch.object(fixture.time, "monotonic", return_value=10), \
             mock.patch.object(fixture.os, "fstat", return_value=types.SimpleNamespace(st_size=0)), \
             mock.patch.object(case, "spawn"), mock.patch.object(case, "pump"), \
             mock.patch.object(case, "observation", return_value=status):
            with self.assertRaises(ValueError):
                case.capture(["helper"], {})

    def test_pin_client_closes_pidfd_when_process_exits_during_observation(self):
        case = fixture.OwnedCase(1000, 1000, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "inspect")
        case.parent = types.SimpleNamespace(pid=99)
        events = []
        status = "Pid: 1234\nPPid: 99\nUid: 1000 1000 1000 1000\nNSpid: 1234\nState: R\n"
        def opened(path, *args, **kwargs):
            if path == "/proc/1234/status":
                events.append(("status", 1234))
                return io.StringIO(status)
            self.assertEqual(path, "/proc/1234/exe")
            events.append(("exe", 1234))
            return io.BytesIO(b"abc")
        with mock.patch.object(fixture.os, "pidfd_open", side_effect=lambda pid: events.append(("pidfd", pid)) or 55), \
             mock.patch.object(fixture.os, "close", side_effect=lambda fd: events.append(("close", fd))), \
             mock.patch.object(fixture.select, "select", return_value=([55], [], [])), \
             mock.patch("builtins.open", side_effect=opened), \
             mock.patch.object(case, "observation", return_value=None):
            with self.assertRaises(ValueError):
                case.pin_client(1234)
        self.assertEqual(events, [("pidfd", 1234), ("status", 1234), ("exe", 1234), ("close", 55)])
        self.assertIsNone(case.client_pid)
        self.assertIsNone(case.client_fd)

    def test_fixture_cleanup_attempts_reaping_and_all_resources_after_failures(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "inspect")
        children = [types.SimpleNamespace(pid=71, returncode=None, wait=mock.Mock()),
                    types.SimpleNamespace(pid=72, returncode=None, wait=mock.Mock(side_effect=TimeoutError()))]
        case.children = children
        case.client_fd = 55
        peers = [mock.Mock(), mock.Mock()]
        peers[1].close.side_effect = OSError()
        case.pipes = list(peers)
        channels = [mock.Mock(), mock.Mock()]
        channels[1].close.side_effect = OSError()
        case.close_channels = list(channels)
        case.close_peer = channels[0]
        with mock.patch.object(fixture.os, "killpg", side_effect=[PermissionError(), None]) as kill, \
             mock.patch.object(fixture.os, "close", side_effect=OSError()) as close, \
             mock.patch.object(fixture.time, "monotonic", return_value=10):
            self.assertFalse(case.cleanup())
        self.assertEqual(kill.call_args_list, [mock.call(72, fixture.signal.SIGKILL),
                                              mock.call(71, fixture.signal.SIGKILL)])
        for child in children:
            child.wait.assert_called_once_with(timeout=5)
        for peer in peers:
            peer.close.assert_called_once_with()
        for channel in channels:
            channel.close.assert_called_once_with()
        close.assert_called_once_with(55)
        self.assertIsNone(case.client_fd)
        self.assertEqual(case.pipes, [])
        self.assertEqual(case.close_channels, [])
        self.assertIsNone(case.close_peer)

    def test_outer_wait_refuses_late_exit_and_output_overflow(self):
        child, output = object(), mock.Mock()
        exited = types.SimpleNamespace(si_code=runner.os.CLD_EXITED, si_status=0)
        for now, size in ((10, 0), (9, runner.OUTPUT_LIMIT + 1)):
            with self.subTest(now=now, size=size), \
                 mock.patch.object(runner.window, "_observe", return_value=exited), \
                 mock.patch.object(runner.time, "monotonic", return_value=now), \
                 mock.patch.object(runner.os, "fstat", return_value=types.SimpleNamespace(st_size=size)):
                with self.assertRaises(runner.window.FixtureError):
                    runner._wait(child, output, 10)

    def test_failure_phases_are_fixed_and_never_echo_unknown_output(self):
        self.assertEqual(runner._failure_phase(b"WBG_NATIVE_PARENT phase scene\n"), "scene")
        self.assertEqual(runner._failure_phase(b"WBG_NATIVE_PARENT phase prepare\n"), "prepare")
        for text in (b"WBG_NATIVE_PARENT phase arbitrary private value\n",
                     b"WBG_NATIVE_PARENT phase scene\nWBG_NATIVE_PARENT phase launch\n",
                     b"WBG_NATIVE_PARENT phase scene\n" + b"x" * runner.OUTPUT_LIMIT):
            self.assertEqual(runner._failure_phase(text), "unclassified")

    def test_failure_phase_categories_are_exact_and_redacted(self):
        accepted = (
            (b"WBG_NATIVE_PARENT namespace refused\n", "namespace"),
            (b"WBG_NATIVE_PARENT phase control\n", "control"),
            (b"WBG_NATIVE_PARENT phase control-stop\n", "control-stop"),
            (b"WBG_NATIVE_PARENT phase close-control\n", "close-control"),
            (b"WBG_NATIVE_PARENT phase close-request\n", "close-request"),
            (b"WBG_NATIVE_PARENT phase scene-no-toplevel-busy\n",
             "scene-no-toplevel-busy"),
            (b"WBG_NATIVE_PARENT phase stop\n", "stop"),
        )
        for record, expected in accepted:
            with self.subTest(expected=expected):
                self.assertEqual(runner._failure_phase(record), expected)

        private = "synthetic-private-token-42"
        refused = (
            f"WBG_NATIVE_PARENT phase {private}\n".encode(),
            b"WBG_NATIVE_PARENT phase control\nWBG_NATIVE_PARENT phase stop\n",
            b"WBG_NATIVE_PARENT phase scene\n" + b"x" * runner.OUTPUT_LIMIT,
            b"WBG_NATIVE_PARENT phase control " + private.encode() + b"\n",
        )
        for record in refused:
            with self.subTest(record_count=len(record.splitlines())):
                phase = runner._failure_phase(record)
                self.assertIn(phase, {"unclassified", "namespace", "control",
                                      "control-stop", "close-control", "close-request",
                                      "scene-no-toplevel-busy", "stop"})
                self.assertNotIn(private, phase)
                self.assertEqual(phase, "unclassified")

    def test_preparation_uses_exact_normal_cli_and_mapped_nonroot_child(self):
        case = fixture.OwnedCase(1000, 1000, "1" * 64, "inspect")
        case.deadline = 12
        child = object()
        status = types.SimpleNamespace(si_code=fixture.os.CLD_EXITED, si_status=0)
        with mock.patch.object(fixture.time, "monotonic", return_value=10), \
             mock.patch.object(case, "spawn", return_value=child) as spawn, \
             mock.patch.object(case, "pump", side_effect=lambda predicate, **kw: self.assertTrue(predicate())) as pump, \
             mock.patch.object(case, "observation", return_value=status) as observed:
            case.prepare_configuration()
        spawn.assert_called_once_with([
            "/app/wobbegong-native-profile-launcher", "--prepare-new-profile", "/run/wbg/configuration",
            "--client", "/app/wobbegong-encrypted-profile-client", "--wayland", "/run/wbg/wayland-0",
            "--database", "/run/wbg/profile.db", "--authorize-client-sha256", "1" * 64,
            "--trust-configured-wayland-desktop",
        ], user=True)
        self.assertEqual(pump.call_args.kwargs, {"deadline": 12})
        self.assertEqual(observed.call_args_list, [mock.call(child), mock.call(child)])
        self.assertEqual(case.phase, "prepare")
        self.assertIsNone(case.parent)

    def test_preparation_refuses_live_nonzero_signaled_and_late_completion(self):
        for status, final_time in (
            (None, 10),
            (types.SimpleNamespace(si_code=fixture.os.CLD_EXITED, si_status=1), 10),
            (types.SimpleNamespace(si_code=fixture.os.CLD_KILLED, si_status=9), 10),
            (types.SimpleNamespace(si_code=fixture.os.CLD_EXITED, si_status=0), 12),
        ):
            case = fixture.OwnedCase(1000, 1000, "1" * 64, "inspect")
            case.deadline = 12
            with mock.patch.object(fixture.time, "monotonic", side_effect=[10, 10, final_time]), \
                 mock.patch.object(case, "spawn") as spawn, mock.patch.object(case, "pump"), \
                 mock.patch.object(case, "observation", return_value=status):
                with self.assertRaises(ValueError):
                    case.prepare_configuration()
            spawn.assert_called_once()
            self.assertIsNone(case.parent)

    def test_preparation_keeps_original_deadline_and_propagates_observation_failure(self):
        case = fixture.OwnedCase(1000, 1000, "1" * 64, "inspect")
        case.deadline = 12
        with mock.patch.object(fixture.time, "monotonic", return_value=12), \
             mock.patch.object(case, "spawn") as spawn:
            with self.assertRaises(ValueError):
                case.prepare_configuration()
        spawn.assert_not_called()
        with mock.patch.object(fixture.time, "monotonic", return_value=10), \
             mock.patch.object(case, "spawn") as spawn, \
             mock.patch.object(case, "pump", side_effect=ValueError()) as pump:
            with self.assertRaises(ValueError):
                case.prepare_configuration()
        spawn.assert_called_once()
        self.assertEqual(pump.call_args.kwargs, {"deadline": 12})
        self.assertIsNone(case.parent)

    def test_report_rejects_missing_duplicate_wrong_trailing_truncated_oversize_and_forged(self):
        good = b"WBG_NATIVE_PARENT inspect passed\n"
        bad = (
            b"compiler noise\n",
            b"WBG_NATIVE_PARENT inspect passed\nWBG_NATIVE_PARENT inspect passed\n",
            b"WBG_NATIVE_PARENT source-lock passed\n",
            b"WBG_NATIVE_PARENT inspect passed\ntrailing\n",
            good[:-1],
            good + b"x" * (runner.OUTPUT_LIMIT + 1),
            b"WBG_NATIVE_PARENT inspect failed\n",
        )
        for output in bad:
            with self.subTest(output=output[:40]):
                with self.assertRaises(runner.window.FixtureError):
                    runner._report(output, "inspect")
        result = runner._report(good, "inspect")
        self.assertEqual(result["case"], "inspect")
        self.assertFalse(result["production_admission"])

    def test_scene_accepts_one_exact_mapped_buffered_painted_view(self):
        title = fixture.TITLE
        scene = (b"Weston scene graph at 1\n"
                 b"\tView 0 (role xdg_toplevel, PID 1234, surface ID 8, " + title + b", 0x1):\n"
                 b"\t\tSHM buffer\n\t\t\twidth: 64, height: 64\n"
                 b"\t\tpaint nodes:\n\t\t\tpaint node 0x2:\n")
        self.assertTrue(fixture._scene_has_view(scene, 1234, title))
        self.assertTrue(fixture._scene_has_view(scene.replace(b"SHM buffer", b"dmabuf buffer"), 1234, title))

        wrong = (
            (scene, 1235, title),
            (scene, 1234, b"other"),
            (scene.replace(b"SHM buffer", b"unrecognized buffer"), 1234, title),
            (scene.replace(b"paint node 0x2:", b"unrecognized node"), 1234, title),
            (scene.replace(title, b"Other view"), 1234, title),
            (scene.replace(b"PID 1234", b"PID 12340"), 1234, title),
        )
        for candidate, pid, requested in wrong:
            with self.subTest(pid=pid, requested=requested):
                self.assertFalse(fixture._scene_has_view(candidate, pid, requested))

        duplicate = scene + scene.split(b"Weston scene graph at 1\n", 1)[1]
        self.assertFalse(fixture._scene_has_view(duplicate, 1234, title))

    def test_scene_rejects_unmapped_borrowed_malformed_and_bounded_input(self):
        title = fixture.TITLE
        prefix = (b"Weston scene graph at 1\n"
                  b"\tView 0 (role xdg_toplevel, PID 1234, surface ID 8, " + title + b", 0x1):\n")
        body = b"\t\tSHM buffer\n\t\t\tpaint node 0x2:\n"
        valid = prefix + body
        self.assertTrue(fixture._scene_has_view(valid, 1234, title))
        for marker in (b"[view is not mapped!]", b"[surface is not mapped!]",
                       b"[buffer not available]", b"[no paint nodes]"):
            with self.subTest(marker=marker):
                self.assertFalse(fixture._scene_has_view(prefix + b"\t\t" + marker + b"\n" + body, 1234, title))
        other = b"\tView 1 (role xdg_toplevel, PID 4321, surface ID 9, other, 0x3):\n"
        for missing, present in ((b"\t\tSHM buffer\n", b"\t\t\tpaint node 0x2:\n"),
                                 (b"\t\t\tpaint node 0x2:\n", b"\t\tSHM buffer\n")):
            self.assertFalse(fixture._scene_has_view(prefix + present + other + missing, 1234, title))
        malformed = (b"", valid[:-1], valid + b"\0\n", valid.split(b"\n", 1)[1],
                     valid + b"x" * fixture.MAX_CAPTURE + b"\n", valid + b"x\n" * 1024,
                     valid + other * 64)
        for scene in malformed:
            with self.subTest(length=len(scene)):
                self.assertFalse(fixture._scene_has_view(scene, 1234, title))
        for pid, requested in ((0, title), (2**31, title), (1234, b""), (1234, b"x" * 129)):
            self.assertFalse(fixture._scene_has_view(valid, pid, requested))

    def test_cli_requires_control_before_run_or_allocation(self):
        for arguments, expected in ((["--weston-prefix", "/synthetic/prefix",
                                      "--weston-debug", "/synthetic/debug", "--case", "inspect"], 2),
                                    (["--help"], 0)):
            with self.subTest(arguments=arguments), \
                 mock.patch.object(runner.sys, "argv", ["runner", *arguments]), \
                 mock.patch.object(runner.sys, "stdout", new_callable=io.StringIO), \
                 mock.patch.object(runner.sys, "stderr", new_callable=io.StringIO), \
                 mock.patch.object(runner, "run") as run, \
                 mock.patch.object(runner.tempfile, "mkdtemp") as directory, \
                 mock.patch.object(runner.tempfile, "TemporaryFile") as output, \
                 mock.patch.object(runner.subprocess, "Popen") as spawn:
                with self.assertRaises(SystemExit) as exited:
                    runner.main()
                self.assertEqual(exited.exception.code, expected)
                for operation in (run, directory, output, spawn):
                    operation.assert_not_called()

    def test_close_module_cli_requires_exact_case_before_side_effects(self):
        base = ["runner", "--weston-prefix", "/synthetic/prefix",
                "--weston-debug", "/synthetic/debug", "--weston-control", "/synthetic/control"]
        cases = ((["--case", "window-close"], 2),
                 (["--case", "authenticated-window-close"], 2),
                 (["--case", "inspect", "--close-module", "/synthetic/close.so"], 2),
                 (["--case", "window-close", "--close-module", "/synthetic/close.so"], 0),
                 (["--case", "authenticated-window-close", "--close-module", "/synthetic/close.so"], 0))
        for extra, status in cases:
            with self.subTest(extra=extra), \
                 mock.patch.object(runner.sys, "argv", base + extra), \
                 mock.patch.object(runner.sys, "stdout", new_callable=io.StringIO), \
                 mock.patch.object(runner.sys, "stderr", new_callable=io.StringIO), \
                 mock.patch.object(runner, "run", return_value={"passed": True}) as run, \
                 mock.patch.object(runner.tempfile, "mkdtemp") as directory:
                if status:
                    with self.assertRaises(SystemExit) as exited:
                        runner.main()
                    self.assertEqual(exited.exception.code, status)
                    run.assert_not_called()
                else:
                    self.assertEqual(runner.main(), 0)
                    run.assert_called_once_with(Path("/synthetic/prefix"), Path("/synthetic/debug"),
                        extra[1], Path("/synthetic/control"), Path("/synthetic/close.so"), None, None)
                directory.assert_not_called()

    def test_authenticated_parent_report_never_claims_a_ceremony_or_custody(self):
        case = "authenticated-window-close"
        report = runner._report(f"WBG_NATIVE_PARENT {case} passed\n".encode("ascii"), case)
        self.assertTrue(report["authentication_configured"])
        self.assertTrue(report["idle_counter_fixture"])
        for field in ("authentication_attempted", "custody_unlocked", "production_admission"):
            self.assertIs(report[field], False)
        with self.assertRaises(runner.window.FixtureError):
            runner._report(b"WBG_NATIVE_PARENT window-close passed\n", case)

    def test_ordinary_launcher_arguments_never_prepare_authentication(self):
        for name in ("inspect", "source-lock", "parent-term", "window-close", "keyboard-close"):
            case = fixture.OwnedCase(1000, 1000, "1" * 64, name)
            with mock.patch.object(fixture.Path, "read_bytes", side_effect=AssertionError("no auth configuration")), \
                 mock.patch.object(fixture.socket, "socket", side_effect=AssertionError("no counter socket")):
                self.assertEqual(case.launch_arguments(), [
                    "/app/wobbegong-native-profile-launcher", "--config", "/run/wbg/configuration",
                    "--authorize-client-sha256", "1" * 64, "--trust-configured-wayland-desktop"])
            self.assertIsNone(case.counter_probe)

    def test_cleanup_retires_counter_probe_after_other_owned_handle_errors(self):
        case = fixture.OwnedCase(1000, 1000, "1" * 64, "authenticated-window-close")
        broken, probe = mock.Mock(), mock.Mock()
        broken.close.side_effect = OSError()
        case.close_channels = [broken]
        case.counter_probe = probe
        self.assertFalse(case.cleanup())
        probe.close.assert_called_once_with()
        self.assertIsNone(case.counter_probe)

    def test_close_channel_has_exact_bounded_packet_and_reply(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "window-close")
        case.deadline = 15
        with self.assertRaises(ValueError):
            case.request_window_close(1234)
        for reply in (b"R", b"C", b"", b"CC", b"private-looking synthetic value"):
            case.close_peer = mock.Mock()
            case.close_peer.send.return_value = 16
            case.close_peer.recv.return_value = reply
            with mock.patch.object(case, "pump") as pump, \
                 mock.patch.object(fixture.time, "monotonic", return_value=10):
                if reply in (b"R", b"C"):
                    self.assertEqual(case.request_window_close(1234), reply)
                else:
                    with self.assertRaises(ValueError):
                        case.request_window_close(1234)
                self.assertEqual(pump.call_args.args[1], 2)
                self.assertEqual(pump.call_args.kwargs, {"deadline": 12})
                with mock.patch.object(fixture.select, "select", return_value=([case.close_peer], [], [])) as ready:
                    self.assertTrue(pump.call_args.args[0]())
                    ready.assert_called_once_with([case.close_peer], [], [], 0)
            packet = case.close_peer.send.call_args.args[0]
            self.assertEqual(fixture.struct.unpack("!4I", packet), (0x57424731, 1, 1234, 0))
            case.close_peer.recv.assert_called_once_with(2)

    def test_close_channel_refuses_bad_identity_partial_send_and_late_reply(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "window-close")
        for pid, sent, late in ((0, 16, False), (2**31, 16, False),
                                (1234, 15, False), (1234, 16, True)):
            case.close_peer = mock.Mock()
            case.close_peer.send.return_value = sent
            with self.subTest(pid=pid, sent=sent, late=late), \
                 mock.patch.object(case, "pump", side_effect=ValueError()) as pump:
                with self.assertRaises(ValueError):
                    case.request_window_close(pid)
                case.close_peer.recv.assert_not_called()
                if late:
                    pump.assert_called_once()
                else:
                    pump.assert_not_called()
                if pid in (0, 2**31):
                    case.close_peer.send.assert_not_called()

    def test_spawn_inherits_only_explicit_fixture_descriptors(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "window-close")
        with mock.patch.object(fixture.subprocess, "Popen") as spawn:
            case.spawn(["/synthetic/normal-child"])
            self.assertEqual(spawn.call_args.kwargs["pass_fds"], ())
            self.assertTrue(spawn.call_args.kwargs["close_fds"])
            case.spawn(["/synthetic/compositor"], user=True, pass_fds=(55,))
            self.assertEqual(spawn.call_args.kwargs["pass_fds"], (55,))
            self.assertTrue(spawn.call_args.kwargs["close_fds"])
            self.assertTrue(spawn.call_args.kwargs["start_new_session"])

    def test_close_channel_retains_deadline_before_send_and_after_receive(self):
        case = fixture.OwnedCase(1000, 1000, "0" * 64, "window-close")
        case.deadline = 10
        for times, transmitted in (([10, 10], False), ([9, 9, 10], True)):
            case.close_peer = mock.Mock()
            case.close_peer.send.return_value = 16
            case.close_peer.recv.return_value = b"C"
            with self.subTest(transmitted=transmitted), \
                 mock.patch.object(fixture.time, "monotonic", side_effect=times), \
                 mock.patch.object(case, "pump") as pump:
                with self.assertRaises(ValueError):
                    case.request_window_close(1234)
                if transmitted:
                    self.assertEqual(pump.call_args.kwargs, {"deadline": 10})
                    case.close_peer.recv.assert_called_once_with(2)
                else:
                    case.close_peer.send.assert_not_called()
                    pump.assert_not_called()

    def test_keyboard_module_cli_is_explicit_exclusive_and_case_bound(self):
        base = ["runner", "--weston-prefix", "/synthetic/prefix",
                "--weston-debug", "/synthetic/debug", "--weston-control", "/synthetic/control"]
        for name in runner.CASES:
            for close in (False, True):
                for keyboard in (False, True):
                    extra = ["--case", name]
                    if close:
                        extra += ["--close-module", "/synthetic/close.so"]
                    if keyboard:
                        extra += ["--input-module", "/synthetic/input.so"]
                    allowed = ((name in runner.CLOSE_CASES) == close
                               and (name in runner.INPUT_CASES) == keyboard)
                    with self.subTest(case=name, close=close, keyboard=keyboard), \
                         mock.patch.object(runner.sys, "argv", base + extra), \
                         mock.patch.object(runner.sys, "stdout", new_callable=io.StringIO), \
                         mock.patch.object(runner.sys, "stderr", new_callable=io.StringIO), \
                         mock.patch.object(runner, "run", return_value={"passed": True}) as run, \
                         mock.patch.object(runner.tempfile, "mkdtemp") as directory:
                        if allowed:
                            self.assertEqual(runner.main(), 0)
                            run.assert_called_once_with(Path("/synthetic/prefix"), Path("/synthetic/debug"),
                                name, Path("/synthetic/control"),
                                Path("/synthetic/close.so") if close else None,
                                Path("/synthetic/input.so") if keyboard else None, None)
                        else:
                            with self.assertRaises(SystemExit) as exited:
                                runner.main()
                            self.assertEqual(exited.exception.code, 2)
                            run.assert_not_called()
                        directory.assert_not_called()

    def test_keyboard_reports_never_assert_human_or_authentication_acceptance(self):
        for name in (item for item in runner.INPUT_CASES if item != runner.CEREMONY):
            with self.subTest(case=name):
                report = runner._report(f"WBG_NATIVE_PARENT {name} passed\n".encode("ascii"), name)
                self.assertIs(report["synthetic_keyboard_input"], True)
                for field in ("human_consent", "authentication_attempted", "custody_unlocked", "production_admission"):
                    self.assertIs(report[field], False)
                if name in runner.AUTH_CASES:
                    self.assertIs(report["idle_counter_fixture"], True)
                    self.assertIs(report["authentication_configured"], True)
                else:
                    self.assertNotIn("authentication_configured", report)

    def test_keyboard_channel_transmits_only_exact_fixed_navigation(self):
        for action in (1, 2, 3):
            for reply in (b"K", b"R", b"", b"KK", b"C", b"untrusted reply"):
                case = fixture.OwnedCase(1000, 1000, "1" * 64, "keyboard-close")
                case.deadline = 15
                case.input_peer = mock.Mock()
                case.input_peer.send.return_value = 16
                case.input_peer.recv.return_value = reply
                with self.subTest(action=action, reply=reply), \
                     mock.patch.object(case, "pump") as pump, \
                     mock.patch.object(fixture.time, "monotonic", return_value=10):
                    if reply in (b"K", b"R"):
                        self.assertEqual(case.request_input(1234, action), reply)
                    else:
                        with self.assertRaises(ValueError):
                            case.request_input(1234, action)
                    self.assertEqual(pump.call_args.args[1], 2)
                    self.assertEqual(pump.call_args.kwargs, {"deadline": 12})
                    with mock.patch.object(fixture.select, "select", return_value=([case.input_peer], [], [])) as ready:
                        self.assertTrue(pump.call_args.args[0]())
                        ready.assert_called_once_with([case.input_peer], [], [], 0)
                self.assertEqual(fixture.struct.unpack("!4I", case.input_peer.send.call_args.args[0]),
                                 (0x57424b31, 1, 1234, action))
                self.assertEqual(case.input_requests, 1)
                case.input_peer.recv.assert_called_once_with(2)

    def test_keyboard_channel_refuses_bad_target_action_and_exhausted_budget(self):
        for pid, action, used in ((0, 1, 0), (1, 1, 0), (2**31, 1, 0), (True, 1, 0),
                                  (1234.0, 1, 0), (1234, True, 0), (1234, 0, 0),
                                  (1234, 4, 0), (1234, b"text", 0), (1234, 1, -1),
                                  (1234, 1, 8), (1234, 1, 9)):
            case = fixture.OwnedCase(1000, 1000, "1" * 64, "keyboard-close")
            case.input_peer = mock.Mock()
            case.input_requests = used
            with self.subTest(pid=pid, action=action, used=used), mock.patch.object(case, "pump") as pump:
                with self.assertRaises(ValueError):
                    case.request_input(pid, action)
                case.input_peer.send.assert_not_called()
                pump.assert_not_called()
            self.assertEqual(case.input_requests, used)
        case.input_peer = None
        with self.assertRaises(ValueError):
            case.request_input(1234, 1)

    def test_keyboard_channel_fences_partial_send_and_original_deadline(self):
        for sent, times, received in ((15, [8, 8], False), (16, [10, 10], False),
                                      (16, [9, 9, 10], True)):
            case = fixture.OwnedCase(1000, 1000, "1" * 64, "keyboard-close")
            case.deadline = 10
            case.input_peer = mock.Mock()
            case.input_peer.send.return_value = sent
            case.input_peer.recv.return_value = b"K"
            with self.subTest(sent=sent, times=times), \
                 mock.patch.object(fixture.time, "monotonic", side_effect=times), \
                 mock.patch.object(case, "pump") as pump:
                with self.assertRaises(ValueError):
                    case.request_input(1234, 1)
                if received:
                    self.assertEqual(pump.call_args.kwargs, {"deadline": 10})
                    case.input_peer.recv.assert_called_once_with(2)
                else:
                    case.input_peer.recv.assert_not_called()
                    pump.assert_not_called()
                if times[0] == 10:
                    case.input_peer.send.assert_not_called()

    def test_keyboard_channel_budget_counts_rejected_targets_and_cleanup(self):
        case = fixture.OwnedCase(1000, 1000, "1" * 64, "keyboard-close")
        case.input_peer = mock.Mock()
        peer = case.input_peer
        peer.send.return_value = 16
        peer.recv.return_value = b"R"
        case.close_channels.append(peer)
        with mock.patch.object(case, "pump"):
            for _ in range(8):
                self.assertEqual(case.request_input(1234, 1), b"R")
            with self.assertRaises(ValueError):
                case.request_input(1234, 1)
        self.assertEqual(peer.send.call_count, 8)
        self.assertTrue(case.cleanup())
        peer.close.assert_called_once_with()
        self.assertIsNone(case.input_peer)

    def test_keyboard_retirement_requires_peer_eof_and_clean_compositor_exit(self):
        for data, code, status in ((b"", fixture.os.CLD_EXITED, 0), (b"K", fixture.os.CLD_EXITED, 0),
                                   (b"", fixture.os.CLD_KILLED, 9), (b"", fixture.os.CLD_EXITED, 1)):
            case = fixture.OwnedCase(1000, 1000, "1" * 64, "keyboard-close")
            case.input_peer = mock.Mock()
            case.input_peer.recv.return_value = data
            compositor = mock.Mock()
            outcomes = [None, types.SimpleNamespace(si_code=code, si_status=status)]
            with self.subTest(data=data, code=code, status=status), \
                 mock.patch.object(case, "observation", side_effect=outcomes), \
                 mock.patch.object(case, "pump") as pump:
                if data == b"" and code == fixture.os.CLD_EXITED and status == 0:
                    case.retire_input(compositor)
                else:
                    with self.assertRaises(ValueError):
                        case.retire_input(compositor)
                case.input_peer.shutdown.assert_called_once_with(fixture.socket.SHUT_WR)
                case.input_peer.recv.assert_called_once_with(2)
                self.assertTrue(all(call.args[1] == 2 for call in pump.call_args_list))
                if data:
                    compositor.send_signal.assert_not_called()
                else:
                    compositor.send_signal.assert_called_once_with(fixture.signal.SIGTERM)

    def test_keyboard_retirement_never_renews_channel_or_compositor_deadline(self):
        for times, stopped in (([9, 10], False), ([9, 9, 10], False),
                               ([9, 9, 9, 10], True)):
            case = fixture.OwnedCase(1000, 1000, "1" * 64, "keyboard-close")
            case.deadline = 10
            case.input_peer = mock.Mock()
            case.input_peer.recv.return_value = b""
            compositor = mock.Mock()
            with self.subTest(times=times), \
                 mock.patch.object(fixture.time, "monotonic", side_effect=times), \
                 mock.patch.object(case, "observation", side_effect=[None,
                     types.SimpleNamespace(si_code=fixture.os.CLD_EXITED, si_status=0)]), \
                 mock.patch.object(case, "pump") as pump:
                with self.assertRaises(ValueError):
                    case.retire_input(compositor)
                self.assertTrue(all(call.kwargs == {"deadline": 10} for call in pump.call_args_list))
                if stopped:
                    compositor.send_signal.assert_called_once_with(fixture.signal.SIGTERM)
                else:
                    compositor.send_signal.assert_not_called()
                if len(times) == 2:
                    case.input_peer.shutdown.assert_not_called()


class NativeParentAuthenticationTests(unittest.TestCase):
    @staticmethod
    def record(uid=1000, last=0, following=0):
        payload = b"WBGAUTHATTEMPT01" + uid.to_bytes(4, "big") + last.to_bytes(8, "big") + following.to_bytes(8, "big")
        return payload + hashlib.sha256(payload).digest()

    def test_counter_evidence_requires_exact_uid_checksum_length_and_interval(self):
        self.assertEqual(authentication._ledger(self.record(), 1000), (0, 0))
        charged = self.record(last=1, following=30_000_000_001)
        self.assertEqual(authentication._ledger(charged, 1000), (1, 30_000_000_001))
        for value in (charged[:-1], charged + b"x", charged[:36] + b"0" * 32,
                      self.record(uid=1001), self.record(last=0, following=30_000_000_000),
                      self.record(last=1, following=30_000_000_000), self.record(last=2, following=1),
                      b"X" + charged[1:]):
            with self.subTest(length=len(value)), self.assertRaises(ValueError):
                authentication._ledger(value, 1000)

    def test_full_ceremony_report_distinguishes_synthetic_boundaries(self):
        report = runner._report(b"WBG_NATIVE_PARENT authenticated-unlock-lock passed\n", runner.CEREMONY)
        for name in ("authentication_configured", "authentication_attempted", "custody_unlocked",
                     "standalone_counter", "synthetic_pam", "memory_only_secret_service", "lock_and_reopen"):
            self.assertIs(report[name], True)
        for name in ("human_consent", "production_admission", "idle_counter_fixture"):
            self.assertIs(report[name], False)
        self.assertIs(runner._report(b"WBG_NATIVE_PARENT authenticated-keyboard-close passed\n",
                                    "authenticated-keyboard-close")["authentication_attempted"], False)

    def test_public_dummy_input_requires_explicit_ceremony_and_is_one_shot(self):
        case = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
        case.deadline = 10
        case.input_peer = mock.Mock()
        case.input_peer.send.return_value = 16
        case.input_peer.recv.return_value = b"K"
        with mock.patch.object(fixture.time, "monotonic", return_value=1), mock.patch.object(case, "pump"):
            self.assertEqual(case.request_input(1234, 4), b"K")
            self.assertEqual(fixture.struct.unpack("!4I", case.input_peer.send.call_args.args[0]),
                             (0x57424b31, 1, 1234, 4))
            with self.assertRaises(ValueError):
                case.request_input(1234, 4)
        case.input_peer.send.assert_called_once()
        self.assertEqual(case.input_requests, 1)
        case.case = "authenticated-keyboard-close"
        case.input_submitted = False
        with self.assertRaises(ValueError):
            case.request_input(1234, 4)

    def test_fresh_ledger_rejects_content_symlink_and_wrong_container(self):
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "target"
            target.mkdir()
            ledger = target / "wbg-parent-counter.synthetic"
            ledger.mkdir(mode=0o755)
            _fresh_ledger(ledger, fixture.os.getuid())
            with self.assertRaises(ValueError):
                _fresh_ledger(ledger, fixture.os.getuid() + 1)
            alias = target / "wbg-parent-counter.alias"
            alias.symlink_to(ledger)
            with self.assertRaises(ValueError):
                _fresh_ledger(alias, fixture.os.getuid())
            (ledger / "already-present").touch()
            with self.assertRaises(ValueError):
                _fresh_ledger(ledger, fixture.os.getuid())

    def test_authentication_cleanup_attempts_both_observers_after_failure(self):
        value = authentication.Authentication(mock.Mock())
        value.prompt_fd = 99
        value.connection = mock.Mock()
        connection = value.connection
        with mock.patch.object(authentication.os, "close", side_effect=OSError), self.assertRaises(ValueError):
            value.close()
        connection.close.assert_called_once()
        self.assertIsNone(value.prompt_fd)
        self.assertIsNone(value.connection)

    def test_frame_diagnostics_are_explicit_and_full_ceremony_only(self):
        base = ["runner", "--weston-prefix", "/synthetic/prefix", "--weston-debug", "/synthetic/debug",
                "--weston-control", "/synthetic/control", "--screenshooter", "/synthetic/observer"]
        for name in runner.CASES:
            arguments = base + ["--case", name]
            if name in runner.INPUT_CASES:
                arguments += ["--input-module", "/synthetic/input.so"]
            if name in runner.CLOSE_CASES:
                arguments += ["--close-module", "/synthetic/close.so"]
            with self.subTest(case=name), \
                 mock.patch.object(runner.sys, "argv", arguments), \
                 mock.patch.object(runner.sys, "stdout", new_callable=io.StringIO), \
                 mock.patch.object(runner.sys, "stderr", new_callable=io.StringIO), \
                 mock.patch.object(runner, "run", return_value={"passed": True}) as run, \
                 mock.patch.object(runner.tempfile, "mkdtemp") as directory:
                if name == runner.CEREMONY:
                    self.assertEqual(runner.main(), 0)
                    self.assertEqual(run.call_args.args[-1], Path("/synthetic/observer"))
                else:
                    with self.assertRaises(SystemExit) as exited:
                        runner.main()
                    self.assertEqual(exited.exception.code, 2)
                    run.assert_not_called()
                directory.assert_not_called()

    def test_public_frames_refuse_prompt_debit_or_unbounded_index_before_spawn(self):
        for index, prompt, debit in ((3, None, 0), (-1, None, 0), (0, 1234, 0), (0, None, 1)):
            owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
            value = authentication.Authentication(owner)
            value.prompt_pid = prompt
            with self.subTest(index=index, prompt=prompt, debit=debit), \
                 mock.patch.object(authentication.Path, "exists", return_value=True), \
                 mock.patch.object(value, "counter_record", return_value=(debit, 0)), \
                 mock.patch.object(owner, "spawn") as spawn, \
                 mock.patch.object(owner, "pin_client") as pin:
                with self.assertRaises(ValueError):
                    value.public_frame(index, {})
                spawn.assert_not_called()
                pin.assert_not_called()
        with mock.patch.object(authentication.Path, "exists", return_value=False), \
             mock.patch.object(value, "counter_record") as counter:
            value.public_frame(0, {})
            counter.assert_not_called()

    def test_post_prompt_frames_require_terminal_prompt_unchanged_debit_and_custody(self):
        for index, terminal, charged, unchanged, held in (
                (3, False, True, True, True), (4, True, False, True, True),
                (3, True, True, False, True), (4, True, True, True, False),
                (5, True, True, True, True)):
            owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
            value = authentication.Authentication(owner)
            value.prompt_pid, value.prompt_fd = 1234, 55
            value.charged_record = (1, 30_000_000_001) if charged else None
            with self.subTest(index=index, terminal=terminal, charged=charged, unchanged=unchanged, held=held), \
                 mock.patch.object(authentication.Path, "exists", return_value=True), \
                 mock.patch.object(authentication.select, "select", return_value=([55] if terminal else [], [], [])), \
                 mock.patch.object(value, "counter_record", return_value=(1, 30_000_000_001) if unchanged else (2, 30_000_000_002)), \
                 mock.patch.object(value, "held", return_value=held), \
                 mock.patch.object(owner, "spawn") as spawn:
                with self.assertRaises(ValueError):
                    value.public_frame(index, {})
                spawn.assert_not_called()

    def test_prompt_identity_pins_before_metadata_and_retires_failed_descriptor(self):
        for changed, exited in ((False, False), (True, False), (False, True)):
            owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
            owner.parent = types.SimpleNamespace(pid=99)
            value = authentication.Authentication(owner)
            value.prompt_digest = hashlib.sha256(b"abc").hexdigest()
            events = []
            status = "Pid: 1234\nPPid: 99\nUid: 1000 1000 1000 1000\nNSpid: 1234\nState: R\n"
            def opened(path, *args, **kwargs):
                events.append(path)
                if path == "/proc/1234/status":
                    return io.StringIO(status)
                self.assertEqual(path, "/proc/1234/exe")
                return io.BytesIO(b"other" if changed else b"abc")
            with self.subTest(changed=changed, exited=exited), \
                 mock.patch.dict("sys.modules", {"native_profile_launcher_fixture": fixture}), \
                 mock.patch.object(authentication.os, "pidfd_open", side_effect=lambda pid: events.append("pidfd") or 55), \
                 mock.patch.object(authentication.os, "close") as close, \
                 mock.patch.object(authentication.select, "select", return_value=([55] if exited else [], [], [])), \
                 mock.patch("builtins.open", side_effect=opened), \
                 mock.patch.object(owner, "observation", return_value=None):
                if changed or exited:
                    with self.assertRaises(ValueError):
                        value.pin_prompt(1234)
                    close.assert_called_once_with(55)
                    self.assertIsNone(value.prompt_fd)
                else:
                    value.pin_prompt(1234)
                    value.pin_prompt(1234)
                    self.assertEqual(value.prompt_fd, 55)
                    with self.assertRaises(ValueError):
                        value.pin_prompt(1235)
                    close.assert_not_called()
                self.assertEqual(events[:3], ["pidfd", "/proc/1234/status", "/proc/1234/exe"])
                self.assertEqual(events.count("/proc/1234/exe"), 1)

    def test_custody_observer_rejects_late_results_under_original_deadline(self):
        owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
        owner.deadline = 10
        value = authentication.Authentication(owner)
        value.connection = mock.Mock()
        invoke = value.connection.get_object.return_value.get_dbus_method.return_value
        with mock.patch.object(authentication.time, "monotonic", side_effect=[9, 9, 10]):
            with self.assertRaises(ValueError):
                value._call("NameHasOwner", "synthetic")
        invoke.assert_called_once_with("synthetic", timeout=1)
        value.connection.reset_mock()
        with mock.patch.object(authentication.time, "monotonic", return_value=10):
            with self.assertRaises(ValueError):
                value._call("NameHasOwner", "synthetic")
        value.connection.get_object.assert_not_called()

    def test_prompt_discovery_does_not_accept_pre_exec_candidate_or_extend_scan_budget(self):
        owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
        owner.parent, owner.client_pid = types.SimpleNamespace(pid=99), 88
        value = authentication.Authentication(owner)
        # A Path-like stub supplies one bounded direct-parent child list.
        task = mock.MagicMock(name="task")
        task.name = "99"
        task.__truediv__.return_value.open.return_value.__enter__.return_value.read.return_value = "88 1234"
        with mock.patch.object(owner, "observation", return_value=None), \
             mock.patch.object(authentication.Path, "iterdir", return_value=iter([task])), \
             mock.patch.object(value, "pin_prompt", side_effect=authentication._PromptNotExecutedYet()) as pin:
            self.assertFalse(value.find_prompt())
            pin.assert_called_once_with(1234)
        self.assertIsNone(value.prompt_fd)
        self.assertIsNone(value.prompt_pid)
        self.assertEqual(value.prompt_scans, 1)
        value.prompt_scans = 512
        with mock.patch.object(owner, "observation", return_value=None), \
             mock.patch.object(authentication.Path, "iterdir") as tasks:
            with self.assertRaises(ValueError):
                value.find_prompt()
            tasks.assert_not_called()

    def test_prompt_scan_bounds_precede_unbounded_child_observation(self):
        owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
        owner.parent = types.SimpleNamespace(pid=99)
        value = authentication.Authentication(owner)
        value.prompt_scans = 512
        with mock.patch.object(owner, "observation", return_value=None), \
             mock.patch.object(authentication.Path, "iterdir") as paths, \
             mock.patch.object(value, "pin_prompt") as pin:
            with self.assertRaises(ValueError):
                value.find_prompt()
            paths.assert_not_called()
            pin.assert_not_called()
        value.prompt_scans = 0
        tasks = [Path(f"/proc/99/task/{index}") for index in range(65)]
        with mock.patch.object(owner, "observation", return_value=None), \
             mock.patch.object(authentication.Path, "iterdir", return_value=iter(tasks)), \
             mock.patch.object(authentication.Path, "open", side_effect=lambda *a, **k: io.StringIO("")) as opened, \
             mock.patch.object(value, "pin_prompt") as pin:
            with self.assertRaises(ValueError):
                value.find_prompt()
            self.assertEqual(opened.call_count, 64)
            pin.assert_not_called()

    def test_prompt_accounting_requires_bounded_exact_parent_and_live_rechecks(self):
        owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
        owner.parent = types.SimpleNamespace(pid=99)
        value = authentication.Authentication(owner)
        value.prompt_pid = 1234
        fields = ["R", "99"] + ["0"] * 9 + ["12", "34"] + ["0"] * 9
        good = "1234 (public) " + " ".join(fields)
        for record in (good, good.replace("1234 (", "1235 ("), good.replace("R 99", "R 98"),
                       good.replace("12 34", "bad 34"), good + " " * 4097):
            with self.subTest(valid=record == good), mock.patch("builtins.open", return_value=io.StringIO(record)), \
                 mock.patch.object(value, "pin_prompt") as pin:
                if record == good:
                    self.assertEqual(value.prompt_ticks(), 46)
                    self.assertEqual(pin.call_args_list, [mock.call(1234), mock.call(1234)])
                else:
                    with self.assertRaises(ValueError):
                        value.prompt_ticks()
                    pin.assert_called_once_with(1234)

    def test_settling_never_accepts_an_exited_parent_or_substitutes_readiness(self):
        for phase, expected in (("prompt-scene", "prompt-parent-exited"),
                                ("select", "select-parent-exited"), ("prompt-submit", "prompt-submit-parent-exited"),
                                ("unknown", "navigation-parent-exited")):
            owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
            owner.parent = object()
            owner.phase = phase
            value = authentication.Authentication(owner)
            with mock.patch.object(owner, "pump") as pump, \
                 mock.patch.object(owner, "observation", return_value=object()), \
                 mock.patch.object(owner, "pin_client") as pin:
                with self.assertRaises(ValueError):
                    value._pause(.1)
                self.assertEqual(pump.call_args.args[1], .1 + .2)
                pin.assert_not_called()
            self.assertEqual(owner.phase, expected)

    def test_lock_navigation_distinguishes_orderly_retirement_from_failure(self):
        for stage in ("ui-lock-navigation", "ui-lock-activation"):
            for code, status in ((fixture.os.CLD_EXITED, 0), (fixture.os.CLD_EXITED, 1),
                                 (fixture.os.CLD_KILLED, 9)):
                owner = fixture.OwnedCase(1000, 1000, "1" * 64, runner.CEREMONY)
                owner.parent, owner.phase = object(), stage
                value = authentication.Authentication(owner)
                outcome = types.SimpleNamespace(si_code=code, si_status=status)
                with self.subTest(stage=stage, code=code, status=status), \
                     mock.patch.object(owner, "pump"), \
                     mock.patch.object(owner, "observation", return_value=outcome), \
                     mock.patch.object(owner, "pin_client") as pin:
                    with self.assertRaises(ValueError):
                        value._pause(.1)
                    pin.assert_not_called()
                expected = stage + ("-parent-retired" if code == fixture.os.CLD_EXITED and status == 0
                                    else "-parent-failed")
                self.assertEqual(owner.phase, expected)
                self.assertEqual(runner._failure_phase(("WBG_NATIVE_PARENT phase " + expected + "\n").encode()),
                                 expected)


if __name__ == "__main__":
    unittest.main()
