from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_gtk_window_tests as runner


CLD_EXITED = getattr(os, "CLD_EXITED", None)
CLD_KILLED = getattr(os, "CLD_KILLED", None)
EXITED_ZERO = SimpleNamespace(si_code=CLD_EXITED, si_status=0)
SUCCESS = b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;\n"
LINUX_WAITID = (
    sys.platform == "linux"
    and CLD_EXITED is not None
    and CLD_KILLED is not None
    and all(hasattr(os, name) for name in ("P_PID", "WEXITED", "WNOHANG", "WNOWAIT"))
)


@unittest.skipUnless(sys.platform == "linux", "Linux-only GTK/Wayland harness")
class GtkWindowHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.prefix = self.root / "weston"
        for relative in (
            "bin/weston",
            "lib/libweston-15/headless-backend.so",
            "lib/weston/kiosk-shell.so",
        ):
            path = self.prefix / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        self.runtime = self.root / "runtime"

    def _marker(self, name: str, payload: bytes = b"") -> Path:
        path = self.runtime / name
        path.write_bytes(payload)
        path.chmod(0o600)
        return path

    def _run_mocked(
        self,
        output: bytes,
        *,
        outcome: object = EXITED_ZERO,
        case: str = "normal",
        completion: bool = True,
        fault_injected: bool = False,
        fault_observed: bool = False,
        cargo_observations: list[object] | None = None,
        compositor_observation: object = None,
        advance_fault_side_effect: object = None,
        monotonic_values: list[float] | None = None,
        phase_markers: tuple[str, ...] = (),
        raw_markers: tuple[str, ...] = (),
        parent_markers: tuple[str, ...] = (),
        stop_side_effect: list[object] | None = None,
    ) -> tuple[
        dict[str, object] | None,
        runner.FixtureError | None,
        list[tuple[list[str], dict[str, object], mock.Mock]],
        mock.Mock,
    ]:
        scratch = self.root / f"scratch-{len(list(self.root.glob('scratch-*')))}"
        scratch.mkdir()
        processes: list[tuple[list[str], dict[str, object], mock.Mock]] = []
        runtime_index = (1 if case in runner.STALLED_CASES else
                         3 if case == "startup-supervised" else 2)
        preparation_indices = (0, 1) if case == "startup-supervised" else (0,)

        def popen(command: list[str], **options: object) -> mock.Mock:
            child = mock.Mock(pid=4500 + len(processes), returncode=None)
            processes.append((command, options, child))
            if len(processes) - 1 == runtime_index:
                options["stdout"].write(output)
                if completion:
                    marker = scratch / "runtime/complete"
                    marker.write_bytes(b"")
                    marker.chmod(0o600)
                if fault_injected:
                    marker = scratch / "runtime/fault-injected"
                    marker.write_bytes(b"")
                    marker.chmod(0o600)
                if fault_observed:
                    marker = scratch / "runtime/fault-observed"
                    marker.write_bytes(b"")
                    marker.chmod(0o600)
                for name in phase_markers:
                    marker = scratch / f"runtime/phase-{name}"
                    marker.write_bytes(b"")
                    marker.chmod(0o600)
                for name in raw_markers:
                    marker = scratch / f"runtime/{name}"
                    marker.write_bytes(b"")
                    marker.chmod(0o600)
                for name in parent_markers:
                    marker = scratch / f"runtime/{name}"
                    marker.write_bytes(b"")
                    marker.chmod(0o600)
            return child

        observations = iter(cargo_observations or [outcome])

        def observe(child: mock.Mock) -> object:
            index = next(
                (index for index, process in enumerate(processes)
                 if child is process[2]),
                None,
            )
            if index in preparation_indices:
                return EXITED_ZERO
            if index == runtime_index:
                return next(observations)
            return compositor_observation

        actual_uid = os.getuid()
        real_marker = runner._marker

        def marker_with_actual_owner(path: Path) -> bool:
            # run() must see a non-root fixture UID in root-run CI, while the
            # real temporary marker remains owned by the actual test process.
            with mock.patch.object(runner.os, "getuid", return_value=actual_uid):
                return real_marker(path)

        stop = mock.Mock(side_effect=stop_side_effect)
        if advance_fault_side_effect is None:
            advance_fault = mock.Mock(wraps=runner._advance_fault)
        else:
            advance_fault = mock.Mock(side_effect=advance_fault_side_effect)
        result = None
        error = None
        with (
            mock.patch.object(runner.tempfile, "mkdtemp", return_value=str(scratch)),
            mock.patch.object(runner.subprocess, "Popen", side_effect=popen),
            mock.patch.object(runner, "_ready"),
            mock.patch.object(runner, "_observe", side_effect=observe),
            mock.patch.object(runner, "_marker", side_effect=marker_with_actual_owner),
            mock.patch.object(runner, "_advance_fault", advance_fault),
            mock.patch.object(runner, "_stop", stop),
            mock.patch.object(
                runner.time,
                "monotonic",
                side_effect=monotonic_values,
                return_value=10.0,
            ),
            mock.patch.object(runner.time, "sleep"),
            mock.patch.object(
                runner.os, "getuid", return_value=actual_uid if actual_uid else 1000
            ),
        ):
            try:
                result = runner.run(self.prefix, case=case)
            except runner.FixtureError as caught:
                error = caught
        return result, error, processes, stop

    def test_prefix_requires_absolute_safe_path(self) -> None:
        self.assertEqual(runner._prefix(str(self.prefix)), self.prefix)
        for value in (
            "relative",
            "../weston",
            "/opt/../weston",
            "/opt/p;plugin=bad",
            "/opt/extra:path",
            "/opt/space bad",
        ):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    runner._prefix(value)

    def test_weston_command_and_environment_are_fixed(self) -> None:
        ambient = {
            "DISPLAY": ":99",
            "WAYLAND_DISPLAY": "ambient",
            "DBUS_SESSION_BUS_ADDRESS": "private",
            "SSH_AUTH_SOCK": "/secret",
            "GNOME_KEYRING_CONTROL": "/keyring",
        }
        with mock.patch.dict(os.environ, ambient, clear=False):
            command, environment = runner._commands(self.prefix, self.runtime)
        self.assertEqual(
            command,
            [
                str(self.prefix / "bin/weston"),
                "--backend=headless",
                "--renderer=pixman",
                "--shell=kiosk-shell.so",
                "--no-config",
                "--socket=wayland-0",
                "--width=960",
                "--height=600",
                "--idle-time=0",
            ],
        )
        self.assertEqual(
            environment,
            {
                "PATH": "/usr/bin",
                "XDG_RUNTIME_DIR": str(self.runtime),
                "XDG_CONFIG_HOME": str(self.runtime / "config"),
                "XDG_CACHE_HOME": str(self.runtime / "cache"),
                "XDG_DATA_HOME": str(self.runtime / "data"),
                "LD_LIBRARY_PATH": f"{self.prefix / 'lib'}:{self.prefix / 'lib/weston'}",
                "WESTON_MODULE_MAP": (
                    f"headless-backend.so={self.prefix / 'lib/libweston-15/headless-backend.so'};"
                    f"kiosk-shell.so={self.prefix / 'lib/weston/kiosk-shell.so'}"
                ),
            },
        )
        for name in ambient:
            self.assertNotIn(name, environment)

    def test_weston_components_must_be_files(self) -> None:
        for relative in (
            "bin/weston",
            "lib/libweston-15/headless-backend.so",
            "lib/weston/kiosk-shell.so",
        ):
            with self.subTest(relative=relative):
                path = self.prefix / relative
                path.unlink()
                path.mkdir()
                with self.assertRaises(runner.FixtureError):
                    runner._commands(self.prefix, self.runtime)
                path.rmdir()
                path.touch()

    def test_cargo_environment_pins_case_selector_and_debug_knobs(self) -> None:
        socket = self.runtime / "wayland-0"
        self.assertEqual(
            runner.CASES,
            (
                "normal",
                "display-close",
                "pending-display-close",
                "reentrant-display-close",
                "close-notify-display-loss",
                "drop-notify-display-loss",
                "toplevel-notify-display-loss",
                "parent-exit",
                "compositor-exit",
                "startup-ready",
                "startup-timeout",
                "startup-cancel",
                "startup-supervised",
                "owned-mapping",
            ),
        )
        for case in runner.CASES:
            with self.subTest(case=case), mock.patch.dict(
                os.environ,
                {
                    "WOBBEGONG_TEST_WAYLAND_SOCKET": "wrong",
                    "WOBBEGONG_TEST_GTK_CASE": "wrong",
                    "CARGO_PROFILE_TEST_DEBUG": "full",
                    "CARGO_PROFILE_DEV_DEBUG": "full",
                    "UNCHANGED_BUILD_INPUT": "retained",
                },
                clear=True,
            ):
                environment = runner._cargo_environment(socket, case)
            self.assertEqual(environment["WOBBEGONG_TEST_WAYLAND_SOCKET"], str(socket))
            expected_case = "startup-ready" if case == "startup-supervised" else case
            self.assertEqual(environment["WOBBEGONG_TEST_GTK_CASE"], expected_case)
            self.assertEqual(environment["CARGO_PROFILE_TEST_DEBUG"], "0")
            self.assertEqual(environment["CARGO_PROFILE_DEV_DEBUG"], "0")
            self.assertEqual(environment["UNCHANGED_BUILD_INPUT"], "retained")
        with self.assertRaises(runner.FixtureError):
            runner._cargo_environment(socket, "unknown")

    def test_invalid_case_refuses_before_directory_or_process_creation(self) -> None:
        with (
            mock.patch.object(runner.os, "getuid", return_value=1000),
            mock.patch.object(runner.tempfile, "mkdtemp") as mkdtemp,
            mock.patch.object(runner.subprocess, "Popen") as popen,
            self.assertRaises(runner.FixtureError),
        ):
            runner.run(self.prefix, case="unknown")
        mkdtemp.assert_not_called()
        popen.assert_not_called()

    def test_ready_accepts_owned_socket_without_reaping(self) -> None:
        child = mock.Mock(returncode=None)
        socket = mock.Mock()
        socket.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid()
        )
        with (
            mock.patch.object(runner, "_observe", return_value=None) as observe,
            mock.patch.object(runner.time, "monotonic", return_value=0.0),
        ):
            runner._ready(child, socket, 1.0)
        observe.assert_called_once_with(child)

    def test_ready_refuses_missing_socket_at_deadline(self) -> None:
        child = mock.Mock(returncode=None)
        socket = mock.Mock()
        socket.lstat.side_effect = FileNotFoundError
        with (
            mock.patch.object(runner, "_observe", return_value=None),
            mock.patch.object(runner.time, "monotonic", side_effect=[0.0, 1.0]),
            mock.patch.object(runner.time, "sleep") as sleep,
            self.assertRaises(runner.FixtureError),
        ):
            runner._ready(child, socket, 1.0)
        sleep.assert_called_once_with(0.01)

    def test_ready_refuses_wrong_socket_metadata(self) -> None:
        child = mock.Mock(returncode=None)
        cases = (
            SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.getuid()),
            SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid() + 1),
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=os.getuid()),
        )
        for info in cases:
            with self.subTest(mode=info.st_mode, uid=info.st_uid):
                socket = mock.Mock()
                socket.lstat.return_value = info
                with (
                    mock.patch.object(runner, "_observe", return_value=None),
                    mock.patch.object(runner.time, "monotonic", return_value=0.0),
                    self.assertRaises(runner.FixtureError),
                ):
                    runner._ready(child, socket, 1.0)

    def test_ready_refuses_observed_compositor_exit(self) -> None:
        child = mock.Mock(returncode=None)
        socket = mock.Mock()
        with (
            mock.patch.object(runner, "_observe", return_value=EXITED_ZERO),
            mock.patch.object(runner.time, "monotonic", return_value=0.0),
            self.assertRaises(runner.FixtureError),
        ):
            runner._ready(child, socket, 1.0)
        socket.lstat.assert_not_called()

    @unittest.skipUnless(LINUX_WAITID, "Linux non-reaping waitid required")
    def test_observe_is_nonreaping_and_rejects_lost_handle(self) -> None:
        child = mock.Mock(pid=4311, returncode=None)
        with mock.patch.object(runner.os, "waitid", return_value=None) as waitid:
            self.assertIsNone(runner._observe(child))
        waitid.assert_called_once_with(
            os.P_PID, 4311, os.WEXITED | os.WNOHANG | os.WNOWAIT
        )
        child.returncode = 0
        with self.assertRaises(runner.FixtureError):
            runner._observe(child)
        child.returncode = None
        with (
            mock.patch.object(runner.os, "waitid", side_effect=ChildProcessError),
            self.assertRaises(runner.FixtureError),
        ):
            runner._observe(child)

    def test_stop_none_and_already_reaped_are_noops(self) -> None:
        with mock.patch.object(runner.os, "killpg") as killpg:
            runner._stop(None)
            child = mock.Mock(returncode=0)
            runner._stop(child)
        killpg.assert_not_called()
        child.wait.assert_not_called()

    def test_stop_validates_then_kills_owned_group_and_waits(self) -> None:
        child = mock.Mock(pid=4312, returncode=None)
        with (
            mock.patch.object(runner, "_observe", return_value=None) as observe,
            mock.patch.object(runner.os, "killpg") as killpg,
        ):
            runner._stop(child)
        observe.assert_called_once_with(child)
        killpg.assert_called_once_with(4312, signal.SIGKILL)
        child.wait.assert_called_once_with(timeout=5)

    def test_stop_refuses_lost_pid_before_signalling(self) -> None:
        child = mock.Mock(pid=4313, returncode=None)
        with (
            mock.patch.object(runner, "_observe", side_effect=runner.FixtureError),
            mock.patch.object(runner.os, "killpg") as killpg,
            self.assertRaises(runner.FixtureError),
        ):
            runner._stop(child)
        killpg.assert_not_called()
        child.wait.assert_not_called()

    def test_stop_handles_disappeared_group_and_refuses_wait_timeout(self) -> None:
        child = mock.Mock(pid=4314, returncode=None)
        with (
            mock.patch.object(runner, "_observe", return_value=None),
            mock.patch.object(runner.os, "killpg", side_effect=ProcessLookupError),
        ):
            runner._stop(child)
        child.wait.assert_called_once_with(timeout=5)

        child = mock.Mock(pid=4315, returncode=None)
        child.wait.side_effect = subprocess.TimeoutExpired("owned", 5)
        with (
            mock.patch.object(runner, "_observe", return_value=None),
            mock.patch.object(runner.os, "killpg"),
            self.assertRaises(runner.FixtureError),
        ):
            runner._stop(child)

    def test_advance_fault_observes_reserved_leader_and_ignores_other_cases(self) -> None:
        self.runtime.mkdir()
        for name in ("fault-ready", "retire-ready", "phase-cycles", "phase-mapped"):
            self._marker(name)
        compositor = mock.Mock(returncode=None)
        for case in runner.CASES:
            if case == "compositor-exit":
                continue
            with self.subTest(case=case):
                with (
                    mock.patch.object(
                        runner, "_observe", return_value=None
                    ) as observe,
                    mock.patch.object(runner, "_stop") as stop,
                ):
                    self.assertFalse(
                        runner._advance_fault(compositor, self.runtime, case, False)
                    )
                observe.assert_called_once_with(compositor)
                stop.assert_not_called()

    def test_advance_fault_requires_all_checked_readiness_markers(self) -> None:
        self.runtime.mkdir()
        compositor = mock.Mock(returncode=None)
        required = ("fault-ready", "retire-ready", "phase-cycles", "phase-mapped")
        for missing in required[1:]:
            with self.subTest(missing=missing):
                for name in required:
                    path = self.runtime / name
                    if path.exists():
                        path.unlink()
                    if name != missing:
                        self._marker(name)
                with (
                    mock.patch.object(runner, "_observe", return_value=None),
                    mock.patch.object(runner, "_stop") as stop,
                    self.assertRaises(runner.FixtureError),
                ):
                    runner._advance_fault(
                        compositor, self.runtime, "compositor-exit", False
                    )
                stop.assert_not_called()

    def test_advance_fault_stops_exact_owner_and_creates_private_marker(self) -> None:
        self.runtime.mkdir()
        for name in ("fault-ready", "retire-ready", "phase-cycles", "phase-mapped"):
            self._marker(name)
        compositor = mock.Mock(pid=8123, returncode=None)

        def checked_stop(child: mock.Mock) -> None:
            self.assertIs(child, compositor)
            child.returncode = -signal.SIGKILL

        with (
            mock.patch.object(runner, "_observe", return_value=None) as observe,
            mock.patch.object(runner, "_stop", side_effect=checked_stop) as stop,
        ):
            self.assertTrue(
                runner._advance_fault(
                    compositor, self.runtime, "compositor-exit", False
                )
            )
        observe.assert_called_once_with(compositor)
        stop.assert_called_once_with(compositor)
        marker = self.runtime / "fault-injected"
        info = marker.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_uid, os.getuid())
        self.assertEqual(info.st_size, 0)

    def test_advance_fault_requires_checked_sigkill_and_create_new_marker(self) -> None:
        self.runtime.mkdir()
        compositor = mock.Mock(returncode=0)
        with self.assertRaises(runner.FixtureError):
            runner._advance_fault(compositor, self.runtime, "compositor-exit", True)
        compositor.returncode = -signal.SIGKILL
        for case in runner.CASES:
            if case == "compositor-exit":
                continue
            with self.subTest(case=case), self.assertRaises(runner.FixtureError):
                runner._advance_fault(compositor, self.runtime, case, True)

        for name in ("fault-ready", "retire-ready", "phase-cycles", "phase-mapped"):
            self._marker(name)
        self._marker("fault-injected")
        compositor.returncode = None

        def checked_stop(child: mock.Mock) -> None:
            child.returncode = -signal.SIGKILL

        with (
            mock.patch.object(runner, "_observe", return_value=None),
            mock.patch.object(runner, "_stop", side_effect=checked_stop),
            self.assertRaises(OSError),
        ):
            runner._advance_fault(compositor, self.runtime, "compositor-exit", False)

    @unittest.skipUnless(LINUX_WAITID, "Linux process groups required")
    def test_stop_reaps_exact_owned_child_session_group(self) -> None:
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        try:
            runner._stop(child)
        finally:
            if child.returncode is None:
                child.kill()
                child.wait(timeout=5)
        self.assertEqual(child.returncode, -signal.SIGKILL)

    def test_marker_requires_empty_owned_0600_regular_file(self) -> None:
        self.runtime.mkdir()
        marker = self.runtime / "complete"
        self.assertFalse(runner._marker(marker))
        self.assertTrue(runner._marker(self._marker("complete")))
        marker.write_bytes(b"not-empty")
        self.assertFalse(runner._marker(marker))
        marker.write_bytes(b"")
        marker.chmod(0o640)
        self.assertFalse(runner._marker(marker))
        marker.unlink()
        marker.mkdir()
        self.assertFalse(runner._marker(marker))
        marker.rmdir()
        marker.symlink_to(self._marker("target"))
        self.assertFalse(runner._marker(marker))
        marker.unlink()
        os.mkfifo(marker, 0o600)
        self.assertFalse(runner._marker(marker))

    def test_marker_absent_and_dangling_symlink_return_false(self) -> None:
        self.runtime.mkdir()
        marker = self.runtime / "complete"
        self.assertFalse(runner._marker(marker))
        self.assertTrue(runner._marker(self._marker("present")))
        marker.symlink_to(self.runtime / "missing-target")
        self.assertFalse(runner._marker(marker))

    def test_marker_refuses_wrong_owner(self) -> None:
        marker = mock.Mock()
        marker.lstat.return_value = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=os.getuid() + 1,
            st_size=0,
        )
        self.assertFalse(runner._marker(marker))

    def test_marker_metadata_lookup_errors_propagate(self) -> None:
        self.runtime.mkdir()
        marker = self._marker("present")
        for error in (
            PermissionError("permission denied"),
            OSError("lookup failed"),
        ):
            with self.subTest(error=type(error).__name__), mock.patch.object(
                runner.os, "lstat", side_effect=error
            ):
                with self.assertRaises(type(error)):
                    runner._marker(marker)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_uses_fixed_selector_options_and_exact_witness(self) -> None:
        result, error, processes, stop = self._run_mocked(SUCCESS)
        self.assertIsNone(error)
        self.assertEqual(
            result,
            {
                "schema": "wobbegong.gtk-window-evidence.v1",
                "passed": True,
                "display": "owned-headless-wayland",
                "gtk_mapping": True,
                "case": "normal",
                "encrypted_diagnostic_cycles": 3,
                "weak_widget_retirement": True,
                "native_disconnect_exit": None,
                "parent_loss_reparenting": False,
                "renderer_startup_deadline_retained": False,
                "startup_stop_signal": None,
                "continuous_lifecycle_supervision": False,
                "cold_build_preparation_bound_seconds": runner.PREPARATION_LIMIT_SECONDS,
                "native_runtime_observation_bound_seconds": runner.RUNTIME_LIMIT_SECONDS,
                "production_display_admission": False,
                "physical_display": False,
            },
        )
        self.assertEqual(len(processes), 3)
        preparation_command, preparation_options, preparation = processes[0]
        weston_command, weston_options, compositor = processes[1]
        cargo_command, cargo_options, cargo = processes[2]
        self.assertEqual(preparation_command, [
            "cargo", "test", "--locked", "--offline", "-p",
            "wobbegong-secure-client-gtk-control", "--features",
            "linux-gtk-window-tests", "--test", "gtk_window", "--no-run",
        ])
        self.assertIs(preparation_options["stdin"], subprocess.DEVNULL)
        self.assertIs(preparation_options["stderr"], subprocess.STDOUT)
        self.assertTrue(preparation_options["start_new_session"])
        self.assertIsNotNone(preparation)
        self.assertEqual(
            weston_command[1:5],
            ["--backend=headless", "--renderer=pixman", "--shell=kiosk-shell.so", "--no-config"],
        )
        self.assertIs(weston_options["stdin"], subprocess.DEVNULL)
        self.assertIs(weston_options["stdout"], subprocess.DEVNULL)
        self.assertIs(weston_options["stderr"], subprocess.DEVNULL)
        self.assertTrue(weston_options["close_fds"])
        self.assertTrue(weston_options["start_new_session"])
        self.assertEqual(
            cargo_command,
            [
                "cargo", "test", "--locked", "--offline", "-p",
                "wobbegong-secure-client-gtk-control", "--features",
                "linux-gtk-window-tests", "--test", "gtk_window", "--",
                "--ignored", "--exact", runner.TEST, "--test-threads=1",
            ],
        )
        cargo_environment = cargo_options["env"]
        self.assertEqual(cargo_environment["CARGO_PROFILE_TEST_DEBUG"], "0")
        self.assertEqual(cargo_environment["CARGO_PROFILE_DEV_DEBUG"], "0")
        self.assertEqual(cargo_environment["WOBBEGONG_TEST_GTK_CASE"], "normal")
        self.assertEqual(cargo_options["cwd"], runner.ROOT)
        self.assertIs(cargo_options["stdin"], subprocess.DEVNULL)
        self.assertIs(cargo_options["stderr"], subprocess.STDOUT)
        self.assertTrue(cargo_options["close_fds"])
        self.assertTrue(cargo_options["start_new_session"])
        self.assertEqual(
            stop.call_args_list,
            [mock.call(preparation), mock.call(cargo), mock.call(compositor)],
        )

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_all_local_close_cases_keep_same_soft_retirement_claim(self) -> None:
        expected_common = None
        for case in (
            "display-close",
            "pending-display-close",
            "reentrant-display-close",
            "close-notify-display-loss",
            "drop-notify-display-loss",
            "toplevel-notify-display-loss",
        ):
            with self.subTest(case=case):
                result, error, processes, _ = self._run_mocked(SUCCESS, case=case)
                self.assertIsNone(error)
                self.assertEqual(result["case"], case)
                self.assertTrue(result["weak_widget_retirement"])
                self.assertIsNone(result["native_disconnect_exit"])
                self.assertFalse(result["parent_loss_reparenting"])
                self.assertEqual(
                    processes[2][1]["env"]["WOBBEGONG_TEST_GTK_CASE"], case
                )
                common = {key: value for key, value in result.items() if key != "case"}
                if expected_common is None:
                    expected_common = common
                else:
                    self.assertEqual(common, expected_common)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_startup_ready_retains_normal_weston_and_renderer_witness(self) -> None:
        result, error, processes, stop = self._run_mocked(
            SUCCESS,
            case="startup-ready",
            phase_markers=("mapped", "cycles", "retired"),
            raw_markers=("startup-completed",),
        )
        self.assertIsNone(error)
        self.assertEqual(result["case"], "startup-ready")
        self.assertEqual(result["display"], "owned-headless-wayland")
        self.assertTrue(result["gtk_mapping"])
        self.assertEqual(result["encrypted_diagnostic_cycles"], 3)
        self.assertTrue(result["weak_widget_retirement"])
        self.assertTrue(result["renderer_startup_deadline_retained"])
        self.assertIsNone(result["startup_stop_signal"])
        self.assertEqual(len(processes), 3)
        self.assertEqual(
            stop.call_args_list,
            [mock.call(processes[0][2]), mock.call(processes[2][2]), mock.call(processes[1][2])],
        )

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_owned_mapping_uses_ordinary_gtk_selection_and_result_contract(self) -> None:
        required = (
            "decoy-mapped", "owned-unmapped", "mapped", "mapped-before-encryption", "encrypted", "cycles",
            "owned-mapping-refused", "decoy-retained", "retired",
        )
        result, error, processes, _ = self._run_mocked(
            SUCCESS, case="owned-mapping", phase_markers=required
        )
        self.assertIsNone(error)
        self.assertEqual(result, {
            "schema": "wobbegong.gtk-window-evidence.v1",
            "passed": True,
            "display": "owned-headless-wayland",
            "gtk_mapping": True,
            "case": "owned-mapping",
            "encrypted_diagnostic_cycles": 3,
            "weak_widget_retirement": True,
            "renderer_startup_deadline_retained": False,
            "startup_stop_signal": None,
            "continuous_lifecycle_supervision": False,
            "native_disconnect_exit": None,
            "parent_loss_reparenting": False,
            "cold_build_preparation_bound_seconds": runner.PREPARATION_LIMIT_SECONDS,
            "native_runtime_observation_bound_seconds": runner.RUNTIME_LIMIT_SECONDS,
            "production_display_admission": False,
            "physical_display": False,
        })
        self.assertEqual(len(processes), 3)
        self.assertEqual(processes[2][0], [
            "cargo", "test", "--locked", "--offline", "-p",
            "wobbegong-secure-client-gtk-control", "--features",
            "linux-gtk-window-tests", "--test", "gtk_window", "--",
            "--ignored", "--exact", runner.TEST, "--test-threads=1",
        ])
        self.assertEqual(processes[2][1]["env"]["WOBBEGONG_TEST_GTK_CASE"], "owned-mapping")
        self.assertEqual(processes[2][1]["env"].get("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"),
                         os.environ.get("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"))

    def test_owned_mapping_witness_rejects_missing_and_malformed_markers(self) -> None:
        required = (
            "phase-decoy-mapped", "phase-owned-unmapped", "phase-mapped",
            "phase-mapped-before-encryption", "phase-encrypted", "phase-cycles",
            "phase-owned-mapping-refused", "phase-decoy-retained",
            "phase-retired",
        )
        self.runtime.mkdir()

        def reset() -> None:
            for path in self.runtime.iterdir():
                if path.is_dir() and not path.is_symlink():
                    path.rmdir()
                else:
                    path.unlink()
            for name in required:
                self._marker(name)

        for missing in required:
            reset()
            (self.runtime / missing).unlink()
            with self.subTest(kind="missing", marker=missing), self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "owned-mapping")

        for malformed in required:
            for kind in ("nonempty", "wrongtype", "symlink", "fifo"):
                reset()
                path = self.runtime / malformed
                path.unlink()
                if kind == "nonempty":
                    path.write_bytes(b"x")
                    path.chmod(0o600)
                elif kind == "wrongtype":
                    path.mkdir(mode=0o700)
                elif kind == "symlink":
                    path.symlink_to(self.runtime / "missing-target")
                else:
                    os.mkfifo(path, 0o600)
                with self.subTest(kind=kind, marker=malformed), self.assertRaises(runner.FixtureError):
                    runner._startup_witness(self.runtime, "owned-mapping")

        reset()
        with mock.patch.object(runner.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "owned-mapping")

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_supervised_startup_selects_fixed_endpoint_and_reports_lifecycle(self) -> None:
        markers = (
            "encrypted", "mapped", "cycles", "retiring", "startup-completed",
            "startup-supervised", "startup-revoked", "startup-reaped",
        )
        output = (
            b"test " + runner.SUPERVISED_TEST.encode("ascii") + b" ... ok\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        )
        result, error, processes, _ = self._run_mocked(
            output, case="startup-supervised", phase_markers=markers[:3],
            raw_markers=markers[3:],
        )
        self.assertIsNone(error)
        self.assertEqual(result["case"], "startup-supervised")
        self.assertEqual(result["display"], "owned-headless-wayland")
        self.assertTrue(result["gtk_mapping"])
        self.assertEqual(result["encrypted_diagnostic_cycles"], 3)
        self.assertFalse(result["weak_widget_retirement"])
        self.assertEqual(result["startup_stop_signal"], 9)
        self.assertTrue(result["continuous_lifecycle_supervision"])
        self.assertFalse(result["production_display_admission"])
        self.assertEqual(len(processes), 4)
        build_command = processes[0][0]
        self.assertEqual(
            build_command,
            ["cargo", "build", "--locked", "--offline", "-p",
             "wobbegong-secure-client-gtk-control", "--features",
             "linux-gtk-window-tests", "--bin", "wobbegong-gtk-window-peer-fixture"],
        )
        endpoint_command = processes[1][0]
        self.assertEqual(endpoint_command[:7], [
            "cargo", "test", "--locked", "--offline", "-p",
            "wobbegong-secure-endpoint", "--features",
        ])
        self.assertEqual(endpoint_command[-1], "--no-run")
        test_command = processes[3][0]
        self.assertEqual(test_command, [
            "cargo", "test", "--locked", "--offline", "-p",
            "wobbegong-secure-endpoint", "--features",
            "native-linux-client-attachment-tests", "--", "--ignored", "--exact",
            runner.SUPERVISED_TEST, "--test-threads=1",
        ])
        runtime_environment = processes[3][1]["env"]
        self.assertEqual(
            runtime_environment["WOBBEGONG_TEST_WAYLAND_SOCKET"],
            str(self.root / "scratch-0" / "runtime" / "wayland-0"),
        )
        self.assertEqual(runtime_environment["WOBBEGONG_TEST_GTK_CASE"], "startup-ready")
        self.assertEqual(runtime_environment["CARGO_PROFILE_TEST_DEBUG"], "0")
        self.assertEqual(runtime_environment["CARGO_PROFILE_DEV_DEBUG"], "0")
        self.assertEqual(runtime_environment["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"], "1")

    def test_execution_witness_is_exact_and_bounded(self) -> None:
        selected = runner.SUPERVISED_TEST.encode("ascii")
        good = (
            b"test " + selected + b" ... ok\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        )
        runner._execution_witness(good, "startup-supervised")
        bad = (
            b"test " + selected + b" ... ok\n"
            b"test " + selected + b" ... ok\n"
            b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        )
        for output in (
            good.replace(b"... ok", b"... FAILED"),
            good.replace(selected, b"some_other_test"),
            good.replace(b"1 passed", b"0 passed"),
            good.replace(b"0 failed", b"1 failed"),
            good.replace(b"0 ignored", b"1 ignored"),
            good.replace(b"0 measured", b"1 measured"),
            good + b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n",
            bad,
            good + b"x" * (2 * 1024 * 1024),
        ):
            with self.subTest(output=output[:40]), self.assertRaises(runner.FixtureError):
                runner._execution_witness(output, "startup-supervised")

    def test_supervised_startup_witness_rejects_missing_or_forged_markers(self) -> None:
        required = (
            "phase-encrypted", "phase-mapped", "phase-cycles", "retiring",
            "startup-completed", "startup-supervised", "startup-revoked", "startup-reaped",
        )
        self.runtime.mkdir()
        for missing in required:
            for path in self.runtime.iterdir():
                path.unlink()
            for name in required:
                if name != missing:
                    self._marker(name)
            with self.subTest(missing=missing), self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "startup-supervised")
        for name in required:
            path = self.runtime / name
            if path.exists():
                path.unlink()
        for forbidden in ("retire-ready", "phase-retired", "startup-expired", "startup-cancelled"):
            for name in required:
                self._marker(name)
            (self.runtime / forbidden).symlink_to(self.runtime / "missing-target")
            with self.subTest(forbidden=forbidden), self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "startup-supervised")
            for path in self.runtime.iterdir():
                path.unlink()
        for name in required:
            self._marker(name)
        runner._startup_witness(self.runtime, "startup-supervised")
        for forged in required:
            for mutation in ("nonempty", "permissions", "symlink", "fifo"):
                path = self.runtime / forged
                path.unlink()
                if mutation == "nonempty":
                    self._marker(forged, b"not a witness")
                elif mutation == "permissions":
                    self._marker(forged).chmod(0o644)
                elif mutation == "symlink":
                    path.symlink_to(self.runtime / "missing-target")
                else:
                    os.mkfifo(path, 0o600)
                with self.subTest(forged=forged, mutation=mutation):
                    with self.assertRaises(runner.FixtureError):
                        runner._startup_witness(self.runtime, "startup-supervised")
                path.unlink()
                self._marker(forged)

    def test_supervised_preparation_commands_are_fixed_and_separate(self) -> None:
        commands = runner._preparation_commands(
            self.runtime / "wayland-0", True, "startup-supervised"
        )
        self.assertEqual(len(commands), 2)
        self.assertEqual(commands[0][0], [
            "cargo", "build", "--locked", "--offline", "-p",
            "wobbegong-secure-client-gtk-control", "--features",
            "linux-gtk-window-tests", "--bin", "wobbegong-gtk-window-peer-fixture",
        ])
        self.assertEqual(commands[1][0], [
            "cargo", "test", "--locked", "--offline", "-p",
            "wobbegong-secure-endpoint", "--features",
            "native-linux-client-attachment-tests", "--no-run",
        ])
        self.assertEqual(commands[1][1]["WOBBEGONG_RUN_LOGIND_FIXTURE_TEST"], "1")

    def test_bounded_preparation_is_fixed_bounded_and_always_stopped(self) -> None:
        output = mock.Mock()
        output.fileno.return_value = 9
        child = mock.Mock(returncode=None)
        with (
            mock.patch.object(runner.subprocess, "Popen", return_value=child) as popen,
            mock.patch.object(runner, "_observe", side_effect=[EXITED_ZERO]),
            mock.patch.object(runner, "_stop") as stop,
            mock.patch.object(runner.os, "fstat", return_value=SimpleNamespace(st_size=0)),
            mock.patch.object(runner.time, "monotonic", side_effect=[10.0, 11.0]),
        ):
            runner._bounded_cargo(
                ["cargo", "test", "--no-run"], {}, output, deadline=100.0
            )
        self.assertEqual(popen.call_args.args[0], ["cargo", "test", "--no-run"])
        self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.DEVNULL)
        stop.assert_called_once_with(child)
        with (
            mock.patch.object(runner.subprocess, "Popen") as late_popen,
            mock.patch.object(runner.time, "monotonic", return_value=100.0),
        ):
            with self.assertRaises(runner.FixtureError):
                runner._bounded_cargo(
                    ["cargo", "test", "--no-run"], {}, output, deadline=100.0
                )
        late_popen.assert_not_called()

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_bounded_preparation_limits_failures_and_interruptions_keep_cleanup(self) -> None:
        child = mock.Mock(returncode=None)
        output = mock.Mock()
        output.fileno.return_value = 9
        cases = (
            ([None, None], [10.0, 311.0], 0),
            ([None, None], [10.0, 11.0], 2 * 1024 * 1024 + 1),
            ([EXITED_ZERO], [10.0, 11.0], 2 * 1024 * 1024 + 1),
            ([SimpleNamespace(si_code=CLD_EXITED, si_status=1)], [10.0, 11.0], 0),
            ([SimpleNamespace(si_code=CLD_KILLED, si_status=9)], [10.0, 11.0], 0),
            ([EXITED_ZERO], [10.0, 301.0], 0),
        )
        for observations, times, size in cases:
            with (
                self.subTest(observations=observations, size=size),
                mock.patch.object(runner.subprocess, "Popen", return_value=child),
                mock.patch.object(runner, "_observe", side_effect=observations),
                mock.patch.object(runner, "_stop") as stop,
                mock.patch.object(runner.os, "fstat", return_value=SimpleNamespace(st_size=size)),
                mock.patch.object(runner.time, "monotonic", side_effect=times),
            ):
                with self.assertRaises(runner.FixtureError):
                    runner._bounded_cargo(
                        ["cargo", "test", "--no-run"], {}, output, deadline=300.0
                    )
                stop.assert_called_once_with(child)
        with (
            mock.patch.object(runner.subprocess, "Popen", return_value=child),
            mock.patch.object(runner, "_observe", side_effect=KeyboardInterrupt),
            mock.patch.object(runner, "_stop") as stop,
        ):
            with self.assertRaises(KeyboardInterrupt):
                runner._bounded_cargo(
                    ["cargo", "test", "--no-run"], {}, output, deadline=10**12
                )
            stop.assert_called_once_with(child)

        with (
            mock.patch.object(runner.subprocess, "Popen", return_value=child),
            mock.patch.object(runner, "_observe", side_effect=runner.FixtureError()),
            mock.patch.object(runner, "_stop") as stop,
        ):
            with self.assertRaises(runner.FixtureError):
                runner._bounded_cargo(
                    ["cargo", "test", "--no-run"], {}, output, deadline=10**12
                )
        stop.assert_called_once_with(child)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_stalled_startup_cases_use_silent_socket_and_no_weston(self) -> None:
        required = {
            "startup-timeout": "startup-expired",
            "startup-cancel": "startup-cancelled",
        }
        markers = (
            "phase-encrypted",
            "phase-no-default-display",
            "startup-request-observed",
        )
        for case, selected in required.items():
            with self.subTest(case=case), mock.patch.object(
                runner, "_commands", side_effect=AssertionError("Weston must not be requested")
            ) as commands:
                result, error, processes, stop = self._run_mocked(
                    SUCCESS,
                    case=case,
                    phase_markers=("encrypted", "no-default-display"),
                    raw_markers=markers[2:] + (selected, "startup-reaped"),
                )
                self.assertIsNone(error)
                self.assertEqual(result["display"], "owned-silent-wayland")
                self.assertFalse(result["gtk_mapping"])
                self.assertEqual(result["encrypted_diagnostic_cycles"], 0)
                self.assertFalse(result["weak_widget_retirement"])
                self.assertTrue(result["renderer_startup_deadline_retained"])
                self.assertEqual(result["startup_stop_signal"], 9)
                self.assertEqual(len(processes), 2)
                self.assertEqual(processes[1][0][0], "cargo")
                self.assertEqual(
                    stop.call_args_list,
                    [mock.call(processes[0][2]), mock.call(processes[1][2]), mock.call(None)],
                )
                commands.assert_not_called()

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_stalled_failure_keeps_owned_cargo_cleanup_and_redacted_output(self) -> None:
        for options in (
            {"output": b"private child output must not escape"},
            {"output": b"private child output", "cargo_observations": [None],
             "monotonic_values": [10.0, 10.0, 10.0, 10.0, 310.0]},
            {"output": b"private child output", "stop_side_effect": [None, runner.FixtureError(), None]},
        ):
            with self.subTest(options=tuple(options)):
                result, error, processes, stop = self._run_mocked(
                    case="startup-timeout", phase_markers=("encrypted",), **options
                )
                self.assertIsNone(result)
                self.assertIsNotNone(error)
                self.assertNotIn("private child output", str(error))
                self.assertNotIn(str(self.root), str(error))
                self.assertEqual(len(processes), 2)
                self.assertEqual(stop.call_args_list,
                                 [mock.call(processes[0][2]), mock.call(processes[1][2]), mock.call(None)])

    def test_stalled_startup_never_requests_weston_and_rejects_forged_witnesses(self) -> None:
        required = (
            "phase-encrypted",
            "phase-no-default-display",
            "startup-request-observed",
            "startup-expired",
            "startup-reaped",
        )
        self.runtime.mkdir()
        for name in required:
            self._marker(name)
        with mock.patch.object(runner, "_commands") as commands:
            runner._startup_witness(self.runtime, "startup-timeout")
        commands.assert_not_called()

        for forbidden in ("startup-cancelled", "phase-display-opened", "phase-display",
                          "phase-display-refused", "phase-widgets", "phase-mapped",
                          "phase-cycles", "phase-retired", "startup-completed"):
            path = self.runtime / forbidden
            if path.exists() or path.is_symlink():
                path.unlink()
            path.symlink_to(self.runtime / "missing-target")
            with self.subTest(forbidden=forbidden), self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "startup-timeout")
            path.unlink()

        selected = self.runtime / "startup-expired"
        selected.unlink()
        selected.mkdir()
        with self.assertRaises(runner.FixtureError):
            runner._startup_witness(self.runtime, "startup-timeout")
        selected.rmdir()
        with self.assertRaises(runner.FixtureError):
            runner._startup_witness(self.runtime, "startup-cancel")

    def test_startup_witness_requires_complete_case_specific_markers(self) -> None:
        self.runtime.mkdir()
        ready = ("startup-completed", "phase-mapped", "phase-cycles", "phase-retired")
        for missing in ready:
            for name in ready:
                path = self.runtime / name
                if path.exists():
                    path.unlink()
                if name != missing:
                    self._marker(name)
            with self.subTest(missing=missing), self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "startup-ready")

        for name in ready:
            path = self.runtime / name
            if path.exists():
                path.unlink()
        required = (
            "phase-encrypted", "phase-no-default-display", "startup-request-observed",
            "startup-cancelled", "startup-reaped",
        )
        for missing in required:
            for name in required:
                path = self.runtime / name
                if path.exists():
                    path.unlink()
                if name != missing:
                    self._marker(name)
            with self.subTest(missing=missing), self.assertRaises(runner.FixtureError):
                runner._startup_witness(self.runtime, "startup-cancel")

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_parent_exit_requires_all_reparenting_witnesses(self) -> None:
        required = (
            "parent-cleanup-checked",
            "parent-ready",
            "parent-stopped",
            "phase-parent-observed",
            "phase-parent-refused",
            "phase-retired",
            "parent-reaped",
        )
        result, error, processes, stop = self._run_mocked(
            SUCCESS, case="parent-exit", parent_markers=required
        )
        self.assertIsNone(error)
        self.assertEqual(result["case"], "parent-exit")
        self.assertTrue(result["weak_widget_retirement"])
        self.assertIsNone(result["native_disconnect_exit"])
        self.assertTrue(result["parent_loss_reparenting"])
        self.assertEqual(
            processes[2][1]["env"]["WOBBEGONG_TEST_GTK_CASE"], "parent-exit"
        )
        # There is no mid-run fault stop; these are only the ordinary two final
        # cleanup attempts for the cargo and compositor owners.
        self.assertEqual(
            stop.call_args_list,
            [mock.call(processes[0][2]), mock.call(processes[2][2]), mock.call(processes[1][2])],
        )

        for missing in required:
            with self.subTest(missing=missing):
                result, error, _, _ = self._run_mocked(
                    SUCCESS,
                    case="parent-exit",
                    parent_markers=tuple(name for name in required if name != missing),
                )
                self.assertIsNone(result)
                self.assertEqual(error.args[0], "execution-witness")

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_checked_compositor_exit_reports_hard_loss_without_retirement(self) -> None:
        def inject(
            compositor: mock.Mock, runtime: Path, case: str, injected: bool
        ) -> bool:
            self.assertEqual(case, "compositor-exit")
            self.assertFalse(injected)
            compositor.returncode = -signal.SIGKILL
            return True

        result, error, processes, _ = self._run_mocked(
            SUCCESS,
            case="compositor-exit",
            fault_injected=True,
            fault_observed=True,
            cargo_observations=[None, EXITED_ZERO],
            advance_fault_side_effect=inject,
        )
        self.assertIsNone(error)
        self.assertEqual(result["case"], "compositor-exit")
        self.assertFalse(result["weak_widget_retirement"])
        self.assertEqual(result["native_disconnect_exit"], 1)
        self.assertFalse(result["parent_loss_reparenting"])
        self.assertEqual(
            processes[2][1]["env"]["WOBBEGONG_TEST_GTK_CASE"], "compositor-exit"
        )

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_refuses_unchecked_or_unexpected_compositor_exit(self) -> None:
        result, error, _, _ = self._run_mocked(SUCCESS, case="compositor-exit")
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))

        result, error, _, _ = self._run_mocked(
            SUCCESS,
            case="compositor-exit",
            fault_injected=True,
            cargo_observations=[None, EXITED_ZERO],
            advance_fault_side_effect=lambda *_: True,
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))

        result, error, _, _ = self._run_mocked(
            SUCCESS, case="normal", compositor_observation=EXITED_ZERO
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_refuses_zero_selected_nonzero_and_signaled_cargo(self) -> None:
        cases = (
            (
                b"test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n",
                EXITED_ZERO,
                "execution-witness",
            ),
            (
                b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n",
                EXITED_ZERO,
                "execution-witness",
            ),
            (
                b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n",
                EXITED_ZERO,
                "execution-witness",
            ),
            (b"", SimpleNamespace(si_code=CLD_EXITED, si_status=7), "cargo-test"),
            (b"", SimpleNamespace(si_code=CLD_KILLED, si_status=signal.SIGKILL), "cargo-test"),
        )
        for output, outcome, phase in cases:
            with self.subTest(phase=phase, status=outcome.si_status):
                result, error, _, stop = self._run_mocked(output, outcome=outcome)
                self.assertIsNone(result)
                self.assertEqual(error.args, (phase, []))
                self.assertEqual(stop.call_count, 3)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_refuses_missing_completion_marker(self) -> None:
        result, error, _, _ = self._run_mocked(SUCCESS, completion=False)
        self.assertIsNone(result)
        self.assertEqual(error.args, ("execution-witness", []))

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_refuses_compiler_output_over_bound(self) -> None:
        result, error, _, stop = self._run_mocked(
            b"x" * (2 * 1024 * 1024 + 1), cargo_observations=[None]
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))
        self.assertEqual(stop.call_count, 3)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_refuses_oversized_output_after_successful_cargo_exit(self) -> None:
        result, error, _, stop = self._run_mocked(b"x" * (2 * 1024 * 1024 + 1))
        self.assertIsNone(result)
        self.assertEqual(error.args, ("execution-witness", []))
        self.assertEqual(stop.call_count, 3)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_loop_refuses_deadline_and_compositor_exit(self) -> None:
        result, error, _, stop = self._run_mocked(
            b"", cargo_observations=[None],
            monotonic_values=[10.0, 10.0, 10.0, 10.0, 10.0, 310.0]
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))
        self.assertEqual(stop.call_count, 3)

        result, error, _, stop = self._run_mocked(
            b"", cargo_observations=[None], compositor_observation=EXITED_ZERO
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))
        self.assertEqual(stop.call_count, 3)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_refuses_runtime_completion_at_deadline(self) -> None:
        result, error, _, stop = self._run_mocked(
            SUCCESS,
            monotonic_values=[10.0, 10.0, 10.0, 10.0, 10.0, 310.0],
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("cargo-test", []))
        self.assertEqual(stop.call_count, 3)

    @unittest.skipUnless(LINUX_WAITID, "Linux wait-status evidence required")
    def test_run_reports_fixed_phases_and_attempts_both_cleanup_owners(self) -> None:
        zero = b"test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n"
        result, error, processes, stop = self._run_mocked(
            zero,
            phase_markers=("widgets", "encrypted"),
            stop_side_effect=[None, runner.FixtureError(), None],
        )
        self.assertIsNone(result)
        # Cleanup failure is terminal, but the nested finally still attempts the
        # compositor owner after the cargo owner.
        self.assertEqual(error.args, ())
        self.assertEqual(
            stop.call_args_list,
            [mock.call(processes[0][2]), mock.call(processes[2][2]), mock.call(processes[1][2])],
        )

        result, error, _, _ = self._run_mocked(
            zero, phase_markers=("widgets", "encrypted")
        )
        self.assertIsNone(result)
        self.assertEqual(error.args, ("execution-witness", ["encrypted", "widgets"]))


if __name__ == "__main__":
    unittest.main()
