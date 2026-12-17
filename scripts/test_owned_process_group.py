"""Adversarial and real-process checks for identity-retaining supervision."""

from __future__ import annotations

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

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import owned_process_group as owned


ROOT = Path(__file__).resolve().parents[1]
WATCHDOG_ENV = "WOBBEGONG_OWNED_PROCESS_WATCHDOG_V1"


def stat(
    *,
    pid: int = 200,
    state: str = "R",
    process_group: int = 200,
    session: int = 200,
    start_ticks: int = 11,
) -> owned.ProcessStat:
    return owned.ProcessStat(pid, state, process_group, session, start_ticks)


class FakeProcess:
    def __init__(self, pid: int = 200, code: int = 0):
        self.pid = pid
        self.returncode = None
        self.code = code
        self.wait_calls = []

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        self.returncode = self.code
        return self.code


def capture(process: FakeProcess, candidate: owned.ProcessStat | None = None):
    with mock.patch.object(
        owned, "_read_process_stat", return_value=candidate or stat()
    ), mock.patch.object(owned.os, "waitid", return_value=None):
        return owned.OwnedProcessGroup.capture(process)


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "waitid") and hasattr(os, "WNOWAIT"),
    "Linux waitid identity model required",
)
class IdentityModelTests(unittest.TestCase):
    def test_nondefault_sigchld_policy_refuses_before_process_capture(self):
        with mock.patch.object(owned.signal, "getsignal", return_value=signal.SIG_IGN):
            with self.assertRaises(owned.OwnedProcessError):
                owned.require_owned_process_support()

    def test_reused_leader_or_group_is_never_signalled(self):
        process = FakeProcess()
        group = capture(process)
        reused = stat(start_ticks=22)
        with mock.patch.object(owned, "_read_process_stat", return_value=reused), \
                mock.patch.object(owned.os, "killpg") as killpg:
            with self.assertRaises(owned.OwnershipLost):
                group.signal(signal.SIGKILL)
        killpg.assert_not_called()
        self.assertIsNone(process.returncode)

    def test_disappearing_proc_identity_is_never_treated_as_cleanup_authority(self):
        process = FakeProcess()
        group = capture(process)
        with mock.patch.object(
            owned,
            "_read_process_stat",
            side_effect=owned.OwnershipLost("gone"),
        ), mock.patch.object(owned.os, "killpg") as killpg:
            with self.assertRaises(owned.OwnershipLost):
                group.signal(signal.SIGTERM)
        killpg.assert_not_called()

    def test_wrong_group_or_session_refuses_capture(self):
        for candidate in (stat(process_group=201), stat(session=201)):
            with self.subTest(candidate=candidate), \
                    mock.patch.object(owned, "_read_process_stat", return_value=candidate):
                with self.assertRaises(owned.OwnershipLost):
                    owned.OwnedProcessGroup.capture(FakeProcess())

    def test_stale_popen_cannot_capture_a_reused_foreign_pid(self):
        process = FakeProcess()
        foreign = stat(start_ticks=22)
        with mock.patch.object(owned, "_read_process_stat", return_value=foreign), \
                mock.patch.object(owned.os, "waitid", side_effect=ChildProcessError), \
                mock.patch.object(owned.os, "killpg") as killpg:
            with self.assertRaises(owned.OwnershipLost):
                owned.OwnedProcessGroup.capture(process)
        killpg.assert_not_called()

    def test_missing_wait_ownership_refuses_before_any_signal(self):
        process = FakeProcess()
        group = capture(process)
        with mock.patch.object(owned, "_read_process_stat", return_value=stat()), \
                mock.patch.object(owned.os, "waitid", side_effect=ChildProcessError), \
                mock.patch.object(owned.os, "killpg") as killpg:
            with self.assertRaises(owned.OwnershipLost):
                group.terminal()
            with self.assertRaises(owned.OwnershipLost):
                group.signal(signal.SIGKILL)
        killpg.assert_not_called()

    def test_no_observation_or_signal_is_possible_after_reap(self):
        process = FakeProcess(code=7)
        terminal = types.SimpleNamespace(si_pid=200)
        with mock.patch.object(owned, "_read_process_stat", return_value=stat()), \
                mock.patch.object(owned.os, "waitid", return_value=terminal):
            group = owned.OwnedProcessGroup.capture(process)
            self.assertTrue(group.terminal())
            self.assertEqual(group.reap_terminal(), 7)
        self.assertEqual(process.wait_calls, [1])
        with mock.patch.object(owned.os, "killpg") as killpg:
            for operation in (
                lambda: group.signal(signal.SIGKILL),
                group.members,
                group.terminal,
            ):
                with self.subTest(operation=operation), self.assertRaises(owned.OwnershipLost):
                    operation()
        killpg.assert_not_called()

    def test_group_inventory_revalidates_leader_after_scan(self):
        process = FakeProcess()
        original = stat()
        reused = stat(start_ticks=22)
        group = capture(process, original)
        with mock.patch.object(
            owned,
            "_read_process_stat",
            side_effect=[original, original, reused],
        ), mock.patch.object(
            owned,
            "_group_members",
            return_value=(original,),
        ), mock.patch.object(owned.os, "waitid", return_value=None):
            with self.assertRaises(owned.OwnershipLost):
                group.members()

    def test_hard_inventory_failure_seals_every_later_group_operation(self):
        process = FakeProcess()
        group = capture(process)
        with mock.patch.object(owned.os, "waitid", return_value=None), \
                mock.patch.object(
                    owned,
                    "_group_members",
                    side_effect=owned.OwnershipLost("malformed"),
                ):
            with self.assertRaises(owned.OwnershipLost):
                group.members()
        with mock.patch.object(owned.os, "killpg") as killpg:
            with self.assertRaises(owned.OwnershipLost):
                group.signal(signal.SIGKILL)
        killpg.assert_not_called()

    def test_group_inventory_skips_only_disappeared_proc_entries(self):
        identity = owned.ProcessIdentity(200, 200, 200, 11)
        entries = mock.MagicMock()
        entries.__iter__.side_effect = lambda: iter([types.SimpleNamespace(name="201")])
        with mock.patch.object(owned.os, "scandir", return_value=entries), \
                mock.patch.object(
                    owned,
                    "_read_process_stat",
                    side_effect=owned.ProcessDisappeared("gone"),
                ):
            self.assertEqual(owned._group_members(identity), ())
        with mock.patch.object(owned.os, "scandir", return_value=entries), \
                mock.patch.object(
                    owned,
                    "_read_process_stat",
                    side_effect=owned.OwnershipLost("unreadable"),
                ):
            with self.assertRaises(owned.OwnershipLost):
                owned._group_members(identity)

    def test_bounds_duplicates_and_unapproved_signals_refuse(self):
        process = FakeProcess()
        group = capture(process)
        with self.assertRaises(ValueError):
            group.signal(signal.SIGHUP)
        for value in (-1, float("inf"), owned.MAX_GRACE_SECONDS + 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                owned.stop_owned_process_groups([group], term_grace=value)
        with self.assertRaises(ValueError):
            owned.stop_owned_process_groups([group, group])


@unittest.skipUnless(
    sys.platform == "linux" and Path("/proc").is_dir(),
    "Linux waitid and process-group identity are required",
)
class RealOwnedProcessTests(unittest.TestCase):
    def run_under_watchdog(self) -> bool:
        if os.environ.get(WATCHDOG_ENV) == "1":
            return False
        target = (
            "scripts.test_owned_process_group.RealOwnedProcessTests."
            + self._testMethodName
        )
        result = subprocess.run(
            [sys.executable, "-m", "unittest", target],
            cwd=ROOT,
            env={**os.environ, WATCHDOG_ENV: "1"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return True

    def spawn(
        self, source: str, *arguments: str
    ) -> tuple[subprocess.Popen, owned.OwnedProcessGroup]:
        process = subprocess.Popen(
            [sys.executable, "-c", source, *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        try:
            group = owned.OwnedProcessGroup.capture(process)
        except BaseException:
            raise
        self.addCleanup(self.cleanup, process, group)
        return process, group

    @staticmethod
    def cleanup(process: subprocess.Popen, group: owned.OwnedProcessGroup) -> None:
        if process.returncode is not None:
            return
        try:
            owned.stop_owned_process_groups(
                [group], term_grace=0.05, kill_grace=2, poll_interval=0.005
            )
        except owned.OwnedProcessError:
            # Identity loss removes signal authority; never fall back to the
            # numeric Popen PID merely to make a failed test look clean.
            pass

    def test_immediate_exit_is_observed_before_exact_reap(self):
        if self.run_under_watchdog():
            return
        process, group = self.spawn("raise SystemExit(0)")
        self.assertTrue(group.wait_terminal(2))
        self.assertIsNone(process.returncode)
        self.assertEqual(group.reap_terminal(), 0)

    def test_timeout_uses_term_then_kill_while_identity_is_retained(self):
        if self.run_under_watchdog():
            return
        source = '''
import pathlib, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
pathlib.Path(sys.argv[1]).touch()
time.sleep(8)
'''
        with tempfile.TemporaryDirectory() as directory:
            ready = Path(directory) / "ready"
            process, group = self.spawn(source, str(ready))
            deadline = time.monotonic() + 2
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(ready.exists())
            result = owned.stop_owned_process_groups(
                [group], term_grace=0.05, kill_grace=2, poll_interval=0.005
            )
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0].term_sent)
        self.assertTrue(result[0].kill_sent)
        self.assertEqual(result[0].returncode, -signal.SIGKILL)
        self.assertEqual(process.returncode, -signal.SIGKILL)

    def test_exited_leader_reserves_group_until_lingering_child_is_killed(self):
        if self.run_under_watchdog():
            return
        source = '''
import pathlib, subprocess, sys, time
root = pathlib.Path(sys.argv[1])
child = subprocess.Popen([sys.executable, "-c",
    "import pathlib,signal,sys,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    "pathlib.Path(sys.argv[1]).touch(); time.sleep(8)", str(root / "ready")])
deadline = time.monotonic() + 2
while not (root / "ready").exists():
    if time.monotonic() >= deadline:
        raise SystemExit("descendant did not become ready")
    time.sleep(0.005)
(root / "child").write_text(str(child.pid))
'''
        with tempfile.TemporaryDirectory() as directory:
            child_path = Path(directory) / "child"
            process, group = self.spawn(source, directory)
            deadline = time.monotonic() + 2
            while not child_path.exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertTrue(child_path.exists())
            child_pid = int(child_path.read_text())
            self.assertTrue(group.wait_terminal(2))
            self.assertIsNone(process.returncode)
            result = owned.stop_owned_process_groups(
                [group], term_grace=0.05, kill_grace=2, poll_interval=0.005
            )
        self.assertEqual(result[0].returncode, 0)
        self.assertTrue(result[0].term_sent)
        self.assertTrue(result[0].kill_sent)
        try:
            child_state = Path(f"/proc/{child_pid}/stat").read_text().rsplit(") ", 1)[1][0]
        except FileNotFoundError:
            child_state = None
        self.assertIn(child_state, (None, "Z"))


if __name__ == "__main__":
    unittest.main()
