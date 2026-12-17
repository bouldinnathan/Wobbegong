from __future__ import annotations

import contextlib
import io
import os
import select
import signal
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import run_native_namespace_loss_tests as harness


class NamespaceLossHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        # Mocked labels are not native execution evidence.
        redirected = contextlib.redirect_stdout(io.StringIO())
        redirected.__enter__()
        self.addCleanup(redirected.__exit__, None, None, None)

    def test_failure_diagnostics_remain_a_closed_vocabulary(self) -> None:
        self.assertEqual(harness.failure_detail(ValueError("private cleanup unverified")),
                         "CLEANUP_UNVERIFIED")
        self.assertEqual(harness.failure_detail(ValueError("private init command unavailable")),
                         "INIT_COMMAND_UNAVAILABLE")
        self.assertEqual(harness.failure_detail(ValueError("process observation bound exceeded")),
                         "PROCESS_OBSERVATION_BOUND")
        self.assertEqual(harness.failure_detail(ValueError("private init poll refused")),
                         "INIT_POLL_REFUSED")
        self.assertEqual(harness.failure_detail(ValueError("unrecognized detail")), "INVALID")
        self.assertEqual(harness.failure_detail(ValueError("first", "second")), "UNKNOWN")
        self.assertEqual(harness.failure_detail(RuntimeError("unrecognized detail")), "UNKNOWN")

    def test_fixed_selectors_and_commands_are_closed(self) -> None:
        for owner in harness.OWNERS:
            for phase in harness.PHASES:
                selector = harness.fixed_selector(owner, phase)
                self.assertIn(f"namespace_{phase}_{owner}", selector)
                command = harness.namespace_command(Path("/r"), Path("/e"), Path("/w"), owner, phase)
                self.assertEqual(command[:9], ["/usr/bin/unshare", "--user", "--map-current-user", "--mount",
                                               "--propagation", "private", "--pid", "--fork", "--kill-child"])
                self.assertEqual(command[-2:], [owner, phase])
        for owner, phase in (("other", "cut"), ("first", "other")):
            with self.assertRaises(ValueError):
                harness.fixed_selector(owner, phase)

    def test_expected_record_requires_exact_private_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            (root / "tests").mkdir(mode=0o700)
            path = root / "tests" / harness.EXPECTED
            path.write_bytes(b"x" * 64)
            path.chmod(0o600)
            self.assertEqual(harness.expected_record(root), b"x" * 64)
            path.write_bytes(b"x" * 63)
            with self.assertRaises(ValueError):
                harness.expected_record(root)
            path.write_bytes(b"x" * 64)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                harness.expected_record(root)

    def test_child_context_rejects_missing_and_stale_phase_records(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            (root / "tests").mkdir(mode=0o700)
            endpoint, worker = root / "endpoint", root / "worker"
            with mock.patch.object(harness.managed, "validate_inputs", return_value=(endpoint, worker)), \
                mock.patch.object(harness.managed, "pre_bus_context", return_value=True), \
                mock.patch.object(harness.custody, "_validate_child_paths", return_value=True), \
                mock.patch.object(harness.custody, "_read_restart_request", return_value=False):
                harness.child_context(root, endpoint, worker, "first", "cut", before_bus=True)
                with self.assertRaises(ValueError):
                    harness.child_context(root, endpoint, worker, "first", "verify", before_bus=False)
                (root / "tests" / harness.VERIFIED).write_bytes(b"x")
                with self.assertRaises(ValueError):
                    harness.child_context(root, endpoint, worker, "first", "cut", before_bus=True)

    def test_init_exited_accepts_only_pollin_or_hup(self) -> None:
        for event in (select.POLLIN, select.POLLHUP, select.POLLIN | select.POLLHUP):
            poller = mock.Mock()
            poller.poll.return_value = [(7, event)]
            with mock.patch.object(harness.select, "poll", return_value=poller):
                self.assertTrue(harness.init_exited(7, 1))
            poller.register.assert_called_once_with(7, select.POLLIN)
        for event in (0, select.POLLERR, select.POLLNVAL, select.POLLIN | select.POLLERR,
                      select.POLLHUP | select.POLLERR, select.POLLHUP | select.POLLNVAL):
            poller = mock.Mock()
            poller.poll.return_value = [(7, event)]
            with mock.patch.object(harness.select, "poll", return_value=poller):
                with self.assertRaises(ValueError):
                    harness.init_exited(7, 1)

    def test_owned_namespace_uses_fixed_command_and_session(self) -> None:
        child = mock.Mock(pid=42)
        with mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
             mock.patch.object(harness.subprocess, "Popen", return_value=child) as popen:
            owned = harness.OwnedNamespace(Path("/r"), Path("/e"), Path("/w"), "first", "cut", {"X": "1"})
        self.assertIs(owned.child, child)
        command = popen.call_args.args[0]
        self.assertEqual(command[0:3], ["/usr/bin/unshare", "--user", "--map-current-user"])
        self.assertIn("--kill-child", command)
        self.assertEqual(popen.call_args.kwargs["env"], {"X": "1"})
        self.assertTrue(popen.call_args.kwargs["start_new_session"])

    def test_exit_observation_uses_wnowait_and_refuses_lost_reservation(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        with mock.patch.object(harness.os, "waitid", return_value=None) as waitid:
            self.assertIsNone(owned.exit_observation())
        waitid.assert_called_once_with(os.P_PID, 42, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        owned.reserved = False
        with self.assertRaises(ValueError):
            owned.exit_observation()

    def test_stop_and_reap_kills_group_before_wait(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        owned.reaped = False
        owned.status = None
        owned.init = None
        events = []
        owned.exit_observation = mock.Mock(side_effect=lambda: events.append("observe"))
        owned.child.wait.side_effect = lambda **_kwargs: events.append("wait") or 0
        with mock.patch.object(harness.os, "killpg", side_effect=lambda *_args: events.append("kill")):
            owned.stop_and_reap()
        self.assertEqual(events, ["observe", "kill", "wait"])
        self.assertTrue(owned.reaped)

    def test_force_loss_requires_observed_init_and_exact_leader_kill(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        owned.init = 9
        owned.exit_observation = mock.Mock(side_effect=[None, mock.Mock(si_code=2, si_status=signal.SIGKILL)])
        with mock.patch.object(harness.os, "kill") as kill, \
             mock.patch.object(harness, "init_exited", return_value=True), \
             mock.patch.object(harness, "wait_absent") as absent, \
             mock.patch.object(harness, "fixed_workers", return_value=1), \
             mock.patch.object(harness.custody, "_wait_unreaped"):
            harness.force_loss(owned, "launcher-kill")
        kill.assert_called_once_with(42, signal.SIGKILL)
        absent.assert_called_once_with()

    def test_force_loss_refuses_without_live_worker_or_owned_init(self) -> None:
        for mode, init, worker_count, observation in (
                ("bad", 9, 1, None), ("launcher-kill", None, 1, None),
                ("launcher-kill", 9, 0, None), ("launcher-kill", 9, 1, mock.Mock())):
            owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
            owned.child = mock.Mock(pid=42, returncode=None)
            owned.reserved = True
            owned.init = init
            owned.exit_observation = mock.Mock(return_value=observation)
            with self.subTest(mode=mode, init=init, worker_count=worker_count), \
                 mock.patch.object(harness, "fixed_workers", return_value=worker_count), \
                 mock.patch.object(harness.os, "kill") as kill:
                with self.assertRaises(ValueError):
                    harness.force_loss(owned, mode)
                kill.assert_not_called()

    def test_force_deadline_requires_actual_timeout_and_never_signals(self) -> None:
        for timed_out in (True, False):
            owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
            owned.child = mock.Mock(pid=42, returncode=None)
            owned.reserved = True
            owned.init = 9
            owned.exit_observation = mock.Mock(return_value=None)
            outcome = (harness.subprocess.TimeoutExpired("fixed", 1)
                       if timed_out else None)
            with self.subTest(timed_out=timed_out), \
                 mock.patch.object(harness, "fixed_workers", return_value=1), \
                 mock.patch.object(harness.custody, "_wait_unreaped", side_effect=outcome) as wait_unreaped, \
                 mock.patch.object(harness.os, "kill") as kill:
                if timed_out:
                    harness.force_loss(owned, "deadline")
                else:
                    with self.assertRaises(ValueError):
                        harness.force_loss(owned, "deadline")
                wait_unreaped.assert_called_once_with(42, harness.DEADLINE_BOUND)
                kill.assert_not_called()

    def test_stop_and_reap_competing_reaper_refuses_before_signal_or_wait(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        owned.reaped = False
        with mock.patch.object(harness.os, "waitid", side_effect=ChildProcessError), \
             mock.patch.object(harness.os, "killpg") as killpg:
            with self.assertRaisesRegex(ValueError, "ownership lost"):
                owned.stop_and_reap()
        killpg.assert_not_called()
        owned.child.wait.assert_not_called()
        self.assertFalse(owned.reserved)

    def test_stop_and_reap_wait_failure_keeps_unreaped_state(self) -> None:
        for failure in (harness.subprocess.TimeoutExpired("fixed", 1), OSError("fixed")):
            owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
            owned.child = mock.Mock(pid=42, returncode=None)
            owned.reserved, owned.reaped, owned.status = True, False, None
            owned.exit_observation = mock.Mock(return_value=None)
            owned.child.wait.side_effect = failure
            with self.subTest(failure=type(failure)), \
                 mock.patch.object(harness.os, "killpg"):
                with self.assertRaises(type(failure)):
                    owned.stop_and_reap()
            self.assertFalse(owned.reaped)
            self.assertIsNone(owned.status)
            self.assertTrue(owned.reserved)

    def test_stop_and_reap_process_lookup_still_waits(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved, owned.reaped, owned.status = True, False, None
        owned.exit_observation = mock.Mock(return_value=None)
        owned.child.wait.return_value = 0
        with mock.patch.object(harness.os, "killpg", side_effect=ProcessLookupError):
            owned.stop_and_reap()
        owned.child.wait.assert_called_once_with(timeout=harness.EXIT_BOUND)
        self.assertTrue(owned.reaped)

    def test_non_echild_waitid_failure_preserves_reservation(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        owned.reaped = False
        with mock.patch.object(harness.os, "waitid", side_effect=OSError("fixed")), \
             mock.patch.object(harness.os, "killpg") as killpg:
            with self.assertRaises(OSError):
                owned.stop_and_reap()
        killpg.assert_not_called()
        owned.child.wait.assert_not_called()
        self.assertTrue(owned.reserved)

    def test_process_observation_bound_is_distinct_and_read_is_bounded(self) -> None:
        stream = mock.MagicMock()
        stream.__enter__.return_value = stream
        stream.read.return_value = b"x" * 9
        with mock.patch.object(Path, "open", return_value=stream):
            with self.assertRaisesRegex(ValueError, "process observation bound exceeded"):
                harness.bounded_proc(Path("/synthetic"), 8)
        stream.read.assert_called_once_with(9)

    def test_observe_init_closes_inheritable_pidfd(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved, owned.init = True, None
        owned.expected_init = ["python", "--namespace-child"]
        expected = b"python\0--namespace-child\0"
        with mock.patch.object(owned, "exit_observation", return_value=None), \
             mock.patch.object(harness, "bounded_proc", side_effect=[
                 b"99", expected, b"NSpid:\t99\t1\n", b"99", expected
             ]), \
             mock.patch.object(harness.os, "pidfd_open", return_value=10), \
             mock.patch.object(harness.os, "get_inheritable", return_value=True), \
             mock.patch.object(harness.os, "close") as close:
            with self.assertRaises(ValueError):
                owned.observe_init()
        close.assert_called_once_with(10)
        self.assertIsNone(owned.init)

    def test_init_exited_rejects_empty_and_mismatched_events(self) -> None:
        for events in ([], [(8, select.POLLIN)], [(7, select.POLLIN), (7, select.POLLHUP)]):
            poller = mock.Mock()
            poller.poll.return_value = events
            with mock.patch.object(harness.select, "poll", return_value=poller):
                if events:
                    with self.assertRaises(ValueError):
                        harness.init_exited(7, 0.25)
                else:
                    self.assertFalse(harness.init_exited(7, 0.25))
            poller.poll.assert_called_once_with(250)

    def test_observe_init_accepts_exact_child_relation_cmdline_and_nspid(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        owned.init = None
        owned.expected_init = ["python", "--namespace-child"]
        expected = b"python\0--namespace-child\0"
        with mock.patch.object(owned, "exit_observation", return_value=None), \
             mock.patch.object(harness, "bounded_proc", side_effect=[
                 b"99", expected, b"NSpid:\t99\t1\n", b"99", expected
             ]), \
             mock.patch.object(harness.os, "pidfd_open", return_value=10) as pidfd, \
             mock.patch.object(harness.os, "get_inheritable", return_value=False), \
             mock.patch.object(harness.os, "close") as close:
            owned.observe_init()
        self.assertEqual(owned.init, 10)
        pidfd.assert_called_once_with(99)
        close.assert_not_called()

    def test_observe_init_closes_pidfd_on_changed_relation_or_cmdline(self) -> None:
        for changed in ([b"100"], [b"99", b"changed\0"]):
            owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
            owned.child = mock.Mock(pid=42, returncode=None)
            owned.reserved = True
            owned.init = None
            owned.expected_init = ["python", "--namespace-child"]
            expected = b"python\0--namespace-child\0"
            with self.subTest(changed=changed), \
                 mock.patch.object(owned, "exit_observation", return_value=None), \
                 mock.patch.object(harness, "bounded_proc", side_effect=[
                     b"99", expected, b"NSpid:\t99\t1\n", *changed
                 ]), \
                 mock.patch.object(harness.os, "pidfd_open", return_value=10), \
                 mock.patch.object(harness.os, "get_inheritable", return_value=False), \
                 mock.patch.object(harness.os, "close") as close:
                with self.assertRaises(ValueError):
                    owned.observe_init()
            close.assert_called_once_with(10)
            self.assertIsNone(owned.init)

    def test_observe_init_rejects_wrong_nspid_before_pidfd(self) -> None:
        owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
        owned.child = mock.Mock(pid=42, returncode=None)
        owned.reserved = True
        owned.init = None
        owned.expected_init = ["python", "--namespace-child"]
        with mock.patch.object(owned, "exit_observation", return_value=None), \
             mock.patch.object(harness, "bounded_proc", side_effect=[
                 b"99", b"python\0--namespace-child\0", b"NSpid:\t99\t2\n"
             ]), \
             mock.patch.object(harness.os, "pidfd_open") as pidfd:
            with self.assertRaises(ValueError):
                owned.observe_init()
        pidfd.assert_not_called()

    def test_run_case_orders_cut_proof_before_bus_removal_and_verify(self) -> None:
        events = []
        cut = mock.Mock(status=-signal.SIGKILL, init=10)
        verify = mock.Mock(status=0, init=11)
        cut.observe_init.side_effect=lambda: events.append("cut-observe")
        cut.stop_and_reap.side_effect=lambda: events.append("cut-reap")
        cut.proven_dead.side_effect=lambda: events.append("cut-dead") or True
        verify.observe_init.side_effect=lambda: events.append("verify-observe")
        verify.stop_and_reap.side_effect=lambda: events.append("verify-reap")
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            (root / "tests").mkdir(mode=0o700)
            owned = []
            with mock.patch.object(harness, "OwnedNamespace", side_effect=[cut, verify]), \
                 mock.patch.object(harness, "wait_cut", side_effect=lambda *_: events.append("cut-wait") or b"x" * 64), \
                 mock.patch.object(harness, "force_loss", side_effect=lambda *_: events.append("loss")), \
                 mock.patch.object(harness, "wait_absent", side_effect=lambda: events.append("absent")), \
                 mock.patch.object(harness, "expected_record", return_value=b"x" * 64), \
                 mock.patch.object(harness, "remove_dead_bus", side_effect=lambda *_: events.append("bus-remove")), \
                 mock.patch.object(harness.custody, "_wait_unreaped", side_effect=lambda *_: events.append("verify-ready")), \
                 mock.patch.object(harness.custody, "_read_restart_request", return_value=True):
                harness.run_case(root, root / "endpoint", root / "worker", "first", "launcher-kill", {}, owned)
        self.assertLess(events.index("cut-reap"), events.index("bus-remove"))
        self.assertLess(events.index("absent"), events.index("bus-remove"))
        self.assertLess(events.index("bus-remove"), events.index("verify-observe"))
        self.assertEqual(events[-2:], ["verify-reap", "absent"])
        self.assertEqual(len(owned), 2)

    def test_run_case_failed_cut_proof_never_removes_bus_or_launches_verify(self) -> None:
        cut = mock.Mock(status=-signal.SIGKILL, init=10)
        cut.proven_dead.return_value = False
        owned = []
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            with mock.patch.object(harness, "OwnedNamespace", return_value=cut), \
                 mock.patch.object(harness, "wait_cut", return_value=b"x" * 64), \
                 mock.patch.object(harness, "force_loss"), \
                 mock.patch.object(harness, "wait_absent"), \
                 mock.patch.object(harness, "remove_dead_bus") as remove, \
                 mock.patch.object(harness, "expected_record", return_value=b"x" * 64):
                with self.assertRaises(ValueError):
                    harness.run_case(root, root / "endpoint", root / "worker", "first", "launcher-kill", {}, owned)
        remove.assert_not_called()
        cut.stop_and_reap.assert_called_once_with()
        self.assertEqual(len(owned), 1)

    def test_run_case_cut_cleanup_failure_cannot_reach_bus_removal(self) -> None:
        cut = mock.Mock(status=-signal.SIGKILL, init=10)
        cut.stop_and_reap.side_effect = ValueError("fixed cleanup")
        owned = []
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            with mock.patch.object(harness, "OwnedNamespace", return_value=cut), \
                 mock.patch.object(harness, "wait_cut", return_value=b"x" * 64), \
                 mock.patch.object(harness, "force_loss"), \
                 mock.patch.object(harness, "remove_dead_bus") as remove:
                with contextlib.redirect_stdout(output), self.assertRaises(ValueError):
                    harness.run_case(root, Path("/e"), Path("/w"), "first", "launcher-kill", {}, owned)
        remove.assert_not_called()
        self.assertIn("NATIVE_NAMESPACE_LOSS_CUT_REAP_DETAIL_", output.getvalue())

    def test_run_case_verify_cleanup_failure_reports_reap_label(self) -> None:
        cut = mock.Mock(status=-signal.SIGKILL, init=10)
        cut.proven_dead.return_value = True
        verify = mock.Mock(status=0, init=11)
        verify.proven_dead.return_value = True
        verify.stop_and_reap.side_effect = ValueError("fixed verify cleanup")
        owned = []
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve()
            with mock.patch.object(harness, "OwnedNamespace", side_effect=[cut, verify]), \
                 mock.patch.object(harness, "wait_cut", return_value=b"x" * 64), \
                 mock.patch.object(harness, "force_loss"), \
                 mock.patch.object(harness, "wait_absent"), \
                 mock.patch.object(harness, "expected_record", return_value=b"x" * 64), \
                 mock.patch.object(harness.os.path, "lexists", return_value=False), \
                 mock.patch.object(harness, "remove_dead_bus"), \
                 mock.patch.object(harness.custody, "_wait_unreaped"), \
                 mock.patch.object(harness.custody, "_read_restart_request", return_value=True), \
                 contextlib.redirect_stdout(output):
                with self.assertRaises(ValueError):
                    harness.run_case(root, Path("/e"), Path("/w"), "first", "launcher-kill", {}, owned)
        self.assertIn("NATIVE_NAMESPACE_LOSS_VERIFY_REAP_DETAIL_", output.getvalue())
        self.assertEqual(len(owned), 2)

    def test_main_rmtree_failure_retains_private_state_and_fails(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve() / "fresh"
            root.mkdir(mode=0o700)
            with mock.patch.object(harness.managed, "validate_inputs", return_value=(Path("/e"), Path("/w"))), \
                 mock.patch.object(harness.managed, "fixed_tool", return_value=True), \
                 mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
                 mock.patch.object(harness.shutil, "which", return_value="/fixed"), \
                 mock.patch.object(harness, "fixed_workers", return_value=0), \
                 mock.patch.object(harness.tempfile, "mkdtemp", return_value=str(root)), \
                 mock.patch.object(harness, "run_case"), \
                 mock.patch.object(harness.custody, "_write_restart_ack"), \
                 mock.patch.object(harness.custody, "_write_bus_config"), \
                 mock.patch.object(harness, "shutil") as shutil_module:
                shutil_module.which.return_value = "/fixed"
                shutil_module.rmtree.side_effect = OSError("fixed cleanup")
                result = harness.main(["--artifact-dir", "/artifacts", "--endpoint-sha256", "e", "--worker-sha256", "w"])
            self.assertEqual(result, 1)
            self.assertTrue(root.is_dir())

    def test_invalid_launcher_reservation_never_observes_or_signals(self) -> None:
        for pid, code, reserved in ((True, None, True), (0, None, True),
                (1, None, True), (-2, None, True), ("42", None, True),
                (42, 0, True), (42, None, False)):
            owned = harness.OwnedNamespace.__new__(harness.OwnedNamespace)
            owned.child = mock.Mock(pid=pid, returncode=code)
            owned.reserved, owned.reaped = reserved, False
            with self.subTest(pid=pid, code=code, reserved=reserved), \
                 mock.patch.object(harness.os, "waitid") as waitid, \
                 mock.patch.object(harness.os, "killpg") as killpg:
                with self.assertRaises(ValueError):
                    owned.stop_and_reap()
                waitid.assert_not_called()
                killpg.assert_not_called()
                owned.child.wait.assert_not_called()
                self.assertFalse(owned.reserved)

    def test_pidfd_observation_rejects_invalid_descriptors_and_budgets(self) -> None:
        for descriptor, budget in ((True, 0), (-1, 0), ("7", 0), (7, True),
                (7, -0.1), (7, harness.EXIT_BOUND + 1), (7, float("nan")),
                (7, float("inf"))):
            with self.subTest(descriptor=descriptor, budget=budget), \
                 mock.patch.object(harness.select, "poll") as poller:
                with self.assertRaises(ValueError):
                    harness.init_exited(descriptor, budget)
                poller.assert_not_called()

    def test_expectation_refuses_special_links_and_oversized_records(self) -> None:
        for kind in ("symlink", "hardlink", "fifo", "oversized"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as value:
                root = Path(value)
                (root / "tests").mkdir(mode=0o700)
                record = root / "tests" / harness.EXPECTED
                other = root / "other"
                if kind in ("symlink", "hardlink"):
                    other.write_bytes(b"x" * 64)
                    other.chmod(0o600)
                    if kind == "symlink":
                        record.symlink_to(other)
                    else:
                        os.link(other, record)
                elif kind == "fifo":
                    os.mkfifo(record, 0o600)
                else:
                    record.write_bytes(b"x" * 65)
                    record.chmod(0o600)
                with self.assertRaises((OSError, ValueError)):
                    harness.expected_record(root)

    def test_parent_death_refuses_wrong_signal_or_living_init(self) -> None:
        for code, status, dead in ((os.CLD_EXITED, 0, True),
                (os.CLD_KILLED, signal.SIGTERM, True),
                (os.CLD_KILLED, signal.SIGKILL, False)):
            owned = mock.Mock(init=9, child=mock.Mock(pid=42))
            owned.exit_observation.side_effect = [None, mock.Mock(si_code=code, si_status=status)]
            with self.subTest(code=code, status=status, dead=dead), \
                 mock.patch.object(harness.os, "kill") as kill, \
                 mock.patch.object(harness.custody, "_wait_unreaped"), \
                 mock.patch.object(harness, "fixed_workers", return_value=1), \
                 mock.patch.object(harness, "init_exited", return_value=dead), \
                 mock.patch.object(harness, "wait_absent") as absent:
                with self.assertRaises(ValueError):
                    harness.force_loss(owned, "launcher-kill")
                kill.assert_called_once_with(42, signal.SIGKILL)
                absent.assert_not_called()

    def test_pending_record_cannot_credit_exited_launcher_or_init(self) -> None:
        for observations, init in (([object()], 9), ([None, object()], 9),
                ([None, None], None), ([None, None], 9)):
            owned = mock.Mock(init=init)
            owned.exit_observation.side_effect = observations
            with self.subTest(init=init), \
                 mock.patch.object(harness.custody, "_read_restart_request", return_value=True), \
                 mock.patch.object(harness, "expected_record", return_value=b"x" * 64), \
                 mock.patch.object(harness, "init_exited", return_value=True):
                with self.assertRaises(ValueError):
                    harness.wait_cut(owned, Path("/synthetic"))

    def test_restart_requires_fresh_completion_exact_snapshot_and_normal_exit(self) -> None:
        for code, dead, complete, unchanged in ((1, True, True, True),
                (0, False, True, True), (0, True, False, True), (0, True, True, False)):
            cut = mock.Mock(status=-signal.SIGKILL)
            cut.proven_dead.return_value = True
            verify = mock.Mock(status=code)
            verify.proven_dead.return_value = dead
            with self.subTest(code=code, dead=dead, complete=complete, unchanged=unchanged), \
                 mock.patch.object(harness, "OwnedNamespace", side_effect=[cut, verify]), \
                 mock.patch.object(harness, "wait_cut", return_value=b"x" * 64), \
                 mock.patch.object(harness, "force_loss"), \
                 mock.patch.object(harness, "wait_absent"), \
                 mock.patch.object(harness.os.path, "lexists", return_value=False), \
                 mock.patch.object(harness, "expected_record", side_effect=[b"x" * 64,
                     (b"x" if unchanged else b"y") * 64]), \
                 mock.patch.object(harness, "remove_dead_bus"), \
                 mock.patch.object(harness.custody, "_wait_unreaped"), \
                 mock.patch.object(harness.custody, "_read_restart_request", return_value=complete):
                with self.assertRaisesRegex(ValueError, "restart evidence refused"):
                    harness.run_case(Path("/synthetic"), Path("/e"), Path("/w"),
                                     "first", "launcher-kill", {}, [])
                cut.stop_and_reap.assert_called_once_with()
                verify.stop_and_reap.assert_called_once_with()

    def test_main_retains_state_on_unproven_or_failed_death_observation(self) -> None:
        for observation in (False, ValueError("private observation"), OSError("private observation")):
            with self.subTest(observation=type(observation)), tempfile.TemporaryDirectory() as value:
                root = Path(value) / "fresh"
                root.mkdir(mode=0o700)
                namespace = mock.Mock()
                if observation is False:
                    namespace.proven_dead.return_value = False
                else:
                    namespace.proven_dead.side_effect = observation
                def fail_case(*args):
                    args[-1].append(namespace)
                    raise ValueError("private failure")
                output = io.StringIO()
                with mock.patch.object(harness.managed, "validate_inputs", return_value=(Path("/e"), Path("/w"))), \
                     mock.patch.object(harness.managed, "fixed_tool", return_value=True), \
                     mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
                     mock.patch.object(harness.shutil, "which", return_value="/fixed"), \
                     mock.patch.object(harness, "fixed_workers", return_value=0), \
                     mock.patch.object(harness.tempfile, "mkdtemp", return_value=str(root)), \
                     mock.patch.object(harness, "run_case", side_effect=fail_case), \
                     contextlib.redirect_stdout(output):
                    result = harness.main(["--artifact-dir", "/artifacts", "--endpoint-sha256", "e", "--worker-sha256", "w"])
                self.assertEqual(result, 1)
                self.assertTrue(root.is_dir())
                self.assertIn("NATIVE_NAMESPACE_LOSS_STATE_RETAINED", output.getvalue())
                self.assertNotIn(str(root), output.getvalue())
                self.assertNotIn("private observation", output.getvalue())
                self.assertNotIn("RUN_OK", output.getvalue())
                namespace.close_observation.assert_called_once_with()

    def test_main_preserves_case_and_final_failure_labels_without_success(self) -> None:
        with tempfile.TemporaryDirectory() as value:
            root = Path(value).resolve() / "fresh"
            root.mkdir(mode=0o700)
            namespace = mock.Mock()
            namespace.proven_dead.return_value = False
            output = io.StringIO()
            def fail_case(*args):
                args[-1].append(namespace)
                raise ValueError("private namespace death refused")
            with mock.patch.object(harness.managed, "validate_inputs", return_value=(Path("/e"), Path("/w"))), \
                 mock.patch.object(harness.managed, "fixed_tool", return_value=True), \
                 mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL), \
                 mock.patch.object(harness.shutil, "which", return_value="/fixed"), \
                 mock.patch.object(harness, "fixed_workers", return_value=0), \
                 mock.patch.object(harness.tempfile, "mkdtemp", return_value=str(root)), \
                 mock.patch.object(harness, "run_case", side_effect=fail_case), \
                 mock.patch.object(harness.custody, "_write_restart_ack"), \
                 mock.patch.object(harness.custody, "_write_bus_config"), \
                 mock.patch.object(harness, "OwnedNamespace", return_value=namespace), \
                 contextlib.redirect_stdout(output):
                result = harness.main(["--artifact-dir", "/artifacts", "--endpoint-sha256", "e", "--worker-sha256", "w"])
            text = output.getvalue()
            self.assertEqual(result, 1)
            self.assertIn("NATIVE_NAMESPACE_LOSS_CASE_DETAIL_NAMESPACE_DEATH_REFUSED", text)
            self.assertIn("NATIVE_NAMESPACE_LOSS_DETAIL_CLEANUP_UNVERIFIED", text)
            self.assertNotIn("NATIVE_NAMESPACE_LOSS_RUN_OK", text)
            self.assertTrue(root.is_dir())


if __name__ == "__main__":
    unittest.main()
