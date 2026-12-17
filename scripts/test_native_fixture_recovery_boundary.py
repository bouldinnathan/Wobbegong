from __future__ import annotations

from collections import deque
from contextlib import ExitStack, contextmanager
import itertools
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import run_native_custody_tests as harness


class OwnedProcess:
    """Bounded process double: only wait/poll can establish an exited child."""

    def __init__(self, name: str, pid: int, events: list, *, returncode=None):
        self.name, self.pid, self.events = name, pid, events
        self.returncode = returncode
        self.terminate_error = None
        self.kill_error = None
        self.wait_results = deque()
        self.default_exit = -signal.SIGTERM

    def poll(self):
        self.events.append((self.name, "poll"))
        return self.returncode

    def terminate(self):
        self.events.append((self.name, "term"))
        if self.terminate_error is not None:
            raise self.terminate_error

    def kill(self):
        self.events.append((self.name, "kill"))
        if self.kill_error is not None:
            raise self.kill_error
        self.default_exit = -signal.SIGKILL

    def wait(self, timeout=None):
        self.events.append((self.name, "wait", timeout))
        result = self.wait_results.popleft() if self.wait_results else self.default_exit
        if isinstance(result, BaseException):
            raise result
        self.returncode = result
        return result


class NativeFixtureRecoveryBoundaryTests(unittest.TestCase):
    @contextmanager
    def fixture(self, identities=None):
        events = []
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary).resolve()
            for name in ("data", "config", "cache", "state", "runtime", "tests"):
                (root / name).mkdir(mode=0o700)
            marker = root / "private-marker"
            marker.write_text(harness.MARKER_TEXT, encoding="ascii")
            marker.chmod(0o600)
            env = {
                "WOBBEGONG_NATIVE_CUSTODY_FIXTURE": "1",
                "FIXTURE_ENV_PROBE": "captured-public-value",
            }
            stack.enter_context(mock.patch.dict(os.environ, env, clear=True))
            old = OwnedProcess("old", 41001, events)
            new = OwnedProcess("new", 41002, events)
            values = deque(identities if identities is not None else [
                (":1.11", old.pid), None, (":1.12", new.pid),
            ])
            last = None

            def observe(_gdbus):
                nonlocal last
                if values:
                    last = values.popleft()
                events.append(("bus", last))
                if isinstance(last, BaseException):
                    raise last
                return last

            def spawn(*_args, **_kwargs):
                events.append(("spawn",))
                return new

            validate = stack.enter_context(mock.patch.object(
                harness, "_validate_child_paths", return_value=True,
            ))
            identity = stack.enter_context(mock.patch.object(
                harness, "_service_identity", side_effect=observe,
            ))
            popen = stack.enter_context(mock.patch.object(
                harness.subprocess, "Popen", side_effect=spawn,
            ))
            ticks = itertools.count()
            clock = stack.enter_context(mock.patch.object(
                harness.time, "monotonic", side_effect=lambda: next(ticks) / 10,
            ))
            sleep = stack.enter_context(mock.patch.object(harness.time, "sleep"))
            boundary = harness._FixtureRecoveryBoundary(old, "fixture-gdbus", root)
            yield SimpleNamespace(
                root=root, env=env, old=old, new=new, events=events,
                validate=validate, identity=identity, popen=popen,
                clock=clock, sleep=sleep, boundary=boundary,
            )

    def refused(self, case):
        with self.assertRaises(ValueError) as caught:
            case.boundary.reset()
        text = str(caught.exception)
        self.assertEqual(text, "fixture recovery boundary refused")
        self.assertLessEqual(len(text), 128)
        for forbidden in (str(case.root), "fixture-gdbus", ":1.11", ":1.12", "41001", "41002", "\n"):
            self.assertNotIn(forbidden, text)

    def no_signals(self, case):
        self.assertFalse(any(event[1] in ("term", "kill", "wait")
                             for event in case.events if event[0] in ("old", "new")))
        case.popen.assert_not_called()

    def no_retry(self, case):
        before = list(case.events)
        spawn_count = case.popen.call_count
        with self.assertRaises(ValueError):
            case.boundary.reset()
        self.assertEqual(case.events, before)
        self.assertEqual(case.popen.call_count, spawn_count)

    def test_reset_orders_owned_term_reap_disappearance_spawn_and_new_owner(self):
        with self.fixture([(":1.11", 41001), (":1.11", 41001), None, None,
                           (":1.12", 41002)]) as case:
            case.boundary.reset()
            case.validate.assert_called_once_with(
                case.root, case.root / "tests", case.root / "runtime", case.root / "private-marker",
            )
            expected = [
                ("bus", (":1.11", 41001)), ("old", "term"), ("old", "wait", 5),
                ("bus", (":1.11", 41001)), ("bus", None), ("spawn",),
                ("bus", None), ("bus", (":1.12", 41002)),
            ]
            significant = [event for event in case.events
                           if not (event[0] in ("old", "new") and event[1] == "poll")]
            self.assertEqual(significant, expected)
            self.assertIs(case.boundary.process, case.new)
            self.assertFalse(any(event[1] == "kill" for event in case.events if len(event) > 1))
            case.identity.assert_called_with("fixture-gdbus")
            case.popen.assert_called_once_with(
                [sys.executable, str(Path(harness.__file__).with_name("native_secret_service_fixture.py")),
                 str(case.root)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=case.env,
            )
            self.no_retry(case)

    def test_graceful_zero_exit_is_accepted_and_environment_is_captured_copy(self):
        with self.fixture() as case:
            case.old.default_exit = 0
            os.environ["FIXTURE_ENV_PROBE"] = "capture-at-reset"
            expected = dict(os.environ)
            terminate = case.old.terminate

            def change_environment_after_capture():
                terminate()
                os.environ["FIXTURE_ENV_PROBE"] = "changed-after-capture"

            with mock.patch.object(case.old, "terminate", side_effect=change_environment_after_capture):
                case.boundary.reset()
            captured = case.popen.call_args.kwargs["env"]
            self.assertEqual(captured, expected)
            self.assertIsNot(captured, os.environ)
            os.environ["FIXTURE_ENV_PROBE"] = "changed-again"
            self.assertEqual(captured["FIXTURE_ENV_PROBE"], "capture-at-reset")

    def test_invalid_fixture_modes_refuse_before_process_or_bus_actions(self):
        for value in (None, "", "0", "true", "01", "1\n"):
            with self.subTest(value=value), self.fixture() as case:
                if value is None:
                    os.environ.pop("WOBBEGONG_NATIVE_CUSTODY_FIXTURE")
                else:
                    os.environ["WOBBEGONG_NATIVE_CUSTODY_FIXTURE"] = value
                self.refused(case)
                case.identity.assert_not_called()
                self.no_signals(case)
                os.environ["WOBBEGONG_NATIVE_CUSTODY_FIXTURE"] = "1"
                self.no_retry(case)

    def test_invalid_private_context_refuses_before_signals_and_cannot_be_retried(self):
        with self.fixture() as case:
            case.validate.return_value = False
            self.refused(case)
            case.validate.assert_called_once_with(
                case.root, case.root / "tests", case.root / "runtime", case.root / "private-marker",
            )
            case.identity.assert_not_called()
            self.no_signals(case)
            case.validate.return_value = True
            self.no_retry(case)

    def test_real_invalid_directory_marker_and_environment_checks_precede_signals(self):
        validate = harness._validate_child_paths
        for fault in ("root-mode", "root-alias", "marker", "tests-mode", "environment"):
            with self.subTest(fault=fault), self.fixture() as case:
                case.validate.side_effect = validate
                os.environ.update(harness._private_env(case.root, case.root / "tests", fixture=True))
                if fault == "root-mode":
                    case.root.chmod(0o755)
                elif fault == "root-alias":
                    alias = case.root / "root-alias"
                    alias.symlink_to(case.root, target_is_directory=True)
                    case.boundary.root = alias
                elif fault == "marker":
                    (case.root / "private-marker").write_bytes(b"not-the-fixed-marker\n")
                elif fault == "tests-mode":
                    (case.root / "tests").chmod(0o755)
                else:
                    os.environ["XDG_STATE_HOME"] = str(case.root / "other")
                # These invalid shapes precede the bus-socket check. No valid
                # D-Bus context or native service is constructed by this test.
                self.refused(case)
                case.identity.assert_not_called()
                self.no_signals(case)

    def test_exited_old_child_refuses_even_when_bus_still_matches(self):
        for code in (0, 1, -signal.SIGTERM):
            with self.subTest(code=code), self.fixture() as case:
                case.old.returncode = code
                self.refused(case)
                self.no_signals(case)
                self.assertIs(case.boundary.process, case.old)
                self.no_retry(case)

    def test_missing_or_foreign_old_owner_refuses_without_signalling(self):
        for identity in (None, (":1.11", 41003), (":1.99", 41003)):
            with self.subTest(identity=identity), self.fixture([identity]) as case:
                self.refused(case)
                self.no_signals(case)
                self.assertIs(case.boundary.process, case.old)
                self.no_retry(case)

    def test_term_failure_and_wait_timeout_never_authorize_reset_kill_or_spawn(self):
        for kind in ("term", "wait-timeout", "wait-io"):
            with self.subTest(kind=kind), self.fixture() as case:
                if kind == "term":
                    case.old.terminate_error = OSError("synthetic process refusal")
                    expected = OSError
                elif kind == "wait-timeout":
                    case.old.wait_results.append(subprocess.TimeoutExpired("fixed-fixture", 5))
                    expected = subprocess.TimeoutExpired
                else:
                    case.old.wait_results.append(OSError("synthetic wait refusal"))
                    expected = OSError
                with self.assertRaises(expected):
                    case.boundary.reset()
                self.assertIn(("old", "term"), case.events)
                self.assertNotIn(("old", "kill"), case.events)
                if kind == "term":
                    self.assertNotIn(("old", "wait", 5), case.events)
                else:
                    self.assertEqual(case.events.count(("old", "wait", 5)), 1)
                case.popen.assert_not_called()
                self.assertIs(case.boundary.process, case.old)
                self.no_retry(case)

    def test_unexpected_old_exit_status_refuses_without_spawn_or_kill(self):
        for code in (1, 143, -signal.SIGKILL, -signal.SIGABRT):
            with self.subTest(code=code), self.fixture() as case:
                case.old.default_exit = code
                self.refused(case)
                self.assertEqual(case.events.count(("old", "wait", 5)), 1)
                self.assertNotIn(("old", "kill"), case.events)
                case.popen.assert_not_called()
                self.no_retry(case)

    def test_changed_owner_during_disappearance_wait_refuses_before_spawn(self):
        for changed in ((":1.12", 41002), (":1.11", 41003), (":1.99", 41001)):
            with self.subTest(changed=changed), self.fixture([(":1.11", 41001), changed]) as case:
                self.refused(case)
                case.popen.assert_not_called()
                self.assertEqual(case.events.count(("old", "term")), 1)
                self.assertNotIn(("old", "kill"), case.events)
                self.no_retry(case)

    def test_old_owner_disappearance_timeout_never_launches_replacement(self):
        with self.fixture([(":1.11", 41001)]) as case:
            self.refused(case)
            case.popen.assert_not_called()
            self.assertGreater(case.identity.call_count, 2)
            self.assertLessEqual(case.clock.call_count, harness.READY_TIMEOUT * 10 + 5)
            self.assertTrue(all(call.args == (0.05,) for call in case.sleep.call_args_list))
            self.assertNotIn(("old", "kill"), case.events)
            self.no_retry(case)

    def test_matching_bus_observation_at_deadline_does_not_authorize_progress(self):
        for phase in ("disappearance", "new-owner"):
            with self.subTest(phase=phase), self.fixture() as case:
                case.clock.side_effect = ([0, harness.READY_TIMEOUT] if phase == "disappearance"
                                          else [0, 0.1, 0.2, 0.2 + harness.READY_TIMEOUT])
                self.refused(case)
                if phase == "disappearance":
                    case.popen.assert_not_called()
                    self.assertIs(case.boundary.process, case.old)
                else:
                    case.popen.assert_called_once()
                    self.assertIs(case.boundary.process, case.new)
                self.no_retry(case)

    def test_spawn_failure_retains_old_reaped_child_and_forbids_retry(self):
        with self.fixture() as case:
            case.popen.side_effect = OSError("synthetic spawn refusal")
            with self.assertRaises(OSError):
                case.boundary.reset()
            self.assertIs(case.boundary.process, case.old)
            self.assertEqual(case.old.returncode, -signal.SIGTERM)
            before = list(case.events)
            case.boundary.close()
            self.assertEqual(case.events[len(before):], [("old", "poll")])
            self.no_retry(case)

    def test_new_child_death_wrong_pid_or_reused_unique_name_cannot_succeed(self):
        for kind, owner in (
            ("dead", (":1.12", 41002)),
            ("foreign-pid", (":1.12", 41003)),
            ("reused-name", (":1.11", 41002)),
        ):
            with self.subTest(kind=kind), self.fixture([(":1.11", 41001), None, owner]) as case:
                if kind == "dead":
                    case.new.returncode = 0
                self.refused(case)
                case.popen.assert_called_once()
                self.assertIs(case.boundary.process, case.new)
                self.assertNotIn(("new", "term"), case.events)
                self.assertNotIn(("new", "kill"), case.events)
                self.no_retry(case)

    def test_new_owner_readiness_timeout_keeps_latest_child_for_cleanup(self):
        with self.fixture([(":1.11", 41001), None]) as case:
            self.refused(case)
            self.assertIs(case.boundary.process, case.new)
            case.popen.assert_called_once()
            self.assertGreater(case.identity.call_count, 3)
            self.assertLessEqual(case.clock.call_count, harness.READY_TIMEOUT * 10 + 7)
            self.no_retry(case)
            old_events = [event for event in case.events if event[0] == "old"]
            case.boundary.close()
            self.assertEqual([event for event in case.events if event[0] == "old"], old_events)
            self.assertEqual(case.events.count(("new", "term")), 1)
            self.assertEqual(case.events.count(("new", "wait", 5)), 1)
            self.assertNotIn(("new", "kill"), case.events)

    def test_bus_observation_failures_do_not_signal_unverified_processes(self):
        for phase in ("initial", "draining", "replacement"):
            for error in (ValueError("fixed observation refused"), OSError("fixed bus refusal"),
                          subprocess.TimeoutExpired("fixed-gdbus", 3)):
                values = [error]
                if phase == "draining":
                    values = [(":1.11", 41001), error]
                elif phase == "replacement":
                    values = [(":1.11", 41001), None, error]
                with self.subTest(phase=phase, error=type(error).__name__), self.fixture(values) as case:
                    with self.assertRaises(type(error)):
                        case.boundary.reset()
                    if phase == "initial":
                        self.no_signals(case)
                    elif phase == "draining":
                        case.popen.assert_not_called()
                    else:
                        self.assertIs(case.boundary.process, case.new)
                        self.assertNotIn(("new", "term"), case.events)
                    self.no_retry(case)

    def test_close_before_reset_terminates_only_original_owned_child(self):
        with self.fixture() as case:
            case.boundary.close()
            self.assertEqual(case.events, [("old", "poll"), ("old", "term"), ("old", "wait", 5)])
            case.identity.assert_not_called()
            case.popen.assert_not_called()
            case.boundary.close()
            self.assertEqual(case.events.count(("old", "term")), 1)

    def test_close_after_success_targets_only_latest_child_and_is_idempotent(self):
        with self.fixture() as case:
            case.boundary.reset()
            old_events = [event for event in case.events if event[0] == "old"]
            case.boundary.close()
            case.boundary.close()
            self.assertEqual([event for event in case.events if event[0] == "old"], old_events)
            self.assertEqual(case.events.count(("new", "term")), 1)
            self.assertEqual(case.events.count(("new", "wait", 5)), 1)
            self.assertNotIn(("new", "kill"), case.events)

    def test_cleanup_timeout_uses_bounded_kill_wait_only_on_latest_child(self):
        for reset in (False, True):
            with self.subTest(reset=reset), self.fixture() as case:
                if reset:
                    case.boundary.reset()
                owned = case.new if reset else case.old
                owned.wait_results.append(subprocess.TimeoutExpired("fixed-fixture", 5))
                before = len(case.events)
                case.boundary.close()
                self.assertEqual(case.events[before:], [
                    (owned.name, "poll"), (owned.name, "term"), (owned.name, "wait", 5),
                    (owned.name, "kill"), (owned.name, "wait", 5),
                ])
                self.assertEqual(owned.returncode, -signal.SIGKILL)

    def test_cleanup_failed_kill_does_not_wait_and_second_wait_remains_bounded(self):
        for fault in ("kill", "second-wait"):
            with self.subTest(fault=fault), self.fixture() as case:
                case.boundary.reset()
                case.new.wait_results.append(subprocess.TimeoutExpired("fixed-fixture", 5))
                if fault == "kill":
                    case.new.kill_error = OSError("fixed kill refusal")
                    expected = OSError
                else:
                    case.new.wait_results.append(subprocess.TimeoutExpired("fixed-fixture", 5))
                    expected = subprocess.TimeoutExpired
                before = len(case.events)
                with self.assertRaises(expected):
                    case.boundary.close()
                expected_events = [
                    ("new", "poll"), ("new", "term"), ("new", "wait", 5), ("new", "kill"),
                ]
                if fault == "second-wait":
                    expected_events.append(("new", "wait", 5))
                self.assertEqual(case.events[before:], expected_events)
                self.assertIs(case.boundary.process, case.new)

    @unittest.skipUnless(os.name == "posix", "owned TERM cleanup requires POSIX")
    def test_real_owned_child_cleanup_reaps_without_bus_or_native_service(self):
        with tempfile.TemporaryDirectory() as temporary:
            child = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", "import signal; signal.pause()"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={},
            )
            try:
                boundary = harness._FixtureRecoveryBoundary(child, "unused-fixed-gdbus", Path(temporary))
                with mock.patch.object(harness, "_service_identity") as identity:
                    boundary.close()
                    self.assertEqual(child.poll(), -signal.SIGTERM)
                    boundary.close()
                    identity.assert_not_called()
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
