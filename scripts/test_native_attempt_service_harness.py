"""No namespaces, accounts, services or native processes are used in this suite."""
from contextlib import ExitStack, redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import native_profile_launcher_namespace

with mock.patch.dict(sys.modules, {"native_profile_launcher_namespace": native_profile_launcher_namespace}):
    from scripts import run_native_attempt_composition_tests

with mock.patch.dict(sys.modules, {"native_profile_launcher_namespace": native_profile_launcher_namespace,
                                  "run_native_attempt_composition_tests": run_native_attempt_composition_tests}):
    from scripts import run_native_attempt_service_tests as runner


class HarnessTests(unittest.TestCase):
    def capture_with(self, blocks, times=None):
        class Selector:
            def __init__(self):
                self.keys = {}
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False
            def register(self, stream, events, index):
                self.keys[stream.fileno()] = SimpleNamespace(fd=stream.fileno(), data=index, fileobj=stream)
            def unregister(self, stream):
                del self.keys[stream.fileno()]
            def get_map(self):
                return self.keys
            def select(self, timeout):
                return [(next(iter(self.keys.values())), 1)]
        child = SimpleNamespace(stdout=SimpleNamespace(fileno=lambda: 13),
                                stderr=SimpleNamespace(fileno=lambda: 14), wait=mock.Mock())
        with mock.patch.object(runner.selectors, "DefaultSelector", Selector), \
                mock.patch.object(runner.os, "set_blocking"), \
                mock.patch.object(runner.os, "read", side_effect=blocks), \
                mock.patch.object(runner.time, "monotonic", side_effect=times, return_value=0):
            return runner.capture(child), child

    def test_capture_requires_both_eofs_and_exact_child_retirement(self):
        result, child = self.capture_with([b"one", b"", b"two", b""])
        self.assertEqual(result, (b"one", b"two"))
        child.wait.assert_called_once()

    def test_cumulative_capture_cap_and_original_deadline_refuse(self):
        with self.assertRaises(ValueError):
            self.capture_with([b"x" * 4096] * 9)
        with self.assertRaises(TimeoutError):
            self.capture_with([], times=[0, 36])

    def test_eof_and_child_wait_cannot_cross_original_capture_deadline(self):
        with self.assertRaises(TimeoutError):
            self.capture_with([b"", b""], times=[0, 0, 0, 36])
        with self.assertRaises(TimeoutError):
            self.capture_with([b"", b""], times=[0, 0, 0, 34, 36])

    def run_mocked_main(self, failure):
        events = []
        child = mock.Mock(returncode=0, pid=12345)
        child.poll.return_value = None if failure == "live" else 0
        child.stdout.close.side_effect = lambda: events.append("stdout")
        child.stderr.close.side_effect = lambda: events.append("stderr")
        child.wait.side_effect = lambda **kw: events.append("reap")

        def close(fd):
            events.append(fd)
            if failure == "descriptor" and fd == 101:
                raise OSError("synthetic close failure")

        def stop(*args):
            events.append("stop")
            if failure == "live":
                raise OSError("synthetic stop failure")

        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            (root / "target").mkdir()
            stack.enter_context(mock.patch.object(runner, "ROOT", root))
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--test-binary",
                str(root / "target/debug/deps/wobbegong_native_attempt_service-abcdef")]))
            stack.enter_context(mock.patch.object(runner.os, "getuid", return_value=1001))
            stack.enter_context(mock.patch.object(runner.os, "getgid", return_value=1001))
            stack.enter_context(mock.patch.object(runner.os, "open", side_effect=[101, 102, 103, 104]))
            stack.enter_context(mock.patch.object(runner.os, "close", side_effect=close))
            stack.enter_context(mock.patch.object(runner.os, "killpg", side_effect=stop))
            stack.enter_context(mock.patch.object(runner, "_stage_file"))
            stack.enter_context(mock.patch.object(runner.subprocess, "Popen", return_value=child))
            stack.enter_context(mock.patch.object(runner, "capture", return_value=(b"checked", b""),
                side_effect=ValueError("synthetic capture failure") if failure == "live" else None))
            stack.enter_context(mock.patch.object(runner, "accepted_output", return_value=True))
            stack.enter_context(mock.patch("builtins.print", side_effect=lambda value, **kw: events.append(value)))
            if failure:
                with self.assertRaises(ValueError):
                    runner.main()
            else:
                self.assertEqual(runner.main(), 0)
        return events

    def test_success_marker_follows_all_cleanup(self):
        events = self.run_mocked_main(None)
        self.assertEqual(events[:6], [101, 102, 103, 104, "stdout", "stderr"])
        self.assertEqual(events[-1], runner.COMPLETE)

    def test_cleanup_failures_never_emit_success_or_skip_remaining_cleanup(self):
        for failure in ("descriptor", "live"):
            with self.subTest(failure=failure):
                events = self.run_mocked_main(failure)
                self.assertEqual(events[:4], [101, 102, 103, 104])
                self.assertEqual(events[-2:], ["stdout", "stderr"])
                self.assertNotIn(runner.COMPLETE, events)
                if failure == "live":
                    self.assertEqual(events[4:6], ["stop", "reap"])

    def test_exact_non_skipped_native_result_is_required(self):
        good = (f"\nrunning 1 test\ntest {runner.TEST} ... {runner.COMPLETE}ok\n\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 5.20s\n\n")
        self.assertTrue(runner.accepted_output(good))
        for bad in ("", runner.COMPLETE, good + good, "diagnostic\n" + good, good + "extra",
                    good.replace(runner.TEST, "substituted"), good.replace("1 passed", "0 passed"),
                    good.replace("0 ignored", "1 ignored"), good.replace("5.20s", "NaNs"),
                    good.replace("3 filtered", "-3 filtered"), good.replace(runner.COMPLETE, "")):
            with self.subTest(case=bad[:35]):
                self.assertFalse(runner.accepted_output(bad))

    def test_help_is_before_staging_and_namespace_actions(self):
        with mock.patch.object(sys, "argv", ["runner", "--help"]), \
                mock.patch.object(runner.tempfile, "mkdtemp", side_effect=AssertionError), \
                mock.patch.object(runner.subprocess, "Popen", side_effect=AssertionError), \
                redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as result:
            runner.main()
        self.assertEqual(result.exception.code, 0)

    def test_stage_requires_exact_fresh_owned_directories(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "target").mkdir()
            stage = root / "target/wbg-attempt-service.owned"
            stage.mkdir(mode=0o755)
            for name in ("root", "records"):
                (stage / name).mkdir(mode=0o755)
            with mock.patch.object(runner, "ROOT", root):
                runner.validate_stage(stage, runner.os.getuid())
                (stage / "records/unexpected").touch()
                with self.assertRaises(ValueError):
                    runner.validate_stage(stage, runner.os.getuid())
                (stage / "records/unexpected").unlink()
                stage.chmod(0o777)
                with self.assertRaises(ValueError):
                    runner.validate_stage(stage, runner.os.getuid())
                stage.chmod(0o755)
                with self.assertRaises(ValueError):
                    runner.validate_stage(stage, runner.os.getuid() + 1)
                alias = root / "target/wbg-attempt-service.alias"
                alias.symlink_to(stage, target_is_directory=True)
                with self.assertRaises(ValueError):
                    runner.validate_stage(alias, runner.os.getuid())


if __name__ == "__main__":
    unittest.main()
