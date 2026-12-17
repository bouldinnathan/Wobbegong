"""Exercise real worker overlap, isolation, diagnostics and cancellation."""

from __future__ import annotations

import json
import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import parallel_checks, run_validators


ROOT = Path(__file__).resolve().parents[1]
DRIVER = '''
import json, sys
sys.path.insert(0, sys.argv[1])
from scripts.parallel_checks import Check, run_checks
checks = [Check(label, command) for label, command in json.loads(sys.argv[2])]
raise SystemExit(run_checks(checks, int(sys.argv[3]), verbose=sys.argv[4] == "1"))
'''


def command(checks, jobs=2, verbose=False):
    return [sys.executable, "-c", DRIVER, str(ROOT), json.dumps(checks),
            str(jobs), "1" if verbose else "0"]


class WorkerScalingTests(unittest.TestCase):
    def test_linear_baseline_doubling_and_single_integer_steps(self):
        with mock.patch.object(parallel_checks, "worker_limit", return_value=1000):
            for tests, workers in ((0, 1), (1, 1), (978, 16), (1040, 17),
                                   (1956, 32), (2018, 33), (2934, 48)):
                self.assertEqual(parallel_checks.automatic_workers(tests), workers)
            values = [parallel_checks.automatic_workers(count) for count in range(978, 1957)]
            self.assertTrue(all(b - a in (0, 1) for a, b in zip(values, values[1:])))
            self.assertEqual(set(values), set(range(16, 33)))
            with self.assertRaises(ValueError):
                parallel_checks.automatic_workers(-1)

    def test_affinity_controls_automatic_and_explicit_cpu_ceiling(self):
        with mock.patch.object(os, "sched_getaffinity", return_value={2, 3}, create=True), \
                mock.patch.object(os, "cpu_count", return_value=64):
            self.assertEqual(parallel_checks.worker_limit(), 1)
            self.assertEqual(parallel_checks.automatic_workers(978), 1)
            self.assertEqual(parallel_checks.worker_count("1"), 1)
            with self.assertRaises(argparse.ArgumentTypeError):
                parallel_checks.worker_count("2")
            with self.assertRaises(ValueError):
                parallel_checks.run_checks([parallel_checks.Check("unused", [])], 2)

    def test_unavailable_or_empty_affinity_uses_cpu_count_or_one_core(self):
        for affinity in (OSError(), AttributeError(), set()):
            for cores, limit in ((6, 4), (None, 1)):
                kwargs = {"return_value": affinity} if isinstance(affinity, set) else {"side_effect": affinity}
                with self.subTest(affinity=affinity, cores=cores), \
                        mock.patch.object(os, "sched_getaffinity", create=True, **kwargs), \
                        mock.patch.object(os, "cpu_count", return_value=cores):
                    self.assertEqual(parallel_checks.worker_limit(), limit)

    def test_thirty_two_is_not_a_cap_and_larger_suites_reach_cpu_cap(self):
        with mock.patch.object(parallel_checks, "worker_limit", return_value=128):
            self.assertEqual(parallel_checks.worker_count("96"), 96)
            self.assertEqual(parallel_checks.automatic_workers(9780), 128)
            with self.assertRaises(argparse.ArgumentTypeError):
                parallel_checks.worker_count("129")


class ParallelCheckTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "Linux owned-process preflight only")
    def test_child_policy_is_checked_before_any_worker_is_spawned(self):
        checks = [parallel_checks.Check("unused", [sys.executable, "-c", "pass"])]
        with mock.patch.object(
            parallel_checks,
            "require_owned_process_support",
            side_effect=RuntimeError("refused"),
        ), mock.patch.object(parallel_checks.subprocess, "Popen") as spawn:
            with self.assertRaises(RuntimeError):
                parallel_checks.run_checks(checks, 1)
        spawn.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux owned-process capture only")
    def test_capture_loss_never_falls_back_to_popen_pid_signal(self):
        checks = [parallel_checks.Check("lost", [sys.executable, "-c", "pass"])]
        process = mock.Mock(pid=200, returncode=None)
        with mock.patch.object(parallel_checks.subprocess, "Popen", return_value=process), \
                mock.patch.object(
                    parallel_checks.OwnedProcessGroup,
                    "capture",
                    side_effect=RuntimeError("identity lost"),
                ):
            with self.assertRaisesRegex(RuntimeError, "identity lost"):
                parallel_checks.run_checks(checks, 1)
        process.kill.assert_not_called()
        process.wait.assert_not_called()

    def test_stop_failure_still_closes_every_spool(self):
        child = mock.Mock()
        child.stdout = mock.Mock()
        child.stderr = mock.Mock()
        child.close.side_effect = lambda: (
            child.stdout.close(),
            child.stderr.close(),
        )
        with mock.patch.object(
            parallel_checks,
            "_stop",
            side_effect=RuntimeError("cleanup refused"),
        ):
            with self.assertRaisesRegex(RuntimeError, "cleanup refused"):
                parallel_checks._stop_and_close([child])
        child.stdout.close.assert_called_once_with()
        child.stderr.close.assert_called_once_with()

    def test_actual_overlap_worker_limit_and_exactly_once(self):
        script = '''
import os, pathlib, sys, time
root = pathlib.Path(sys.argv[1])
index = int(sys.argv[2])
fd = os.open(root / "events", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
os.write(fd, f"start {index}\\n".encode())
(root / f"ready-{index}").touch()
deadline = time.monotonic() + 5
while not (root / f"ready-{index ^ 1}").exists():
    if time.monotonic() > deadline:
        raise SystemExit("workers did not overlap")
    time.sleep(0.01)
time.sleep(0.1)
os.write(fd, f"end {index}\\n".encode())
os.close(fd)
'''
        with tempfile.TemporaryDirectory() as directory:
            checks = [(f"check-{index}", [sys.executable, "-c", script, directory, str(index)])
                      for index in range(4)]
            result = subprocess.run(command(checks), capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            events = (Path(directory) / "events").read_text().splitlines()
        active = set()
        peak = 0
        starts = []
        ends = []
        for event in events:
            kind, index = event.split()
            if kind == "start":
                self.assertNotIn(index, active)
                active.add(index)
                starts.append(index)
                peak = max(peak, len(active))
            else:
                active.remove(index)
                ends.append(index)
        self.assertEqual(peak, 2)
        self.assertFalse(active)
        self.assertEqual(sorted(starts), ["0", "1", "2", "3"])
        self.assertEqual(sorted(ends), sorted(starts))

    def test_success_output_is_compact_verbose_restores_it(self):
        checks = [("successful", [sys.executable, "-c",
                                 'import sys; print("details"); print("stderr-details", file=sys.stderr)'])]
        for verbose in (False, True):
            with self.subTest(verbose=verbose):
                result = subprocess.run(command(checks, verbose=verbose), capture_output=True,
                                        text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("details" in result.stdout, verbose)
                self.assertEqual("stderr-details" in result.stderr, verbose)
                self.assertIn("checks: 1/1 passed", result.stderr)

    def test_failures_large_output_and_launch_error_keep_running(self):
        checks = [
            ("failure", [sys.executable, "-c",
                         'import sys; print("x" * 200000); print("diagnostic", file=sys.stderr); sys.exit(7)']),
            ("missing", ["/definitely-missing-wobbegong-test-runner"]),
            ("after-failure", [sys.executable, "-c", 'print("finished-last")']),
        ]
        result = subprocess.run(command(checks, verbose=True), capture_output=True,
                                text=True, timeout=10)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn("[FAIL 7] failure", result.stderr)
        self.assertIn("[FAIL 127] missing", result.stderr)
        self.assertIn("diagnostic", result.stderr)
        self.assertIn("x" * 200000, result.stdout)
        self.assertIn("finished-last", result.stdout)
        self.assertIn("checks: 1/3 passed", result.stderr)

    @unittest.skipUnless(os.name == "posix" and Path("/proc").exists(),
                         "POSIX process groups and Linux process inspection required")
    def test_successful_leader_with_live_descendant_is_cleaned_and_fails(self):
        child_source = '''
import pathlib, signal, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
pathlib.Path(sys.argv[1]).touch()
time.sleep(8)
'''
        leader_source = '''
import pathlib, subprocess, sys, time
root = pathlib.Path(sys.argv[1])
child = subprocess.Popen([sys.executable, "-c", sys.argv[2], str(root / "ready")])
deadline = time.monotonic() + 2
while not (root / "ready").exists():
    if time.monotonic() >= deadline:
        raise SystemExit("descendant did not become ready")
    time.sleep(0.005)
(root / "pid").write_text(str(child.pid))
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checks = [("lingering", [
                sys.executable, "-c", leader_source, directory, child_source
            ])]
            result = subprocess.run(
                command(checks, jobs=1), capture_output=True, text=True, timeout=12
            )
            child_pid = int((root / "pid").read_text())
        self.assertEqual(result.returncode, 125, result.stdout + result.stderr)
        self.assertIn("[FAIL 125] lingering", result.stderr)
        try:
            state = Path(f"/proc/{child_pid}/stat").read_text().rsplit(") ", 1)[1][0]
        except FileNotFoundError:
            state = None
        self.assertIn(state, (None, "Z"))

    @unittest.skipUnless(os.name == "posix" and Path("/proc").exists(),
                         "POSIX process groups and Linux process inspection required")
    def test_interrupt_stops_workers_descendants_and_pending_work(self):
        script = '''
import os, pathlib, signal, subprocess, sys, time
root = pathlib.Path(sys.argv[1])
signal.signal(signal.SIGTERM, signal.SIG_IGN)
child = subprocess.Popen([sys.executable, "-c",
    "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"])
(root / "pids.tmp").write_text(f"{os.getpid()} {child.pid}")
(root / "pids.tmp").rename(root / "pids")
time.sleep(60)
'''
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signum=signum), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                checks = [("active", [sys.executable, "-c", script, directory]),
                          ("pending", [sys.executable, "-c",
                                       f"from pathlib import Path; Path({str(root / 'pending')!r}).touch()"])]
                worker = subprocess.Popen(command(checks, jobs=1), stdout=subprocess.PIPE,
                                          stderr=subprocess.PIPE, text=True)
                self.addCleanup(lambda: worker.poll() is None and worker.kill())
                deadline = time.monotonic() + 5
                while not (root / "pids").exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue((root / "pids").exists())
                pids = [int(value) for value in (root / "pids").read_text().split()]
                worker.send_signal(signum)
                stdout, stderr = worker.communicate(timeout=10)
                self.assertEqual(worker.returncode, 128 + signum, stdout + stderr)
                self.assertFalse((root / "pending").exists())
                for pid in pids:
                    stat = Path(f"/proc/{pid}/stat")
                    try:
                        state = stat.read_text().rsplit(")", 1)[1].split()[0]
                    except FileNotFoundError:
                        continue
                    self.assertEqual(state, "Z", f"worker or descendant {pid} still running")

    def test_file_workers_do_not_share_environment_or_module_state(self):
        source = '''
import os, pathlib, time, unittest
root = pathlib.Path(__file__).parent
os.environ["WOBBEGONG_ISOLATION_FIXTURE"] = "VALUE"
(root / "ready-VALUE").touch()
deadline = time.monotonic() + 5
while not (root / "ready-OTHER").exists():
    if time.monotonic() > deadline:
        raise RuntimeError("workers did not overlap")
    time.sleep(0.01)
class Case(unittest.TestCase):
    def test_isolated(self):
        self.assertEqual(os.environ["WOBBEGONG_ISOLATION_FIXTURE"], "VALUE")
'''
        with tempfile.TemporaryDirectory() as directory:
            for value, other in (("a", "b"), ("b", "a")):
                (Path(directory) / f"test_{value}.py").write_text(
                    source.replace("VALUE", value).replace("OTHER", other))
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/run_tests.py"), "--jobs", "2",
                 "python", "test_a.py", "test_b.py"], cwd=directory,
                env={**os.environ, "WOBBEGONG_TEST_VERBOSE": "0"},
                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr.count("Ran 1 test"), 2)

    def test_invalid_worker_counts_are_rejected(self):
        for value in ("0", "-1", str(parallel_checks.worker_limit() + 1), "two"):
            result = subprocess.run([sys.executable, str(ROOT / "scripts/run_validators.py"),
                                     f"--jobs={value}"], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("jobs must be an integer", result.stderr)

    def test_validator_entrypoint_uses_repository_root_and_verbose_environment(self):
        with mock.patch.dict(os.environ, {"WOBBEGONG_TEST_VERBOSE": "1"}), \
                mock.patch.object(parallel_checks, "worker_limit", return_value=8), \
                mock.patch.object(run_validators, "run_checks", return_value=7) as run:
            self.assertEqual(run_validators.main(["--jobs", "4"]), 7)
        args, kwargs = run.call_args
        self.assertEqual(args[1], 4)
        self.assertEqual(kwargs, {"verbose": True, "cwd": ROOT})
        self.assertTrue(all(check.command[0] in (sys.executable, "node") for check in args[0]))


if __name__ == "__main__":
    unittest.main()
