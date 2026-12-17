"""Output and argument contracts for the routine test entry point."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts import run_tests


RUNNER = Path(run_tests.__file__).resolve()
FIXTURE = '''import unittest

class OutputCases(unittest.TestCase):
    def test_pass(self):
        print("successful-output")

    @unittest.skip("fixture skip")
    def test_skip(self):
        pass

    def test_fail(self):
        print("failure-output")
        self.fail("failure-detail")
'''


class RunnerTests(unittest.TestCase):
    def invoke(self, *arguments, verbose_env="0", fixture=FIXTURE):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "test_output.py").write_text(fixture, encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(RUNNER), *arguments], cwd=directory,
                env={**os.environ, "WOBBEGONG_TEST_VERBOSE": verbose_env,
                     "PYTHONDONTWRITEBYTECODE": "1"},
                capture_output=True, text=True, timeout=30, check=False,
            )

    def test_compact_success_and_skips_preserve_counts(self):
        result = self.invoke("python", "test_output.OutputCases.test_pass",
                             "test_output.OutputCases.test_skip")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("Ran 2 tests", result.stderr)
        self.assertIn("OK (skipped=1)", result.stderr)
        self.assertNotIn("test_pass", result.stderr)

    def test_failure_keeps_diagnostics_and_nonzero_exit(self):
        result = self.invoke("python", "test_output.OutputCases.test_fail")
        self.assertEqual(result.returncode, 1)
        self.assertIn("test_fail", result.stderr)
        self.assertIn("failure-detail", result.stderr)
        self.assertIn("failure-output", result.stderr)
        self.assertIn("FAILED (failures=1)", result.stderr)

    def test_verbose_flag_and_environment_restore_details(self):
        for flags, environment in ((("--verbose",), "0"), (("-v",), "0"), ((), "1")):
            with self.subTest(flags=flags, environment=environment):
                result = self.invoke(*flags, "python", "test_output.OutputCases.test_pass",
                                     verbose_env=environment)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("test_pass", result.stderr)
                self.assertIn("successful-output", result.stdout)

    def test_native_python_verbose_option_still_works(self):
        result = self.invoke("python", "-v", "test_output.OutputCases.test_pass")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("test_pass", result.stderr)
        self.assertIn("successful-output", result.stdout)

    def test_discovery_and_filter_are_forwarded(self):
        result = self.invoke("python", "discover", "-s", ".", "-p", "test_output.py",
                             "-k", "test_pass")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ran 1 test", result.stderr)
        self.assertNotIn("successful-output", result.stdout + result.stderr)

    def test_python_option_separator_is_preserved(self):
        result = self.invoke("python", "--", "test_output.OutputCases.test_pass")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Ran 1 test", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_import_errors_remain_visible(self):
        result = self.invoke("python", "test_missing")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ImportError", result.stderr)
        self.assertIn("FAILED (errors=1)", result.stderr)

    def test_loader_counts_generated_cases_without_running_test_bodies(self):
        fixture = '''import unittest
from pathlib import Path
class Case(unittest.TestCase):
    def runTest(self):
        Path("body-executed").touch()
        self.fail("counting must not run test bodies")
def load_tests(loader, tests, pattern):
    return unittest.TestSuite(Case() for _ in range(246))
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test_dynamic.py").write_text(fixture)
            result = subprocess.run(
                [sys.executable, str(RUNNER.with_name("count_python_tests.py")),
                 str(root / "count.json"), "test_dynamic.py"], cwd=root,
                capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "count.json").read_text(), '{"tests": 246}')
            self.assertFalse((root / "body-executed").exists())

    def test_default_counts_cases_and_selects_sixteen_workers_for_baseline(self):
        fixture = '''import unittest
from pathlib import Path
class Case(unittest.TestCase):
    def runTest(self):
        with Path(__file__).with_suffix(".executed").open("a") as output:
            output.write("x")
def load_tests(loader, tests, pattern):
    return unittest.TestSuite(Case() for _ in range(489))
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("test_a", "test_b"):
                (root / f"{name}.py").write_text(fixture)
            result = subprocess.run(
                [sys.executable, str(RUNNER), "python", "test_a.py", "test_b.py"],
                cwd=root, env={**os.environ, "WOBBEGONG_TEST_VERBOSE": "0"},
                capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            expected = min(16, run_tests.worker_limit())
            self.assertIn(f"978 tests; automatic workers={expected}", result.stderr)
            self.assertEqual(result.stderr.count("Ran 489 tests"), 2)
            for name in ("test_a", "test_b"):
                self.assertEqual((root / f"{name}.executed").read_text(), "x" * 489)

    def test_explicit_jobs_bypass_counting(self):
        for jobs in (1, 2):
            with self.subTest(jobs=jobs), \
                    mock.patch.object(run_tests, "count_test_files") as count, \
                    mock.patch.object(run_tests, "run_checks", return_value=0) as checks, \
                    mock.patch.object(os, "execvp") as execute:
                self.assertEqual(run_tests.main(["--jobs", str(jobs), "python", "test_output.py"]), 0)
            count.assert_not_called()
            self.assertEqual(execute.called, jobs == 1)
            self.assertEqual(checks.called, jobs == 2)

    def test_discovery_selectors_options_and_rust_keep_direct_forwarding(self):
        for arguments in (("python", "discover", "-s", "."),
                          ("python", "test_output.OutputCases"),
                          ("python", "-k", "selected", "test_output.py"),
                          ("python", "--", "test_output.py"),
                          ("rust", "--workspace")):
            with self.subTest(arguments=arguments), \
                    mock.patch.object(run_tests, "count_test_files") as count, \
                    mock.patch.object(os, "execvp") as execute:
                self.assertEqual(run_tests.main(list(arguments)), 0)
            count.assert_not_called()
            execute.assert_called_once()

    def test_counting_failure_or_interruption_prevents_test_launch(self):
        for status in (1, 143):
            with self.subTest(status=status), \
                    mock.patch.object(run_tests, "count_test_files", return_value=(status, 0)), \
                    mock.patch.object(run_tests, "run_checks") as checks, \
                    mock.patch.object(os, "execvp") as execute:
                self.assertEqual(run_tests.main(["python", "test_output.py"]), status)
            checks.assert_not_called()
            execute.assert_not_called()

    def test_malformed_count_metadata_fails_instead_of_starting_tests(self):
        for payload in ('{"tests": -1}', '{"tests": true}', '{}', '[]', 'x' * 129):
            def collect(checks, *args, **kwargs):
                Path(checks[0].command[-2]).write_text(payload)
                return 0

            with self.subTest(payload=payload), \
                    mock.patch.object(run_tests, "run_checks", side_effect=collect), \
                    contextlib.redirect_stderr(io.StringIO()) as output:
                self.assertEqual(run_tests.count_test_files(["test_output.py"]), (1, 0))
            self.assertIn("unable to read collected test counts", output.getvalue())

    def test_parallel_files_preserve_counts_skips_and_failure_details(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "test_first.py").write_text(FIXTURE, encoding="utf-8")
            (root / "test_second.py").write_text(
                FIXTURE.replace('self.fail("failure-detail")', 'pass'), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--jobs", "2", "python",
                 "test_first.py", "test_second.py"], cwd=root, capture_output=True,
                text=True, timeout=30,
                env={**os.environ, "WOBBEGONG_TEST_VERBOSE": "0"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stderr.count("Ran 3 tests"), 2)
        self.assertIn("OK (skipped=1)", result.stderr)
        self.assertIn("FAILED (failures=1, skipped=1)", result.stderr)
        self.assertIn("failure-detail", result.stderr)
        self.assertIn("failure-output", result.stdout + result.stderr)
        self.assertIn("checks: 1/2 passed", result.stderr)
        self.assertNotIn("successful-output", result.stdout + result.stderr)

    def test_parallel_mode_rejects_ambiguous_selection_without_starting(self):
        for arguments in (("python",), ("python", "discover"),
                          ("python", "test_output.OutputCases"),
                          ("python", "-k", "test_pass", "test_output.py"),
                          ("rust", "--workspace")):
            with self.subTest(arguments=arguments), \
                    mock.patch.object(run_tests, "run_checks") as checks, \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                run_tests.main(["--jobs", "2", *arguments])
            self.assertEqual(error.exception.code, 2)
            checks.assert_not_called()

    def test_parallel_verbose_and_missing_file_keep_native_diagnostics(self):
        result = self.invoke("--jobs", "2", "--verbose", "python", "test_output.py",
                             fixture=FIXTURE.replace('self.fail("failure-detail")', "pass"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("test_pass", result.stderr)
        self.assertIn("successful-output", result.stdout)
        result = self.invoke("--jobs", "2", "python", "test_missing.py")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("ImportError", result.stderr)
        self.assertIn("FAILED (errors=1)", result.stderr)

    def test_explicit_one_worker_keeps_discovery_and_rust_forwarding(self):
        with mock.patch.dict(os.environ, {"WOBBEGONG_TEST_VERBOSE": "0"}), \
                mock.patch.object(os, "execvp") as execute:
            run_tests.main(["--jobs", "1", "python", "discover", "-s", "."])
        self.assertEqual(execute.call_args.args[1],
                         [sys.executable, "-m", "unittest", "discover", "-q", "-b", "-s", "."])

    def test_rust_selectors_features_and_harness_arguments_are_preserved(self):
        arguments = ["--locked", "--offline", "-p", "example", "--features", "evidence",
                     "specific_test", "--", "--exact", "--ignored", "--test-threads=1"]
        self.assertEqual(run_tests.command_for("rust", arguments, False),
                         ["cargo", "test", "--quiet", "--locked", "--offline", "-p", "example",
                          "--features", "evidence", "specific_test", "--",
                          "--exact", "--ignored", "--test-threads=1"])
        self.assertEqual(run_tests.command_for("rust", arguments, True),
                         ["cargo", "test", *arguments])

    def test_explicit_rust_output_formats_and_lists_are_preserved(self):
        for harness in (["--list"], ["--format", "pretty"], ["--format=terse"], ["-q"]):
            with self.subTest(harness=harness):
                self.assertEqual(run_tests.command_for("rust", ["--", *harness], False),
                                 ["cargo", "test", "--", *harness])

    def test_cargo_verbose_does_not_conflict_with_quiet(self):
        for option in ("-v", "-vv", "--verbose", "-q", "--quiet"):
            self.assertEqual(run_tests.command_for("rust", [option, "--workspace"], False),
                             ["cargo", "test", option, "--workspace"])

    def test_cli_preserves_cargo_harness_separator(self):
        with mock.patch.dict(os.environ, {"WOBBEGONG_TEST_VERBOSE": "0"}), \
                mock.patch.object(os, "execvp") as execute:
            self.assertEqual(run_tests.main(["rust", "--", "--exact", "selected"]), 0)
        execute.assert_called_once_with(
            "cargo", ["cargo", "test", "--quiet", "--", "--exact", "selected"])

    def test_missing_runner_fails_without_traceback(self):
        with mock.patch.object(os, "execvp", side_effect=FileNotFoundError), \
                contextlib.redirect_stderr(io.StringIO()) as output:
            self.assertEqual(run_tests.main(["rust"]), 127)
        self.assertIn("unable to start", output.getvalue())
        self.assertNotIn("Traceback", output.getvalue())

    @unittest.skipUnless(shutil.which("cargo"), "Cargo unavailable")
    def test_actual_cargo_output_and_failure_status(self):
        # A dependency-free fixture catches Cargo/libtest flag interactions.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").write_text(
                '[package]\nname = "output-fixture"\nversion = "0.0.0"\n'
                'edition = "2021"\n[workspace]\n', encoding="utf-8")
            (root / "src").mkdir()
            (root / "src/lib.rs").write_text(
                '#[test] fn successful_case() {}\n'
                '#[test] fn failing_case() { panic!("failure-detail"); }\n', encoding="utf-8")
            for flags, selected, status in (([], "successful_case", 0),
                                             (["--verbose"], "successful_case", 0),
                                             ([], "failing_case", 101)):
                with self.subTest(flags=flags, selected=selected):
                    result = subprocess.run(
                        [sys.executable, str(RUNNER), *flags, "rust", "--offline", "--lib",
                         "--target-dir", str(root / "target"), "--", "--exact", selected],
                        cwd=root, env={**os.environ, "WOBBEGONG_TEST_VERBOSE": "0"},
                        capture_output=True, text=True, timeout=60, check=False)
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                    if status:
                        self.assertIn("failure-detail", result.stdout + result.stderr)
                        self.assertIn("1 failed", result.stdout)
                    else:
                        self.assertIn("1 passed", result.stdout)
                        self.assertEqual("test successful_case ... ok" in result.stdout, bool(flags))


if __name__ == "__main__":
    unittest.main()
