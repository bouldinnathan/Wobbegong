"""Bounded runner guards only; no host policy or authentication execution."""
import io
from contextlib import redirect_stdout
from pathlib import Path
import unittest
from unittest import mock
from scripts import run_native_authentication_tests as runner


class AuthenticationHarnessTests(unittest.TestCase):
    def test_help_and_incomplete_cli_do_not_stage_or_spawn(self):
        with mock.patch.object(runner, "run") as run, mock.patch.object(runner, "child") as child:
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as outcome:
                runner.main(["--help"])
            self.assertEqual(outcome.exception.code, 0)
            for args in ([], ["--worker", "/missing"], ["--test-binary", "/missing", "--exec-helper", "/missing"]):
                with self.assertRaises(ValueError):
                    runner.main(args)
            with self.assertRaises(ValueError):
                runner.main(["--worker", "/missing", "--namespace-child", "/x", "1", "1", "normal", "u", "m", "p", "n"])
            run.assert_not_called()
            child.assert_not_called()

    def test_only_exact_own_build_paths_can_be_staged(self):
        root = (runner.pam.REPO / "target/debug").resolve()
        inputs = [root / "deps/native_authentication_process-0123456789abcdef",
                  root / "wobbegong-native-authentication-worker", root / "wobbegong-client-exec-evidence"]
        runner.validate_inputs(*inputs)
        for index in range(3):
            changed = inputs.copy()
            changed[index] = Path("/tmp/unadmitted")
            with self.assertRaises(ValueError):
                runner.validate_inputs(*changed)

    def test_nonprivate_child_refuses_before_mount_chown_or_execution(self):
        with mock.patch.object(runner.os, "getpid", return_value=12), mock.patch.object(runner.pam, "capture") as capture, \
             mock.patch.object(runner.os, "chown") as chown, mock.patch.object(runner.os, "execve") as execute:
            with self.assertRaises(ValueError):
                runner.child(Path("/tmp/not-owned"), 1000, 1000, "normal", ["u", "m", "p", "n"])
            capture.assert_not_called()
            chown.assert_not_called()
            execute.assert_not_called()

    def test_fixed_matrix_covers_blocked_pam_and_denies_missing_ns_support(self):
        self.assertEqual(len(runner.CASES), 17)
        self.assertIn("broker-death", runner.CASES)
        self.assertIn("cancel-blocked", runner.CASES)
        self.assertIn("deadline-blocked", runner.CASES)
        self.assertTrue({"broker-threaded-entry", "broker-threaded-poll", "broker-tamper-ready",
                         "broker-tamper-reaped", "broker-repeat-entry", "broker-expired-entry"} <= set(runner.CASES))
        with mock.patch.object(runner.os, "getuid", return_value=0), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            with self.assertRaises(ValueError):
                runner.run(Path("/test"), Path("/worker"), Path("/helper"), "normal")
            stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
