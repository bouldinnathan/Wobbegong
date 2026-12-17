"""Adversarial admission checks for the private abandonment fixture runner."""
import os
from contextlib import ExitStack, redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_native_abandonment_composition_tests as runner
import native_abandonment_custody_fixture as custody_fixture
import run_native_attempt_composition_tests as attempt_runner


class AbandonmentHarnessTests(unittest.TestCase):
    @unittest.skipIf(os.getuid() == 0, "fixture runners require a non-root caller")
    def test_both_runners_clean_copies_only_after_termination(self):
        for module in (runner, attempt_runner):
            for outcome in ("success", "nonzero", "timeout", "unreaped", "stage", "spawn", "keep"):
                with self.subTest(module=module.__name__, outcome=outcome), \
                        tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                    base = Path(directory)
                    (base / "target").mkdir()
                    stage = None
                    def copy(source, destination, *limits):
                        nonlocal stage
                        stage = destination.parents[2]
                        if destination.parent.name != "deps":
                            stage = destination.parents[1]
                        destination.write_bytes(b"copied executable")
                        destination.chmod(0o555)
                        (stage / "records" / "evidence").write_text("retain")
                        if outcome == "stage":
                            raise ValueError("partial staging failure")
                    child = mock.Mock(pid=12345)
                    child.poll.return_value = None if outcome in ("timeout", "unreaped") else 0
                    calls = []
                    def wait(timeout):
                        self.assertTrue((stage / "app/deps/attempt-native-tests").exists())
                        calls.append(timeout)
                        if outcome == "unreaped" or (outcome == "timeout" and len(calls) == 1):
                            raise subprocess.TimeoutExpired("fixture", timeout)
                        return 7 if outcome == "nonzero" else 0
                    child.wait.side_effect = wait
                    args = ["runner", "--test-binary",
                            str(base / "target/debug/deps/wobbegong_secure_endpoint-abcdef")]
                    if outcome == "keep":
                        args.append("--keep-staged-apps")
                    stack.enter_context(mock.patch.object(module, "ROOT", base))
                    stack.enter_context(mock.patch.object(sys, "argv", args))
                    stack.enter_context(mock.patch.object(module, "_stage_file", side_effect=copy))
                    launch = stack.enter_context(mock.patch.object(module.subprocess, "Popen",
                        return_value=child, side_effect=OSError("spawn failure") if outcome == "spawn" else None))
                    kill = stack.enter_context(mock.patch.object(module.os, "killpg"))
                    stack.enter_context(redirect_stdout(io.StringIO()))
                    if outcome in ("stage", "spawn", "timeout", "unreaped"):
                        error = {"stage": ValueError, "spawn": OSError,
                                 "timeout": subprocess.TimeoutExpired, "unreaped": subprocess.TimeoutExpired}[outcome]
                        with self.assertRaises(error):
                            module.main()
                    else:
                        self.assertEqual(module.main(), 7 if outcome == "nonzero" else 0)
                    self.assertEqual((stage / "app").exists(), outcome in ("keep", "unreaped"))
                    self.assertEqual((stage / "records/evidence").read_text(), "retain")
                    self.assertTrue((stage / "root").is_dir())
                    if outcome == "stage":
                        launch.assert_not_called()
                    if outcome in ("timeout", "unreaped"):
                        kill.assert_called_once_with(child.pid, module.signal.SIGKILL)
                        self.assertEqual(calls, [55, 5])
                    else:
                        kill.assert_not_called()

    def test_cleanup_refuses_app_symlink_and_preserves_nested_link_target(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            stage, other = base / "stage", base / "other"
            stage.mkdir()
            other.mkdir()
            (other / "evidence").write_text("retain")
            (stage / "app").symlink_to(other, target_is_directory=True)
            with self.assertRaises(ValueError):
                attempt_runner._remove_staged_app(stage)
            self.assertEqual((other / "evidence").read_text(), "retain")
            (stage / "app").unlink()
            (stage / "app").mkdir()
            (stage / "app/link").symlink_to(other, target_is_directory=True)
            attempt_runner._remove_staged_app(stage)
            self.assertFalse((stage / "app").exists())
            self.assertEqual((other / "evidence").read_text(), "retain")
            attempt_runner._remove_staged_app(stage)

    def test_cleanup_refuses_unsafe_traversal_and_surfaces_io_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            (stage / "app").mkdir()
            (stage / "app/copy").write_text("retain until safe cleanup")
            with mock.patch.object(attempt_runner.shutil.rmtree, "avoids_symlink_attacks", False):
                with self.assertRaises(ValueError):
                    attempt_runner._remove_staged_app(stage)
            with mock.patch.object(attempt_runner.shutil, "rmtree", side_effect=PermissionError) as remove:
                remove.avoids_symlink_attacks = True
                with self.assertRaises(PermissionError):
                    attempt_runner._remove_staged_app(stage)
            self.assertTrue((stage / "app/copy").exists())

    def test_repeat_is_exact_and_preserves_every_prior_fixture_limit(self):
        self.assertEqual(runner.FILTERS["custody-repeat"],
                         runner.FILTER.removesuffix("fresh_composition_") +
                         "custody_tests::repeat_tests::fresh_composition_custody_repeat")
        self.assertEqual(runner._case_limits("custody-repeat"), (runner.REPEAT_PEER, 120))
        self.assertNotIn(runner.REPEAT_PEER, runner.BINS)
        self.assertNotEqual(runner.REPEAT_PEER, runner.OUTCOME_PEER)
        for case in runner.FILTERS.keys() - set(runner.REPEAT_CASES):
            self.assertEqual(runner._case_limits(case),
                             (runner.OUTCOME_PEER if case in runner.OUTCOME_CASES else None, 55))
            if case.startswith("custody-"):
                self.assertEqual(custody_fixture._case_limits(case), (custody_fixture.HELPER, 40, 50))
        self.assertEqual(custody_fixture._case_limits("custody-repeat"),
                         (custody_fixture.HELPER.removesuffix("helper_native_abandonment_custody") +
                          "repeat_tests::helper_native_abandonment_repeat", 110, 115))
        self.assertEqual(runner.REPEAT_CASES, ("custody-repeat", "custody-finish-strong", "custody-finish-weak", "custody-finish-locked", "custody-dispatch"))
        for case in runner.REPEAT_CASES:
            self.assertEqual(runner._case_limits(case), (runner.REPEAT_PEER, 120))
            self.assertEqual(custody_fixture._case_limits(case), (custody_fixture.REPEAT_HELPER, 110, 115))
            self.assertEqual(runner.FILTERS[case], runner.FILTER.removesuffix("fresh_composition_") +
                             "custody_tests::repeat_tests::fresh_composition_" + case.replace("-", "_"))
        for value in ("", "custody-repeat-extra", "custody-repeat\0", "../custody-repeat",
                      "custody-dispatch-extra", "custody-dispatch\0", "../custody-dispatch"):
            with self.subTest(case=value):
                with self.assertRaises(ValueError):
                    runner._case_limits(value)
                with self.assertRaises(ValueError):
                    custody_fixture._case_limits(value)

    def test_outcome_campaigns_use_dedicated_peer_and_exact_groups(self):
        self.assertNotIn(runner.OUTCOME_PEER, runner.BINS)
        self.assertEqual(runner.OUTCOME_CASES,
                         ("custody-outcome", "custody-outcome-drop", "custody-outcome-account"))
        for case in runner.OUTCOME_CASES:
            self.assertEqual(runner.FILTERS[case],
                             runner.FILTER.removesuffix("fresh_composition_") +
                             "custody_tests::fresh_composition_" + case.replace("-", "_"))

    def test_custody_wrapper_refuses_foreign_context_before_process_creation(self):
        for uid, fault, socket in ((0, "custody-first", "/work/peer-1-0/socket"),
                                   (1000, "other", "/work/peer-1-0/socket"),
                                   (1000, "custody-first", "/ambient/socket")):
            with mock.patch.dict(os.environ, {"WBG_PEER_FAULT": fault, "WBG_PEER_SOCKET": socket}, clear=True), \
                    mock.patch.object(os, "getuid", return_value=uid), \
                    mock.patch.object(custody_fixture.subprocess, "Popen") as launch:
                with self.assertRaises(ValueError):
                    custody_fixture.main()
                launch.assert_not_called()

    def test_custody_wrapper_refuses_ambient_bus_and_unexpected_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for arguments, environment in ((["fixture"], {"DBUS_SESSION_BUS_ADDRESS": "ambient"}),
                                           (["fixture", "--execute", "arbitrary"], {})):
                with mock.patch.object(custody_fixture, "_root", return_value=root), \
                        mock.patch.object(custody_fixture.sys, "argv", arguments), \
                        mock.patch.dict(os.environ, environment, clear=True), \
                        mock.patch.object(custody_fixture.subprocess, "run") as run:
                    with self.assertRaises(ValueError):
                        custody_fixture.main()
                    run.assert_not_called()
                    self.assertFalse(any(root.iterdir()))

    def test_custody_campaign_is_fixed_and_preserves_prior_campaigns(self):
        for case, suffix in (("custody-first", "first"),
                             ("custody-before-write", "before_write"),
                             ("custody-after-write", "after_write")):
            self.assertEqual(runner.FILTERS[case],
                             runner.FILTER.removesuffix("fresh_composition_") +
                             "custody_tests::fresh_composition_custody_" + suffix)
        self.assertEqual(len(runner.CUSTODY_SCRIPTS), 3)
        self.assertEqual(len(set(runner.CUSTODY_SCRIPTS)), 3)
        self.assertEqual(len(runner.BINS), 5)

    def test_script_staging_refuses_aliases_mutable_and_unbounded_inputs(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source, destination = root / "source", root / "staged"
            source.write_bytes(b"fixture\n")
            source.chmod(0o600)
            runner._stage_script(source, destination)
            self.assertEqual(destination.read_bytes(), b"fixture\n")
            self.assertEqual(destination.stat().st_mode & 0o777, 0o555)
            destination.unlink()
            alias = root / "alias"
            alias.symlink_to(source)
            with self.assertRaises(OSError):
                runner._stage_script(alias, destination)
            for mode, data in ((0o622, b"fixture"), (0o600, b""),
                               (0o600, b"x" * (128 * 1024 + 1)), (0o600, b"x\0")):
                source.chmod(0o600)
                source.write_bytes(data)
                source.chmod(mode)
                with self.assertRaises(ValueError):
                    runner._stage_script(source, destination)
                self.assertFalse(destination.exists())

    def test_commit_campaigns_select_four_distinct_exact_bounded_groups(self):
        for case, name in (("commit-dispatch", "commit_original_dispatch"),
                           ("commit-queued", "commit_queued_losses"),
                           ("commit-reply", "commit_storage_and_reply_losses"),
                           ("commit-substitution", "commit_rejects_substituted_replies")):
            self.assertEqual(runner.FILTERS[case], runner.FILTER + name)
        self.assertEqual(len(set(runner.FILTERS.values())), len(runner.FILTERS))

    def test_retirement_campaign_names_one_exact_ignored_group(self):
        self.assertEqual(runner.FILTERS["retirement"],
                         runner.FILTER + "retirement_preserves_original_restrictions")
        self.assertEqual(len(set(runner.FILTERS.values())), len(runner.FILTERS))

    def test_consent_campaign_keeps_legacy_and_false_consent_artifacts_distinct(self):
        self.assertEqual(len(runner.BINS), 5)
        self.assertEqual(len(set(runner.BINS)), 5)
        self.assertIn("wobbegong-authentication-prompt-peer-fixture", runner.BINS)
        self.assertIn("wobbegong-authentication-abandonment-peer-fixture", runner.BINS)
        self.assertEqual(runner.FILTERS["consent"], runner.FILTER + "legacy_account_cannot_consent")

    def test_artifact_staging_refuses_links_writable_oversized_and_non_elf(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            source = root / "source"
            destination = root / "staged"
            source.write_bytes(b"\x7fELF" + bytes(60))
            source.chmod(0o500)
            runner._stage_file(source, destination, 64)
            self.assertEqual(destination.read_bytes(), source.read_bytes())
            self.assertEqual(destination.stat().st_mode & 0o777, 0o555)
            destination.unlink()
            link = root / "link"
            link.symlink_to(source)
            for path, mode, data in (
                (link, 0o500, b"\x7fELF" + bytes(60)),
                (source, 0o502, b"\x7fELF" + bytes(60)),
                (source, 0o500, b"\x7fELF" + bytes(61)),
                (source, 0o500, bytes(64)),
            ):
                source.chmod(0o600)
                source.write_bytes(data)
                source.chmod(mode)
                with self.assertRaises(ValueError):
                    runner._stage_file(path, destination, 64)
                self.assertFalse(destination.exists())

    def test_namespace_refuses_unknown_group_before_any_mount_or_validation(self):
        with mock.patch.object(runner, "_validate") as validate, mock.patch.object(runner, "_command") as command:
            with self.assertRaises(ValueError):
                runner._inner(Path("/unopened"), os.getuid(), os.getgid(), (), "other")
            validate.assert_not_called()
            command.assert_not_called()

    def test_namespace_refuses_aliased_stage_and_nonempty_root_before_mount(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            target = base / "target"
            target.mkdir()
            stage = target / "wbg-abandonment-native.fixture"
            stage.mkdir(mode=0o755)
            stage.chmod(0o755)
            root = stage / "root"
            root.mkdir()
            (root / "existing").write_bytes(b"fixture")
            alias = target / "wbg-abandonment-native.alias"
            alias.symlink_to(stage, target_is_directory=True)
            with mock.patch.object(runner, "ROOT", base), mock.patch.object(runner, "_validate"), mock.patch.object(runner, "_command") as command:
                for path in (stage, alias):
                    with self.assertRaises(ValueError):
                        runner._inner(path, os.getuid(), os.getgid(), (), "checked")
                command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
