"""Use real Git checkouts to verify the documentation inventory boundary."""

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

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_docs  # noqa: E402


@unittest.skipUnless(shutil.which("git"), "Git is needed for real worktree fixtures")
class DocumentationWorktreeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="docs worktree ")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.root = self.base / "primary checkout"
        self.init_repository(self.root)

    def git(self, directory, *arguments):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("GIT_")}
        return subprocess.run(
            ["git", "-c", f"core.hooksPath={os.devnull}", "-C", str(directory),
             *arguments], check=True, capture_output=True, env=environment,
            stdin=subprocess.DEVNULL, timeout=10,
        ).stdout

    def init_repository(self, root):
        root.mkdir(parents=True)
        self.git(root, "init", "--quiet")
        (root / "README.md").write_text("[broken](missing.md)\n", encoding="utf-8")
        self.git(root, "add", "README.md")
        self.git(root, "-c", "user.name=Documentation fixture", "-c",
                 "user.email=fixture@example.invalid", "commit", "--quiet", "-m", "Fixture")

    def worktree(self, name, repository=None):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        self.git(repository or self.root, "worktree", "add", "--quiet", "--detach",
                 str(path), "HEAD")
        return path

    def inventory(self):
        with mock.patch.object(check_docs, "ROOT", self.root):
            return check_docs.markdown_files()

    def test_registered_checkout_is_pruned_before_descending(self):
        nested = self.worktree(".linked checkout")
        (nested / "deep").mkdir()
        (nested / "deep/extra.md").write_text("nested", encoding="utf-8")
        visited = []
        original = os.walk

        def observe(*arguments, **keywords):
            for row in original(*arguments, **keywords):
                visited.append(Path(row[0]))
                yield row

        with mock.patch.object(check_docs.os, "walk", side_effect=observe):
            self.assertEqual(self.inventory(), [self.root / "README.md"])
        self.assertNotIn(nested, visited)

    def test_deep_registered_checkout_and_markdown_named_root_are_excluded(self):
        self.worktree("docs/deep/registered.md")
        primary = self.root / "docs/primary.md"
        primary.write_text("primary", encoding="utf-8")
        self.assertEqual(self.inventory(), sorted([self.root / "README.md", primary]))

    def test_primary_directory_symlink_is_not_hidden_by_its_worktree_target(self):
        nested = self.worktree("registered")
        alias = self.root / "primary-alias.md"
        alias.symlink_to(nested, target_is_directory=True)
        self.assertEqual(self.inventory(), sorted([self.root / "README.md", alias]))

    def test_normal_hidden_and_unregistered_git_markers_remain_scanned(self):
        names = ("docs/normal", ".hidden", "fake-file", "fake-directory", "docs/.git")
        expected = [self.root / "README.md"]
        for name in names:
            directory = self.root / name
            directory.mkdir(parents=True)
            page = directory / "page.md"
            page.write_text("[broken](missing.md)", encoding="utf-8")
            expected.append(page)
        (self.root / "fake-file/.git").write_text("gitdir: nonexistent\n", encoding="utf-8")
        (self.root / "fake-directory/.git").mkdir()
        self.assertEqual(self.inventory(), sorted(expected))

    def test_independent_nested_repository_remains_scanned(self):
        independent = self.root / ".independent checkout"
        self.init_repository(independent)
        self.assertEqual(self.inventory(), sorted([
            self.root / "README.md", independent / "README.md",
        ]))

    def test_stale_registration_with_absent_or_malformed_marker_remains_scanned(self):
        nested = self.worktree("stale")
        marker = nested / ".git"
        original = marker.read_bytes()
        for value in (None, b"not a gitdir\n", b"gitdir: nonexistent\n"):
            with self.subTest(marker=value):
                if value is None:
                    marker.unlink()
                else:
                    marker.write_bytes(value)
                self.assertIn(nested / "README.md", self.inventory())
                marker.write_bytes(original)

    def test_registered_path_pointing_at_foreign_common_directory_remains_scanned(self):
        nested = self.worktree("registered")
        foreign = self.base / "foreign repository"
        self.init_repository(foreign)
        foreign_link = self.worktree("foreign linked checkout", repository=foreign)
        (nested / ".git").write_bytes((foreign_link / ".git").read_bytes())
        files = self.inventory()
        self.assertIn(nested / "README.md", files)
        self.assertIn(foreign_link / "README.md", files)

    def test_marker_for_another_registered_checkout_does_not_hide_documents(self):
        first = self.worktree("first")
        second = self.worktree("second")
        (first / ".git").write_bytes((second / ".git").read_bytes())
        files = self.inventory()
        self.assertIn(first / "README.md", files)
        self.assertNotIn(second / "README.md", files)

    def test_ambient_git_overrides_cannot_change_registration_authority(self):
        registered = self.worktree("registered")
        foreign = self.base / "foreign repository"
        self.init_repository(foreign)
        unregistered = self.worktree("foreign linked checkout", repository=foreign)
        with mock.patch.dict(os.environ, {
            "GIT_DIR": str(foreign / ".git"),
            "GIT_COMMON_DIR": str(foreign / ".git"),
            "GIT_WORK_TREE": str(foreign),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.bare",
            "GIT_CONFIG_VALUE_0": "true",
        }):
            files = self.inventory()
        self.assertNotIn(registered / "README.md", files)
        self.assertIn(unregistered / "README.md", files)

    @unittest.skipIf(os.name == "nt", "Windows paths cannot contain a newline")
    def test_nul_registration_parsing_preserves_spaces_and_newlines(self):
        self.worktree(".linked checkout\nwith newline")
        self.assertEqual(self.inventory(), [self.root / "README.md"])

    def test_git_unavailable_or_timed_out_keeps_all_documents(self):
        nested = self.worktree("registered")
        for error in (FileNotFoundError("git unavailable"),
                      subprocess.TimeoutExpired("git", 10)):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(subprocess, "run", side_effect=error):
                self.assertIn(nested / "README.md", self.inventory())

    def test_full_validator_still_reports_primary_missing_links_and_required_metadata(self):
        nested = self.worktree("registered")
        (self.root / "README.md").write_text(
            "[broken](missing.md) [contribution](CONTRIBUTING.md)\n", encoding="utf-8")
        errors = io.StringIO()
        with mock.patch.object(check_docs, "ROOT", self.root), \
                mock.patch.object(check_docs, "MASTER_TRACE_LEDGER", self.root / "absent-ledger"), \
                mock.patch.object(check_docs, "MASTER_TRACE_SCHEMA", self.root / "absent-schema"), \
                contextlib.redirect_stderr(errors):
            result = check_docs.main()
        self.assertEqual(result, 1)
        self.assertIn("README.md: missing local link target missing.md", errors.getvalue())
        self.assertIn("README.md: missing local link target CONTRIBUTING.md", errors.getvalue())
        self.assertIn("missing required security policy document", errors.getvalue())
        self.assertIn("master requirement traceability:", errors.getvalue())
        self.assertNotIn(f"{nested.name}/README.md:", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
