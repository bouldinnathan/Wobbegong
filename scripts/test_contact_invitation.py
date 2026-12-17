"""Bounded presentation container only, never invitation authentication evidence."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


sys.path.insert(0, str(Path(__file__).resolve().parent))
import contact_invitation as invitation


class InvitationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="wbg-invitation-test-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.invite = self.root / "invite"
        self.history = self.root / "history"
        self.output = self.root / "contact.wbg-invite"
        self.invite.write_bytes(b"invite")
        self.history.write_bytes(b"history")

    def pack(self):
        invitation.package(self.invite, self.history, self.output)

    def test_exact_vector_private_permissions_and_no_temporary_leaks(self):
        self.pack()
        self.assertEqual(self.output.read_bytes(),
            b"WBG-INVITE\x00\x01\x00\x00\x00\x06\x00\x00\x00\x07invitehistory")
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.assertEqual(list(self.root.glob(".wbg-invitation-*")), [])

    def test_lengths_and_regular_nonsymlink_inputs(self):
        for path, maximum in [(self.invite, invitation.MAX_INVITE),
                              (self.history, invitation.MAX_HISTORY)]:
            for size in [0, maximum + 1]:
                path.write_bytes(b"x" * size)
                with self.assertRaises(ValueError):
                    self.pack()
                self.assertFalse(self.output.exists())
            path.write_bytes(b"x")
            path.unlink()
            path.symlink_to(self.root / "other")
            with self.assertRaises(OSError):
                self.pack()
            path.unlink()
            os.mkfifo(path)
            with self.assertRaises(ValueError):
                self.pack()
            path.unlink()
            path.write_bytes(b"x")

    def test_existing_file_or_symlink_is_not_replaced(self):
        self.output.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            self.pack()
        self.assertEqual(self.output.read_bytes(), b"keep")
        self.output.unlink()
        self.output.symlink_to(self.invite)
        with self.assertRaises(FileExistsError):
            self.pack()
        self.assertEqual(self.invite.read_bytes(), b"invite")
        self.assertEqual(list(self.root.glob(".wbg-invitation-*")), [])

    def test_failed_publish_cleans_owned_temporary(self):
        with mock.patch.object(invitation.os, "link", side_effect=OSError("synthetic")):
            with self.assertRaises(OSError):
                self.pack()
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".wbg-invitation-*")), [])

    def test_maximum_inputs_preserve_exact_bytes(self):
        invite = bytes(range(256)) * 2
        history = b"h" * invitation.MAX_HISTORY
        self.invite.write_bytes(invite)
        self.history.write_bytes(history)
        self.pack()
        self.assertEqual(self.output.stat().st_size, 20 + len(invite) + len(history))
        self.assertEqual(self.output.read_bytes()[20:], invite + history)

    def test_cli_has_no_input_paths_or_content_in_failure_output(self):
        self.invite.write_bytes(b"")
        result = subprocess.run([sys.executable, str(Path(invitation.__file__)),
            "--invite", str(self.invite), "--history", str(self.history),
            "--output", str(self.output)], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(str(self.root).encode(), result.stderr + result.stdout)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
