"""Admission and evidence refusal checks; never launch a service or prompt."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_native_contact_tests as runner


class ContactRunnerTests(unittest.TestCase):
    def test_peer_refuses_symlink_writable_directory_missing_and_relative(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            peer = root / "peer"
            peer.write_bytes(b"own-build-fixture")
            peer.chmod(0o700)
            self.assertTrue(runner._peer(peer))
            link = root / "link"
            link.symlink_to(peer)
            self.assertFalse(runner._peer(link))
            peer.chmod(0o722)
            self.assertFalse(runner._peer(peer))
            for invalid in (root, root / "missing", Path("relative")):
                self.assertFalse(runner._peer(invalid))

    def test_missing_wrong_partial_and_preexisting_markers_are_not_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir(mode=0o700)
            self.assertTrue(runner._evidence(root, fresh=True))
            self.assertFalse(runner._evidence(root, fresh=False))
            for name, data in runner.MARKERS:
                path = root / "tests" / name
                path.write_bytes(data)
                path.chmod(0o600)
            self.assertFalse(runner._evidence(root, fresh=True))
            self.assertTrue(runner._evidence(root, fresh=False))
            path.write_bytes(b"wrong\n")
            self.assertFalse(runner._evidence(root, fresh=False))
            path.unlink()
            self.assertFalse(runner._evidence(root, fresh=False))
            path.symlink_to(root / "absent")
            self.assertFalse(runner._evidence(root, fresh=True))

    def test_prior_three_groups_cannot_stand_in_for_native_recovery(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir(mode=0o700)
            for name in ("success", "interruption", "late"):
                path = root / "tests" / f"composed-contact-{name}.ready"
                path.write_bytes(b"native-contact-journal-ok\n")
                path.chmod(0o600)
            self.assertFalse(runner._evidence(root, fresh=False))
            for name in ("reconcile", "abandon-late", "recovered"):
                path = root / "tests" / f"composed-contact-{name}.ready"
                path.write_bytes(b"native-contact-journal-ok\n")
                path.chmod(0o600)
            self.assertFalse(runner._evidence(root, fresh=False))
            for name in ("preflight", "preflight-fences", "preflight-recovered"):
                path = root / "tests" / f"composed-contact-{name}.ready"
                path.write_bytes(b"native-contact-journal-ok\n")
                path.chmod(0o600)
            self.assertTrue(runner._evidence(root, fresh=False))

    def test_each_preflight_group_is_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tests").mkdir(mode=0o700)
            for name, data in runner.MARKERS:
                path = root / "tests" / name
                path.write_bytes(data)
                path.chmod(0o600)
            for name in ("preflight", "preflight-fences", "preflight-recovered"):
                path = root / "tests" / f"composed-contact-{name}.ready"
                path.unlink()
                self.assertFalse(runner._evidence(root, fresh=False))
                path.write_bytes(b"native-contact-journal-ok\n")
                path.chmod(0o600)
            self.assertTrue(runner._evidence(root, fresh=False))

    def test_private_context_is_required_before_any_process_can_start(self):
        with patch.object(runner, "_peer", return_value=True), \
                patch.object(runner.custody, "_validate_child_paths", return_value=False), \
                patch.object(runner.subprocess, "Popen") as spawn:
            self.assertEqual(runner._child(Path("/invalid"), Path("/peer")), 1)
            spawn.assert_not_called()
        with patch.object(runner, "_peer", return_value=True), \
                patch.object(runner.custody, "_validate_child_paths", return_value=True), \
                patch.dict(os.environ, {}, clear=True), \
                patch.object(runner.subprocess, "Popen") as spawn:
            self.assertEqual(runner._child(Path("/invalid"), Path("/peer")), 1)
            spawn.assert_not_called()


if __name__ == "__main__":
    unittest.main()
