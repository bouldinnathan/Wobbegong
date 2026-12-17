import tempfile
from pathlib import Path
import unittest

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage_gtk_candidate_desktop import APP_ID, stage


class StagingTests(unittest.TestCase):
    def test_new_root_contains_only_fixed_registration_and_literal_executable(self):
        with tempfile.TemporaryDirectory(prefix="wbg-desktop-") as directory:
            base = Path(directory)
            binary = base / "candidate"
            binary.write_bytes(b"fixture-not-executed")
            binary.chmod(0o700)
            root = base / "data"
            result = stage(root, binary)
            self.assertEqual(len(result["files"]), 3)
            desktop = (root / f"applications/{APP_ID}.desktop").read_text()
            self.assertIn(f"Exec={binary} -- %u\n", desktop)
            self.assertIn("DBusActivatable=false\n", desktop)
            self.assertIn("x-scheme-handler/wobbegong-spike;", desktop)
            with self.assertRaises(ValueError):
                stage(root, binary)
            self.assertEqual(desktop, (root / f"applications/{APP_ID}.desktop").read_text())

    def test_unsafe_exec_path_or_nonexecutable_never_creates_root(self):
        with tempfile.TemporaryDirectory(prefix="wbg-desktop-") as directory:
            base = Path(directory)
            for name, executable in [("candidate%u", True), ("candidate name", True), ("candidate", False)]:
                binary = base / name
                binary.write_bytes(b"fixture-not-executed")
                binary.chmod(0o700 if executable else 0o600)
                with self.assertRaises(ValueError):
                    stage(base / "data", binary)
                self.assertFalse((base / "data").exists())


if __name__ == "__main__":
    unittest.main()
