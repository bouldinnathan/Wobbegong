"""Policy checks for the small human progress board."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import tempfile
import unittest

import task


ROOT = Path(__file__).resolve().parents[1]


class ProgressBoardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "docs").mkdir()
        (self.root / task.REGISTRY).write_bytes((ROOT / task.REGISTRY).read_bytes())

    def run_cli(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            result = task.main(["--root", str(self.root), *args])
        return result, output.getvalue(), errors.getvalue()

    def test_board_shows_three_transitions_without_evidence(self):
        result, output, _ = self.run_cli()
        self.assertEqual(result, 0)
        self.assertIn("ALPHA", output)
        self.assertIn("BETA", output)
        self.assertIn("PRODUCTION", output)
        self.assertIn("starting baseline: 10", output)
        self.assertNotIn("evidence", (self.root / task.REGISTRY).read_text())

    def test_task_update_does_not_complete_a_milestone(self):
        result, _, _ = self.run_cli("set", "A-02", "in_progress", "--note", "DM restart fix underway")
        self.assertEqual(result, 0)
        result, _, error = self.run_cli("set", "ALPHA", "done", "--note", "Candidate ready")
        self.assertEqual(result, 1)
        self.assertIn("owner", error)
        board = task.load(self.root)
        self.assertEqual(board["tasks"][1]["status"], "in_progress")
        self.assertEqual(board["milestones"][0]["status"], "in_progress")

    def test_growth_above_ten_percent_needs_an_extra_reason(self):
        # Exercise the original ten-task threshold independently of later
        # justified tasks on the live progress board.
        path = self.root / task.REGISTRY
        board = json.loads(path.read_text())
        board["tasks"] = board["tasks"][:board["baseline_task_count"]]
        path.write_text(json.dumps(board))
        base = ("--milestone", "ALPHA", "--title", "Specific blocker",
                "--why", "A user flow fails", "--cost", "Two local hours")
        result, _, _ = self.run_cli("add", "A-07", *base)
        self.assertEqual(result, 0)
        result, _, error = self.run_cli("add", "A-08", *base)
        self.assertEqual(result, 1)
        self.assertIn("above 10%", error)
        result, _, _ = self.run_cli("add", "A-08", *base,
                                    "--growth-justification", "Separate release blocker")
        self.assertEqual(result, 0)
        self.assertEqual(len(task.load(self.root)["tasks"]), 12)

    def test_duplicate_json_key_is_rejected(self):
        path = self.root / task.REGISTRY
        data = json.loads(path.read_text())
        raw = json.dumps(data).replace('"schema": ', '"schema": "bad", "schema": ', 1)
        path.write_text(raw)
        result, _, error = self.run_cli("validate")
        self.assertEqual(result, 1)
        self.assertIn("duplicate JSON key", error)

    def test_evidence_ledger_cannot_reenter_the_board(self):
        path = self.root / task.REGISTRY
        data = json.loads(path.read_text())
        data["evidence"] = []
        path.write_text(json.dumps(data))
        result, _, error = self.run_cli("validate")
        self.assertEqual(result, 1)
        self.assertIn("unexpected fields", error)


if __name__ == "__main__":
    unittest.main()
