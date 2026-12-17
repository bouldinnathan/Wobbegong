"""Bounded tests for the source-only GTK response-view v4 launcher."""

from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import unittest


ROOT = Path(__file__).resolve().parents[3]
RUNNER = ROOT / "testing" / "gui_api" / "run_gtk_v4.py"


class GtkV4LauncherTests(unittest.TestCase):
    def test_opt_in_is_required_before_gui_startup(self) -> None:
        result = subprocess.run(
            [sys.executable, str(RUNNER), "--core-host", "/unused/host"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=ROOT, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"--allow-synthetic-ui", result.stderr)

    def test_relative_host_is_rejected_before_gui_startup(self) -> None:
        result = subprocess.run(
            [sys.executable, str(RUNNER), "--allow-synthetic-ui", "--core-host", "host"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=ROOT, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(
            result.stderr.rstrip().endswith(
                b"error: --core-host must be an explicit bounded absolute path"
            ),
            result.stderr,
        )


@unittest.skipUnless(
    os.environ.get("WOBBEGONG_RUN_GUI_GTK_V4_TEST") == "1",
    "explicit own-window GTK v4 opt-in required",
)
class GtkV4WindowTests(unittest.TestCase):
    def test_fixed_lifecycle_and_attachment_refresh_over_v4_launcher(self) -> None:
        configured = os.environ.get("WOBBEGONG_RESPONSE_CORE_HOST")
        self.assertIsNotNone(configured)
        host = Path(configured).resolve(strict=True)
        self.assertTrue(host.is_absolute() and host.is_file() and not host.is_symlink())
        child = subprocess.Popen(
            [sys.executable, str(RUNNER), "--allow-synthetic-ui", "--core-host", str(host)],
            cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, bufsize=1,
        )
        replies: queue.Queue[str] = queue.Queue(maxsize=1)
        reader = threading.Thread(
            target=lambda: [replies.put(line, timeout=6) for line in child.stdout],
            daemon=True,
        )
        reader.start()
        request_id = 0

        def request(operation: str, target: str | None = None) -> dict:
            nonlocal request_id
            request_id += 1
            value = {"v": 1, "id": request_id, "op": operation}
            if target is not None:
                value["target"] = target
            child.stdin.write(json.dumps(value, separators=(",", ":")) + "\n")
            child.stdin.flush()
            response = json.loads(replies.get(timeout=6))
            self.assertEqual(response.get("id"), request_id)
            self.assertTrue(response.get("ok"), response)
            return response["result"]

        def click(view: dict, fragment: str) -> dict:
            controls = [
                control for control in view["controls"]
                if fragment.casefold() in control["label"].casefold() and control["enabled"]
            ]
            self.assertEqual(len(controls), 1, fragment)
            return request("click", controls[0]["id"])

        try:
            request("capabilities")
            view = request("inspect")
            view = click(view, "Create synthetic profile")
            view = click(view, "Simulate second-device approval")
            view = click(view, "Unlock synthetic profile")
            view = click(view, "Select Synthetic general")
            view = click(view, "Start cancellable image metadata")
            view = click(view, "Refresh fixed attachment state")
            view = click(view, "Advance one synthetic step")
            view = click(view, "Cancel synthetic attachment")
            view = click(view, "Start retry-path document metadata")
            for _ in range(4):
                view = click(view, "Advance one synthetic step")
            view = click(view, "Retry failed attachment once")
            for _ in range(4):
                view = click(view, "Advance one synthetic step")
            view = click(view, "Lock and remove content")
            self.assertTrue(view["view"]["locked"])
            self.assertEqual(view["view"]["room_count"], 0)
            closed = request("close")
            self.assertEqual(closed, {"closed": True})
            child.wait(timeout=5)
            self.assertEqual(child.returncode, 0)
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            if child.stdin is not None:
                child.stdin.close()
            if child.stdout is not None:
                child.stdout.close()
            reader.join(timeout=0.2)


if __name__ == "__main__":
    unittest.main()
