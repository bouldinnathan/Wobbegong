"""Opt-in actual QML signal-driving through a separately built Qt executable."""

import os
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock

from testing.gui_api.protocol import GuiApiError, validate_snapshot
from testing.gui_api.qt import QtAdapter

ROOT = Path(__file__).resolve().parents[3]


class QtBoundaryTests(unittest.TestCase):
    def test_web_only_operations_never_reach_native_driver(self):
        adapter = QtAdapter.__new__(QtAdapter)
        adapter._exchange = Mock(side_effect=AssertionError("must not dispatch"))
        for operation in ("action", "click_prompt", "set_text", "unknown"):
            with self.subTest(operation=operation), self.assertRaises(GuiApiError) as error:
                adapter.handle({"op": operation, "value": "command_palette"})
            self.assertEqual(error.exception.code, "Unsupported")
        adapter._exchange.assert_not_called()


@unittest.skipUnless(os.environ.get("WOBBEGONG_GUI_QT_DRIVER"), "explicit separately built Qt driver required")
class QtGuiTests(unittest.TestCase):
    def setUp(self):
        self.adapter = QtAdapter(Path(os.environ["WOBBEGONG_GUI_QT_DRIVER"]), ROOT / "target/debug/wobbegong-client-core-host")
        self.addCleanup(self.adapter.close)
        self.view = self.adapter.handle({"op": "inspect"})

    def click(self, label):
        controls = [x for x in self.view["controls"] if label.casefold() in x["label"].casefold() and x["enabled"]]
        self.assertEqual(len(controls), 1, [x["label"] for x in controls])
        self.view = validate_snapshot(self.adapter.handle({"op": "click", "target": controls[0]["id"]}))
        deadline = time.monotonic() + 5
        while self.view["view"]["busy"]:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
            self.view = self.adapter.handle({"op": "inspect"})

    def test_actual_qml_lifecycle_preserves_lock_and_stale_rejection(self):
        self.assertTrue(self.view["view"]["locked"])
        old = self.view["controls"][0]["id"]
        self.view = self.adapter.handle({"op": "inspect"})
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "click", "target": old})
        self.assertEqual(error.exception.code, "StaleTarget")
        self.view = self.adapter.handle({"op": "inspect"})
        self.click("create")
        self.assertTrue(self.view["view"]["locked"])
        self.click("approve")
        self.click("unlock")
        self.assertFalse(self.view["view"]["locked"])
        self.assertGreater(self.view["view"]["room_count"], 0)
        rooms = [x for x in self.view["controls"] if x["label"].startswith("Select ")]
        self.assertEqual(len(rooms), 3)
        self.assertEqual(len({x["label"] for x in rooms}), 3)
        selector = next(x for x in self.view["controls"] if x["kind"] == "select")
        self.assertEqual(selector["label"], "Synthetic search term")
        self.view = self.adapter.handle({"op": "choose", "target": selector["id"], "value": "attachment"})
        self.click("lock and")
        self.assertTrue(self.view["view"]["locked"])
        self.assertEqual(self.view["view"]["room_count"], 0)

    def test_disabled_control_cannot_bypass_core_and_text_is_unsupported(self):
        disabled = next(x for x in self.view["controls"] if not x["enabled"])
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "click", "target": disabled["id"]})
        self.assertEqual(error.exception.code, "Disabled")
        with self.assertRaises(GuiApiError) as error:
            self.adapter.handle({"op": "set_text", "target": disabled["id"], "value": "not a core call"})
        self.assertEqual(error.exception.code, "Unsupported")
        self.assertTrue(self.adapter.handle({"op": "inspect"})["view"]["locked"])

    def test_public_stdio_launcher_round_trip_and_close(self):
        self.adapter.close()
        result = subprocess.run([
            sys.executable, str(ROOT / "testing/gui_api/run.py"),
            "--allow-synthetic-ui", "--backend", "qt",
            "--qt-driver", os.environ["WOBBEGONG_GUI_QT_DRIVER"],
            "--core-host", str(ROOT / "target/debug/wobbegong-client-core-host"),
        ], input=(b'{"v":1,"id":1,"op":"capabilities"}\n'
                  b'{"v":1,"id":2,"op":"inspect"}\n'
                  b'{"v":1,"id":3,"op":"close"}\n'),
            capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        responses = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([x["id"] for x in responses], [1, 2, 3])
        features = responses[0]["result"]
        self.assertEqual(features["backend"], "qt")
        self.assertFalse(features["production_available"])
        self.assertEqual(features["operations"]["choose"], ["select"])
        validate_snapshot(responses[1]["result"])
        self.assertEqual(responses[2]["result"], {"closed": True})


if __name__ == "__main__":
    unittest.main()
