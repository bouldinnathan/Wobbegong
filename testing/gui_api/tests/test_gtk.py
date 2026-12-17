"""Socket-free actual adapter tests with bounded widget doubles."""

from __future__ import annotations

import unittest
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading

from testing.gui_api.protocol import validate_snapshot

from testing.gui_api.gtk import GtkAdapter, MAX_BUTTONS, MAX_WIDGETS


class Widget:
    def __init__(self, *, label="", visible=True, sensitive=True):
        self.label, self.visible, self.sensitive = label, visible, sensitive
        self.parent = None
        self.children = []
        self.clicked = 0

    def add(self, child):
        child.parent = self
        self.children.append(child)

    def get_first_child(self):
        return self.children[0] if self.children else None

    def get_next_sibling(self):
        if self.parent is None:
            return None
        i = self.parent.children.index(self) + 1
        return self.parent.children[i] if i < len(self.parent.children) else None

    def get_parent(self): return self.parent
    def get_visible(self): return self.visible
    def get_sensitive(self): return self.sensitive
    def get_label(self): return self.label
    def emit(self, signal):
        assert signal == "clicked"
        self.clicked += 1


class Button(Widget): pass


class App:
    def __init__(self, windows): self.windows = windows
    def get_windows(self): return self.windows


class Gio:
    Application = type("Application", (), {"get_default": staticmethod(lambda: CURRENT)})


class Gtk:
    Button = Button
    Widget = type("Widget", (), {"get_default_direction": staticmethod(lambda: 0)})


CURRENT = None


class GtkAdapterTests(unittest.TestCase):
    def setUp(self):
        global CURRENT
        self.window = Widget()
        self.window._busy = False
        self.window._controller = type("C", (), {"state": type("S", (), {
            "profile": type("P", (), {"locked": False})(),
            "status": object(), "rooms": (1, 2), "timeline": (1,), "search_results": (),
        })()})()
        CURRENT = App([self.window])
        self.adapter = GtkAdapter(Gtk, Gio)

    def test_inspect_exposes_only_visible_effective_buttons(self):
        shown = Button(label="Select general")
        hidden = Button(label="Hidden")
        hidden.visible = False
        disabled_parent = Widget(sensitive=False)
        disabled = Button(label="Disabled")
        disabled_parent.add(disabled)
        self.window.add(shown); self.window.add(hidden); self.window.add(disabled_parent)
        result = self.adapter.handle({"op": "inspect"})
        self.assertEqual([x["label"] for x in result["controls"]], ["Select general", "Hidden", "Disabled"])
        self.assertEqual([x["enabled"] for x in result["controls"]], [True, False, False])
        self.assertEqual(result["view"], {"busy": False, "locked": False, "room_count": 2, "timeline_count": 1, "search_count": 0})

    def test_click_requires_fresh_handle_and_emits_only_button_signal(self):
        button = Button(label="Create")
        self.window.add(button)
        first = self.adapter.handle({"op": "inspect"})
        self.adapter.handle({"op": "click", "target": first["controls"][0]["id"]})
        self.assertEqual(button.clicked, 1)
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "click", "target": first["controls"][0]["id"]})
        self.assertEqual(raised.exception.code, "StaleTarget")

    def test_unsupported_inputs_and_limits(self):
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "set_text"})
        self.assertEqual(raised.exception.code, "Unsupported")
        self.window.add(Button(label="x"))
        self.adapter._inspect()
        for _ in range(MAX_BUTTONS):
            self.window.add(Button(label="x"))
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "inspect"})
        self.assertEqual(raised.exception.code, "Limit")

    def test_detached_or_hidden_window_button_cannot_execute(self):
        button = Button(label="Create")
        self.window.add(button)
        target = self.adapter.handle({"op": "inspect"})["controls"][0]["id"]
        button.parent = None
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "click", "target": target})
        self.assertEqual(raised.exception.code, "StaleTarget")
        self.assertEqual(button.clicked, 0)
        button.parent = self.window
        self.window.visible = False
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "click", "target": target})
        self.assertEqual(raised.exception.code, "Disabled")
        self.assertEqual(button.clicked, 0)

    def test_busy_disables_action_and_close_prevents_reuse(self):
        button = Button(label="Create")
        self.window.add(button)
        target = self.adapter.handle({"op": "inspect"})["controls"][0]["id"]
        self.window._busy = True
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "click", "target": target})
        self.assertEqual(raised.exception.code, "Disabled")
        self.assertEqual(button.clicked, 0)
        self.adapter._closed = True
        with self.assertRaises(Exception) as raised:
            self.adapter.handle({"op": "inspect"})
        self.assertEqual(raised.exception.code, "Unavailable")


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_GUI_GTK_TEST") == "1", "explicit own-window GTK opt-in required")
class GtkWindowTests(unittest.TestCase):
    def test_real_window_uses_normal_buttons_and_cleans_up_on_close(self):
        root = Path(__file__).resolve().parents[3]
        child = subprocess.Popen([
            sys.executable, str(root / "testing/gui_api/run.py"),
            "--allow-synthetic-ui", "--backend", "gtk", "--core-host",
            str(root / "target/debug/wobbegong-client-core-host"),
        ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        replies = queue.Queue(maxsize=1)
        def reader():
            while True:
                line = child.stdout.readline(65537)
                try:
                    replies.put(line, timeout=5)
                except queue.Full:
                    return
                if not line:
                    return
        worker = threading.Thread(target=reader, daemon=True)
        worker.start()
        request_id = 0
        def request(op, target=None):
            nonlocal request_id
            request_id += 1
            value = {"v": 1, "id": request_id, "op": op}
            if target:
                value["target"] = target
            child.stdin.write(json.dumps(value).encode() + b"\n")
            child.stdin.flush()
            line = replies.get(timeout=8)
            self.assertTrue(line, "GTK window did not become available")
            response = json.loads(line)
            self.assertEqual(response["id"], request_id)
            self.assertTrue(response["ok"], response.get("error"))
            return response["result"]
        try:
            features = request("capabilities")
            self.assertEqual(features["backend"], "gtk")
            self.assertFalse(features["production_available"])
            self.assertEqual(features["operations"]["click"], ["button"])
            view = validate_snapshot(request("inspect"))
            self.assertTrue(view["view"]["locked"])
            for label in ("create", "approval", "unlock", "lock and"):
                controls = [c for c in view["controls"] if label in c["label"].lower() and c["enabled"]]
                self.assertEqual(len(controls), 1, (label, [(c["label"], c["enabled"]) for c in view["controls"]]))
                view = validate_snapshot(request("click", controls[0]["id"]))
                self.assertEqual(view["view"]["locked"], label != "unlock")
            self.assertEqual(view["view"]["room_count"], 0)
            self.assertEqual(request("close"), {"closed": True})
            child.wait(timeout=5)
            self.assertEqual(child.returncode, 0)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=3)
            child.stdout.close()
            worker.join(timeout=0.2)


if __name__ == "__main__":
    unittest.main()
