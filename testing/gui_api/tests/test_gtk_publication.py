"""Opt-in GTK publication/late-callback regression over the real own window."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]


_CHILD = r'''
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "clients" / "linux-gtk4-spike"))
from wobbegong_linux_spike import application

Gtk, _Gdk, Gio, GLib, _pygobject, _version = application._import_gtk()
state = {"window": None, "phase": 0, "held": None, "passed": False,
         "started": GLib.get_monotonic_time()}
app = None


def children(widget):
    child = widget.get_first_child()
    count = 0
    while child is not None:
        count += 1
        if count > 2048:
            raise RuntimeError("widget limit")
        yield child
        child = child.get_next_sibling()


def widgets(window):
    stack = list(children(window))
    seen = 0
    while stack:
        seen += 1
        if seen + len(stack) > 2048:
            raise RuntimeError("widget limit")
        widget = stack.pop()
        stack.extend(children(widget))
        yield widget


def labels(window):
    result = []
    for widget in widgets(window):
        if isinstance(widget, Gtk.Label):
            result.append(widget.get_text() or "")
    return result


def button(window, text):
    for widget in widgets(window):
        if (isinstance(widget, Gtk.Button) and widget.get_label() == text
                and widget.get_sensitive() and widget.get_visible()):
            return widget
    return None


def click(window, text):
    value = button(window, text)
    if value is None:
        return False
    value.emit("clicked")
    return True


def fail():
    if app is not None:
        app.quit()
    return GLib.SOURCE_REMOVE


def drive():
    global app
    try:
        if GLib.get_monotonic_time() - state["started"] > 15 * 1000000:
            return fail()
        application_instance = Gio.Application.get_default()
        app = application_instance
        windows = list(application_instance.get_windows()) if application_instance else []
        if not windows:
            return GLib.SOURCE_CONTINUE
        window = state["window"] = windows[0]
        controller = window._controller
        if window._busy:
            if state["held"] is not None:
                ticket, error_code, original = state["held"]
                # The worker has finished, but publication is deliberately held.
                if state["phase"] == 5:
                    if controller.state.attachment is not None:
                        raise RuntimeError("staged attachment was published early")
                    if any("attachment metadata" in text.lower() or "progress" in text.lower()
                           for text in labels(window)):
                        raise RuntimeError("staged labels were rendered early")
                    state["held"] = None
                    window._finish_action = original
                    original(ticket, error_code)
                    if controller.state.attachment is None:
                        raise RuntimeError("attachment was not published")
                    if not any("Synthetic attachment state: queued" in text
                               for text in labels(window)):
                        raise RuntimeError("published attachment label missing")
                    state["phase"] = 6
                    return GLib.SOURCE_CONTINUE
                if state["phase"] == 7:
                    controller.redact_for_lock_attempt()
                    window._render()
                    if controller.state.attachment is not None or not controller.state.profile.locked:
                        raise RuntimeError("local invalidation failed")
                    state["held"] = None
                    window._finish_action = original
                    original(ticket, error_code)
                    if controller.state.attachment is not None:
                        raise RuntimeError("late attachment restored")
                    if any("synthetic attachment" in text.lower() or "selected room:" in text.lower()
                           for text in labels(window)):
                        raise RuntimeError("late content restored")
                    state["passed"] = True
                    app.quit()
                    return GLib.SOURCE_REMOVE
            return GLib.SOURCE_CONTINUE
        if state["phase"] == 0 and controller.state.status is not None:
            if click(window, "Create synthetic profile"):
                state["phase"] = 1
        elif state["phase"] == 1 and controller.state.profile is not None:
            if click(window, "Simulate second-device approval"):
                state["phase"] = 2
        elif state["phase"] == 2 and controller.state.profile.approval == "approved":
            if click(window, "Unlock synthetic profile"):
                state["phase"] = 3
        elif state["phase"] == 3 and controller.state.profile is not None and not controller.state.profile.locked:
            if click(window, "Select Synthetic general"):
                state["phase"] = 4
        elif state["phase"] == 4 and controller.state.selected_room is not None:
            original = window._finish_action
            def hold(ticket, error_code):
                state["held"] = (ticket, error_code, original)
                return GLib.SOURCE_REMOVE
            window._finish_action = hold
            if click(window, "Start cancellable image metadata"):
                state["phase"] = 5
            else:
                window._finish_action = original
        elif state["phase"] == 6 and controller.state.attachment is not None:
            original = window._finish_action
            def hold_again(ticket, error_code):
                state["held"] = (ticket, error_code, original)
                return GLib.SOURCE_REMOVE
            window._finish_action = hold_again
            if click(window, "Advance one synthetic step"):
                state["phase"] = 7
            else:
                window._finish_action = original
    except Exception:
        return fail()
    return GLib.SOURCE_CONTINUE


GLib.timeout_add(20, drive)
status = application.run_gui(sys.argv[1])
if not state["passed"] or status != 0:
    print("GTK_PUBLICATION_FAILED_PHASE", state["phase"])
    raise SystemExit(3)
print("GTK_PUBLICATION_PASS")
'''


@unittest.skipUnless(
    os.environ.get("WOBBEGONG_RUN_GUI_GTK_TEST") == "1",
    "explicit own-window GTK opt-in required",
)
class GtkPublicationTests(unittest.TestCase):
    def test_delayed_publication_and_local_invalidation(self) -> None:
        host = (ROOT / "target" / "debug" / "wobbegong-client-core-host").resolve()
        self.assertTrue(host.is_absolute() and host.is_file() and not host.is_symlink())
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _CHILD, str(host)],
            cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=25, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, b"GTK_PUBLICATION_PASS\n")


if __name__ == "__main__":
    unittest.main()
