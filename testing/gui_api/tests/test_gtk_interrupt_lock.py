"""Opt-in normal-window Lock during pending work and pending terminal cleanup."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]

_CHILD = r'''
import threading
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "clients" / "linux-gtk4-spike"))
from wobbegong_linux_spike import application
from wobbegong_linux_spike.core_session_v3 import V3StdioCoreSession, CoreSessionError
from wobbegong_linux_spike.controller_v3 import SpikeControllerV3

mode = sys.argv[2]
assert mode in {"pending-unlock", "populated-refresh", "terminal-closing"}
Gtk, _Gdk, Gio, GLib, _pygobject, _version = application._import_gtk()
entered, work_release = threading.Event(), threading.Event()
close_entered, close_release = threading.Event(), threading.Event()
observed = {"close": 0, "lock_rpc": 0, "passed": False, "phase": "setup",
            "step": 0, "late": False, "ticks": 0, "session": None,
            "ticket": None, "started": time.monotonic(), "armed": False}
app = None

class HeldSession(V3StdioCoreSession):
    def unlock_profile(self):
        result = super().unlock_profile()
        if mode == "pending-unlock":
            entered.set()
            if not work_release.wait(10):
                raise RuntimeError("fixed test barrier expired")
        return result

    def get_attachment(self):
        result = super().get_attachment()
        if observed["armed"]:
            entered.set()
            if mode == "terminal-closing":
                raise CoreSessionError("CoreTimeout", "fixed synthetic timeout")
            if not work_release.wait(10):
                raise RuntimeError("fixed test barrier expired")
        return result

    def lock_profile(self):
        observed["lock_rpc"] += 1
        return super().lock_profile()

    def close(self):
        observed["close"] += 1
        close_entered.set()
        try:
            if not close_release.wait(10):
                raise RuntimeError("fixed close barrier expired")
        finally:
            super().close()

def factory(path):
    session = HeldSession(path)
    observed["session"] = session
    return SpikeControllerV3(session)

def widgets(root):
    stack, count = [root], 0
    while stack:
        widget = stack.pop()
        count += 1
        if count > 2048:
            raise RuntimeError("widget limit")
        yield widget
        child = widget.get_first_child()
        while child is not None:
            if count + len(stack) >= 2048:
                raise RuntimeError("widget limit")
            stack.append(child)
            child = child.get_next_sibling()

def labels(root):
    return [w.get_text() for w in widgets(root) if isinstance(w, Gtk.Label)]

def button(window, text):
    found = [w for w in widgets(window)
             if isinstance(w, Gtk.Button) and w.get_label() == text]
    assert len(found) == 1
    return found[0]

def click(window, text):
    value = button(window, text)
    assert value.get_sensitive() and value.get_visible()
    value.emit("clicked")
    return value

def cleared(window):
    controller = window._controller
    assert controller.session_ended and not window._busy
    state = controller.state
    assert not state.rooms and not state.timeline and not state.search_results
    assert not state.contributions and state.selected_room is None
    assert state.composer_preview is None and state.attachment is None
    assert not state.unlocked and window._action_ticket is None
    assert labels(window._content) == [
        "No content widgets are mounted. Restart the client to reconnect.",
        "Session ended locally",
    ]
    for text in ("Create synthetic profile", "Simulate second-device approval",
                 "Unlock synthetic profile", "Lock and remove content"):
        assert not button(window, text).get_sensitive()
    assert observed["lock_rpc"] == 0

def stop(passed=False):
    observed["passed"] = passed
    work_release.set()
    close_release.set()
    if app is not None:
        app.quit()
    return GLib.SOURCE_REMOVE

setup = ["Create synthetic profile", "Simulate second-device approval",
         "Unlock synthetic profile"]
if mode != "pending-unlock":
    setup += ["Select Synthetic general", "Load first 64 timeline rows",
              "Search for status", "Prepare fixed accessibility preview",
              "Start cancellable image metadata"]

def drive():
    global app
    try:
        if time.monotonic() - observed["started"] > 15:
            return stop()
        app = Gio.Application.get_default()
        windows = list(app.get_windows()) if app is not None else []
        if not windows:
            return GLib.SOURCE_CONTINUE
        assert len(windows) == 1
        window = windows[0]
        controller = window._controller
        if observed["phase"] == "setup":
            if window._busy or controller.state.status is None:
                return GLib.SOURCE_CONTINUE
            if observed["step"] < len(setup):
                label = setup[observed["step"]]
                if mode == "pending-unlock" and label == "Unlock synthetic profile":
                    install_tracker(window)
                click(window, label)
                observed["step"] += 1
                if mode == "pending-unlock" and label == "Unlock synthetic profile":
                    observed["ticket"] = window._action_ticket
                    observed["phase"] = "wait-work"
                return GLib.SOURCE_CONTINUE
            state = controller.state
            assert state.rooms and state.timeline and state.search_results
            assert state.composer_preview is not None and state.attachment is not None
            mounted = labels(window._content)
            for fragment in ("Selected room:", "Row ", "Search result row",
                             "Preview template:", "Synthetic attachment state: queued"):
                assert any(fragment in text for text in mounted)
            install_tracker(window)
            observed["armed"] = True
            click(window, "Refresh fixed attachment state")
            observed["ticket"] = window._action_ticket
            observed["phase"] = "wait-work"
            return GLib.SOURCE_CONTINUE
        if observed["phase"] == "wait-work":
            if not entered.is_set():
                return GLib.SOURCE_CONTINUE
            if mode == "terminal-closing" and not close_entered.is_set():
                return GLib.SOURCE_CONTINUE
            assert window._busy
            if mode == "terminal-closing":
                assert controller.session_ended
                assert any("Selected room:" in text for text in labels(window._content))
            observed["old_lock"] = click(window, "Lock and remove content")
            cleared(window)
            observed["phase"] = "held-cleanup"
            return GLib.SOURCE_CONTINUE
        if observed["phase"] == "held-cleanup":
            cleared(window)
            assert not close_release.is_set() and not work_release.is_set()
            if not close_entered.is_set():
                return GLib.SOURCE_CONTINUE
            assert observed["close"] == 1
            observed["ticks"] += 1
            if observed["ticks"] < 3:
                return GLib.SOURCE_CONTINUE
            # An old detached control signal cannot allocate another closer.
            observed["old_lock"].emit("clicked")
            cleared(window)
            assert observed["close"] == 1
            close_release.set()
            work_release.set()
            observed["phase"] = "late-completion"
            return GLib.SOURCE_CONTINUE
        cleared(window)
        if not observed["late"] or observed["session"]._process.poll() is None:
            return GLib.SOURCE_CONTINUE
        assert observed["close"] == 1 and observed["ticks"] >= 3
        return stop(True)
    except Exception as error:
        observed["failure_line"] = error.__traceback__.tb_lineno
        return stop()

def install_tracker(window):
    original = window._finish_action
    def completed(ticket, error_code):
        value = original(ticket, error_code)
        if ticket is observed["ticket"]:
            observed["late"] = True
        return value
    window._finish_action = completed

GLib.timeout_add(20, drive)
try:
    status = application._run_gui(sys.argv[1], factory)
finally:
    work_release.set()
    close_release.set()
if status != 0 or not observed["passed"] or observed["close"] != 1:
    print("GTK_INTERRUPT_LOCK_FAILED", observed["phase"], observed["step"],
          observed.get("failure_line", 0))
    raise SystemExit(3)
print("GTK_INTERRUPT_LOCK_PASS")
'''


@unittest.skipUnless(os.environ.get("WOBBEGONG_RUN_GUI_GTK_TEST") == "1",
                     "explicit own-window GTK opt-in required")
class GtkInterruptLockTests(unittest.TestCase):
    def check_mode(self, mode: str) -> None:
        host = Path(os.environ.get("WOBBEGONG_CORE_HOST", str(
            ROOT / "target/debug/wobbegong-client-core-host")))
        self.assertTrue(host.is_absolute() and host.is_file() and not host.is_symlink())
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", _CHILD, str(host), mode], cwd=ROOT,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=25, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, b"GTK_INTERRUPT_LOCK_PASS\n")

    def test_pending_unlock_is_interrupted_without_publishing(self) -> None:
        self.check_mode("pending-unlock")

    def test_populated_content_clears_while_worker_and_cleanup_are_held(self) -> None:
        self.check_mode("populated-refresh")

    def test_lock_renders_revocation_even_when_terminal_cleanup_already_started(self) -> None:
        self.check_mode("terminal-closing")


if __name__ == "__main__":
    unittest.main()
