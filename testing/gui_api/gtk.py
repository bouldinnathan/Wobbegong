"""Source-only GTK GUI driver used by integration tests.

This module exposes only the fixed visible button surface.  It is deliberately
separate from the normal launcher and never dispatches controller methods by
name or evaluates caller supplied code.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
import sys
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

try:
    from .protocol import GuiApiError, serve, validate_api_version, validate_snapshot
except ImportError:
    from protocol import GuiApiError, serve, validate_api_version, validate_snapshot


MAX_WINDOWS = 16
MAX_WIDGETS = 2048
MAX_BUTTONS = 256
MAX_LABEL_BYTES = 96
MAX_WAIT_SECONDS = 5.0


def _children(widget: Any):
    child = widget.get_first_child() if hasattr(widget, "get_first_child") else None
    count = 0
    while child is not None:
        count += 1
        if count > MAX_WIDGETS:
            raise GuiApiError("Limit")
        yield child
        child = child.get_next_sibling()


def _visible_sensitive(widget: Any, window: Any) -> bool:
    current = widget
    for _ in range(MAX_WIDGETS):
        if current is None:
            return False
        if hasattr(current, "get_visible") and not current.get_visible():
            return False
        if hasattr(current, "get_sensitive") and not current.get_sensitive():
            return False
        if current is window:
            return True
        current = current.get_parent() if hasattr(current, "get_parent") else None
    return False


class GtkAdapter:
    """Bridge for the strict ``testing.gui_api.protocol`` command server."""

    backend = "gtk"

    def __init__(self, gtk: Any, gio: Any, *, dispatch: Callable[[Callable[[], Any]], Any] | None = None,
                 api_version=1):
        validate_api_version(api_version, self.backend)
        self._api_version = api_version
        self._gtk = gtk
        self._gio = gio
        self._dispatch = dispatch
        self._generation = 0
        self._handles: dict[str, Any] = {}
        self._closed = False

    def _on_gtk(self, function: Callable[[], Any]) -> Any:
        if self._dispatch is None:
            result = function()
            if result is None:
                result = self._inspect_if_ready()
            if result is None:
                raise GuiApiError("Timeout")
            return result
        return self._dispatch(function)

    def _windows(self):
        app = self._gio.Application.get_default()
        windows = list(app.get_windows()) if app is not None else []
        if len(windows) > MAX_WINDOWS:
            raise GuiApiError("Limit")
        return windows

    def _inspect_if_ready(self):
        windows = self._windows()
        if not windows or any(getattr(w, "_busy", False) for w in windows):
            return None
        if any(getattr(w, "_closed", False) for w in windows):
            raise GuiApiError("Unavailable")
        if any(getattr(getattr(w, "_controller", None), "state", None) is None
               or getattr(w._controller.state, "status", None) is None for w in windows):
            raise GuiApiError("Unavailable")
        return self._inspect()

    def _inspect(self) -> dict[str, Any]:
        windows = self._windows()
        if not windows:
            raise GuiApiError("Unavailable")
        if self._api_version == 2 and len(windows) != 1:
            raise GuiApiError("DriverFailure")
        if self._generation >= 2**31 - 1:
            raise GuiApiError("Limit")
        self._generation += 1
        generation = self._generation
        self._handles = {}
        controls: list[dict[str, Any]] = []
        widgets_seen = 0
        for window in windows:
            stack = list(reversed(tuple(_children(window))))
            while stack:
                widget = stack.pop()
                widgets_seen += 1
                if widgets_seen > MAX_WIDGETS:
                    raise GuiApiError("Limit")
                if len(stack) >= MAX_WIDGETS:
                    raise GuiApiError("Limit")
                stack.extend(reversed(tuple(_children(widget))))
                if not isinstance(widget, self._gtk.Button):
                    continue
                if len(controls) >= MAX_BUTTONS:
                    raise GuiApiError("Limit")
                label = str(widget.get_label() or "")
                encoded = label.encode("utf-8")
                if len(encoded) > MAX_LABEL_BYTES:
                    label = encoded[:MAX_LABEL_BYTES].decode("utf-8", "ignore")
                handle = f"control-{generation}-{len(controls)}"
                self._handles[handle] = (window, widget)
                controls.append({
                    "id": handle,
                    "kind": "button",
                    "label": label,
                    "enabled": bool(_visible_sensitive(widget, window)),
                })
        state = getattr(windows[0], "_controller", None).state if windows and hasattr(windows[0], "_controller") else None
        profile = getattr(state, "profile", None)
        result = {
            "backend": "gtk", "mode": "synthetic", "generation": generation,
            "controls": controls,
            "view": {
                "busy": bool(getattr(windows[0], "_busy", False)) if windows else False,
                "locked": bool(profile.locked) if profile else True,
                "room_count": len(getattr(state, "rooms", ())) if state else 0,
                "timeline_count": len(getattr(state, "timeline", ())) if state else 0,
                "search_count": len(getattr(state, "search_results", ())) if state else 0,
            },
        }
        if self._api_version == 2:
            result["view"]["attachment"] = self._attachment_observation(state)
            validate_snapshot(result, api_version=2)
        return result

    @staticmethod
    def _attachment_observation(state):
        if state is None or not hasattr(state, "attachment"):
            raise GuiApiError("DriverFailure")
        attachment = state.attachment
        if attachment is None:
            return {"status": "absent"}
        if getattr(state, "selected_room", None) is None:
            raise GuiApiError("DriverFailure")
        try:
            status = attachment.state.status.value
            result = {"status": status}
            if status == "in-progress":
                result["progress_basis_points"] = attachment.state.progress_basis_points
            elif status == "failed":
                result["failure_code"] = attachment.state.failure_code.value
                result["retryable"] = attachment.state.retryable
        except (AttributeError, TypeError) as error:
            raise GuiApiError("DriverFailure") from error
        return result

    def _close(self) -> dict[str, Any]:
        self._closed = True
        app = self._gio.Application.get_default()
        if app is not None:
            app.quit()
        return {"closed": True}

    def _handle_on_gtk(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if self._closed:
            raise GuiApiError("Unavailable")
        op = request["op"]
        if op == "inspect":
            return self._inspect_if_ready()
        if op in ("set_text", "choose"):
            raise GuiApiError("Unsupported")
        if op == "close":
            return self._close()
        if op != "click":
            raise GuiApiError("Unsupported")
        target = request.get("target")
        if not isinstance(target, str) or target not in self._handles:
            raise GuiApiError("StaleTarget")
        window, button = self._handles[target]
        if window not in self._windows() or button.get_parent() is None:
            raise GuiApiError("StaleTarget")
        if getattr(window, "_busy", False) or getattr(window, "_closed", False):
            raise GuiApiError("Disabled")
        if not _visible_sensitive(button, window):
            raise GuiApiError("Disabled")
        self._handles = {}
        button.emit("clicked")
        # The bridge waits for the normal async owner/render completion.
        return None

    def handle(self, request: Mapping[str, Any]) -> dict[str, Any]:
        return self._on_gtk(lambda: self._handle_on_gtk(request))

    def close(self) -> None:
        if not self._closed:
            self._on_gtk(self._close)


def run(core_host: str, input_stream: Any, output_stream: Any, *,
        _application_runner: Callable[[str], int] | None = None, api_version=1) -> int:
    """Run normal GTK with a test-only inherited-stdio command bridge."""
    validate_api_version(api_version, "gtk")
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "clients" / "linux-gtk4-spike"))
    from wobbegong_linux_spike import application
    Gtk, _Gdk, Gio, GLib, _version, _gtk_version = application._import_gtk()
    stopping = threading.Event()
    protocol_status = [2]

    def dispatch(function: Callable[[], Any]) -> Any:
        result: list[Any] = []
        failure: list[BaseException] = []
        done = threading.Event()
        cancelled = threading.Event()
        deadline = time.monotonic() + MAX_WAIT_SECONDS
        invoked = False

        def invoke() -> bool:
            nonlocal invoked
            if cancelled.is_set() or stopping.is_set():
                return GLib.SOURCE_REMOVE
            try:
                if time.monotonic() >= deadline:
                    raise GuiApiError("Timeout")
                value = adapter._inspect_if_ready() if invoked else function()
                invoked = True
                if value is None:
                    return GLib.SOURCE_CONTINUE
                if time.monotonic() >= deadline:
                    raise GuiApiError("Timeout")
                result.append(value)
            except BaseException as error:  # returned through protocol layer
                failure.append(error)
            done.set()
            return GLib.SOURCE_REMOVE

        GLib.timeout_add(10, invoke)
        if not done.wait(MAX_WAIT_SECONDS + 0.1):
            cancelled.set()  # A delayed callback cannot act after a timeout reply.
            raise GuiApiError("Timeout")
        if failure:
            raise failure[0]
        return result[0]

    adapter = GtkAdapter(Gtk, Gio, dispatch=dispatch, api_version=api_version)

    def protocol_thread() -> None:
        try:
            protocol_status[0] = serve(adapter, input_stream, output_stream, api_version=api_version)
        finally:
            def quit_owned():
                app = Gio.Application.get_default()
                if app is not None:
                    app.quit()
                return GLib.SOURCE_REMOVE
            GLib.idle_add(quit_owned)

    thread = threading.Thread(target=protocol_thread, name="wobbegong-gui-driver", daemon=True)
    thread.start()
    try:
        # The captured pipe output remains explicit; normal launcher messages
        # cannot become protocol output or accumulate in an unbounded buffer.
        with open(os.devnull, "w") as discarded, contextlib.redirect_stdout(discarded):
            status = int((_application_runner or application.run_gui)(core_host))
        # Read the protocol result after its close response has had a chance to
        # finish; computing it before joining races app.quit against the reader.
        thread.join(0.5)
        return status if status else protocol_status[0]
    finally:
        stopping.set()
        adapter._closed = True
        thread.join(0.2)
