"""Disposable file-demo browser driver; no real store, HTTP server or profile."""

from pathlib import Path
import time

try:
    from .protocol import GuiApiError, MAX_CONTROLS, MAX_INPUT, bounded_text
    from .capabilities import WEB_ACTIONS
except ImportError:
    from protocol import GuiApiError, MAX_CONTROLS, MAX_INPUT, bounded_text
    from capabilities import WEB_ACTIONS

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / "clients" / "wobbegong-local" / "web"
ASSETS = frozenset((WEB / name).as_uri() for name in
                   ("index.html", "app.js", "styles.css", "session.js", "demo-state.js"))
CONTROLS = 'button, input:not([type="hidden"]):not([type="password"]):not([type="file"]), textarea, select, #mobileScrim'
ACTIVE_CONTROL = """e => !e.closest('[inert]') &&
    (!document.querySelector('dialog[open]') || document.querySelector('dialog[open]').contains(e))"""
VIEWPORTS = {"desktop": (1280, 900), "mobile": (390, 844)}
ROOM_PROMPT = "Room name (letters, numbers, hyphens):"


def _label(value):
    return str(value or "").encode("utf-8")[:96].decode("utf-8", "ignore")


class WebAdapter:
    backend = "web"

    def __init__(self, *, headed=False, viewport="desktop"):
        if type(viewport) is not str or viewport not in VIEWPORTS:
            raise GuiApiError("Unsupported")
        self._runtime = self._browser = self._context = self._page = None
        self._generation = 0
        self._handles = {}
        self._closed = False
        self._prompt_answer = None
        try:
            from playwright.sync_api import sync_playwright
            self._runtime = sync_playwright().start()
            self._browser = self._runtime.firefox.launch(headless=not headed, timeout=10000)
            self._context = self._browser.new_context(
                accept_downloads=False, service_workers="block", offline=True,
                viewport=dict(zip(("width", "height"), VIEWPORTS[viewport])),
            )
            self._context.set_default_timeout(3000)
            self._context.route("**/*", self._route)
            self._page = self._context.new_page()
            self._page.on("popup", lambda popup: popup.close())
            self._page.on("dialog", self._on_dialog)
            self._page.goto((WEB / "index.html").as_uri(), wait_until="load", timeout=10000)
            self._page.wait_for_selector("#messageList [data-message-id]", timeout=5000)
        except Exception as error:
            self.close()
            raise GuiApiError("Unavailable") from error

    @staticmethod
    def _route(route):
        if route.request.url in ASSETS:
            route.continue_()
        else:
            route.abort()

    def _on_dialog(self, dialog):
        # One exact synthetic prompt, only during an explicitly targeted click.
        # Unexpected/late/repeated dialogs are cancelled, never auto-approved.
        answer = self._prompt_answer
        if (answer is not None and not answer["used"] and not answer["unexpected"]
                and dialog.type == "prompt" and dialog.message == ROOM_PROMPT):
            value = answer.pop("value")
            answer["used"] = True
            dialog.accept(value)
        else:
            if answer is not None:
                answer["unexpected"] = True
            dialog.dismiss()

    def _click_prompt(self, handle, value):
        if not bounded_text(value, MAX_INPUT):
            raise GuiApiError("Unsupported")
        if not handle.evaluate(
                'e => e.matches("#channelGroups .channel-group-heading > button[title=\\"Create room\\"]")'):
            raise GuiApiError("Unsupported")
        if self._prompt_answer is not None:
            raise GuiApiError("DriverFailure")
        answer = {"value": value, "used": False, "unexpected": False}
        self._prompt_answer = answer
        try:
            handle.click(timeout=3000)
            if not answer["used"] or answer["unexpected"]:
                raise GuiApiError("DriverFailure")
        finally:
            self._prompt_answer = None
            answer.clear()

    def _action(self, value):
        if type(value) is not str or value not in WEB_ACTIONS:
            raise GuiApiError("Unsupported")
        if value == "command_palette_cancel":
            # Only the owned palette may consume this fixed key. Never dismiss
            # a different modal or a navigation overlay on the caller's behalf.
            dialogs = self._page.locator("dialog[open]")
            if dialogs.count() != 1 or not dialogs.evaluate(
                    "e => e.id === 'commandDialog' && !e.closest('[inert]')"):
                raise GuiApiError("Disabled")
            command_input = self._page.locator("#commandDialog[open] #commandInput")
            if not command_input.is_visible() or not command_input.is_enabled():
                raise GuiApiError("Disabled")
            # Normal browser dialog cancellation; no direct .close(), controller
            # call, caller-chosen key/selector, or forced click.
            command_input.press("Escape", timeout=3000)
            return
        if self._page.locator("dialog[open]").count():
            raise GuiApiError("Disabled")
        if not self._page.locator("#conversation").evaluate("e => !e.closest('[inert]')"):
            raise GuiApiError("Disabled")
        if value == "command_palette":
            # Exercise the existing UI key handler, not controller evaluation.
            self._page.keyboard.press("Control+k")
        else:
            surface = self._page.locator("#messageList")
            if not surface.is_visible():
                raise GuiApiError("Disabled")
            # Fixed owned DOM surface, no caller-supplied selector/coordinate/code.
            if value == "history_start":
                surface.evaluate("e => { e.parentElement.scrollTop = 0; }")
            else:
                surface.evaluate("e => { e.parentElement.scrollTop = e.parentElement.scrollHeight; }")

    @staticmethod
    def _click_control(handle):
        if not handle.evaluate("e => e.id === 'mobileScrim'"):
            handle.click(timeout=3000)
            return
        # The scrim's centre is under the open panel. Choose only an actually
        # uncovered top corner of this fixed owned control; retain browser hit
        # testing, with no force-click or caller-provided coordinates.
        position = handle.evaluate("""e => {
            const r = e.getBoundingClientRect();
            for (const x of [r.left + 2, r.right - 2]) {
                const y = r.top + 2;
                if (document.elementFromPoint(x, y) === e)
                    return {x: x - r.left, y: y - r.top};
            }
            return null;
        }""")
        if position is None:
            raise GuiApiError("Disabled")
        handle.click(position=position, timeout=3000)

    def _release_handles(self):
        for handle, _kind in self._handles.values():
            handle.dispose()
        self._handles = {}

    def _inspect(self):
        if self._closed or self._page.url != (WEB / "index.html").as_uri():
            raise GuiApiError("Unavailable")
        self._release_handles()
        self._generation += 1
        controls = []
        candidates = self._page.locator(CONTROLS)
        if candidates.count() > 2048:
            raise GuiApiError("Limit")
        for handle in candidates.element_handles():
            if not handle.is_visible():
                handle.dispose()
                continue
            # Do not make background controls actionable through an open modal.
            if not handle.evaluate(ACTIVE_CONTROL):
                handle.dispose()
                continue
            if len(controls) >= MAX_CONTROLS:
                handle.dispose()
                raise GuiApiError("Limit")
            details = handle.evaluate("""e => ({
                tag:e.id === 'mobileScrim' ? 'button' : e.tagName.toLowerCase(), type:e.type,
                label:e.getAttribute('aria-label') || e.getAttribute('title') ||
                    (e.id === 'mobileScrim' ? 'Close navigation overlay' : '') ||
                    (e.tagName === 'BUTTON' ? e.textContent : e.id) || '',
                options:e.tagName === 'SELECT' ? Array.from(e.options).slice(0,9).map(o=>o.value) : []
            })""")
            kind = "button" if details["tag"] == "button" else "text"
            if details["tag"] == "select":
                kind = "select"
            elif details["type"] in {"checkbox", "radio"}:
                kind = "checkbox"
            target = f"control-{self._generation}-{len(controls)}"
            self._handles[target] = handle, kind
            control = {"id": target, "kind": kind, "label": _label(details["label"]),
                       "enabled": handle.is_enabled()}
            if kind == "select":
                control["options"] = details["options"]
            controls.append(control)
        return {"backend": "web", "mode": "synthetic", "generation": self._generation,
                "controls": controls, "view": {
                    "busy": False, "locked": None,
                    "room_count": self._page.locator("[data-channel-id]").count(),
                    "timeline_count": self._page.locator("#messageList [data-message-id]").count(),
                    "search_count": self._page.locator("#searchResults button").count(),
                }}

    def handle(self, request):
        if self._closed or self._page.url != (WEB / "index.html").as_uri():
            raise GuiApiError("Unavailable")
        deadline = time.monotonic() + 5
        try:
            if request["op"] == "inspect":
                result = self._inspect()
            elif request["op"] == "action":
                self._action(request.get("value"))
                self._page.wait_for_timeout(200)
                result = self._inspect()
            else:
                entry = self._handles.get(request.get("target"))
                if entry is None:
                    raise GuiApiError("StaleTarget")
                handle, kind = entry
                if not handle.evaluate("e => e.isConnected && e.ownerDocument === document"):
                    raise GuiApiError("StaleTarget")
                if not handle.is_visible() or not handle.is_enabled():
                    raise GuiApiError("Disabled")
                if not handle.evaluate(ACTIVE_CONTROL):
                    raise GuiApiError("Disabled")
                # No caller-supplied selector, JavaScript, URL, attribute or method.
                if request["op"] == "click" and kind in {"button", "checkbox"}:
                    self._click_control(handle)
                elif request["op"] == "click_prompt" and kind == "button":
                    self._click_prompt(handle, request.get("value"))
                elif request["op"] == "set_text" and kind == "text":
                    handle.fill(request["value"], timeout=3000)
                elif request["op"] == "choose" and kind == "select":
                    options = handle.evaluate("e => Array.from(e.options).slice(0,9).map(o=>o.value)")
                    if request["value"] not in options:
                        raise GuiApiError("Unsupported")
                    handle.select_option(value=request["value"], timeout=3000)
                else:
                    raise GuiApiError("Unsupported")
                # The file fixture has no network; allow its 140ms search debounce
                # and normal promise/render callbacks to finish. Not a durability ACK.
                self._page.wait_for_timeout(200)
                result = self._inspect()
            if time.monotonic() >= deadline:
                raise GuiApiError("Timeout")
            return result
        except GuiApiError:
            raise
        except Exception as error:
            raise GuiApiError("DriverFailure") from error

    def close(self):
        if self._closed:
            return
        self._closed = True
        self._prompt_answer = None
        for component in (self._context, self._browser):
            if component is not None:
                try:
                    component.close()
                except Exception:
                    pass
        if self._runtime is not None:
            try:
                self._runtime.stop()
            except Exception:
                pass
        self._handles = {}
