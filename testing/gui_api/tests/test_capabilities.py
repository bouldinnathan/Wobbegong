"""Support discovery is test-only metadata, never permission or GUI readiness."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
GUI = ROOT / "testing" / "gui_api"
sys.path.insert(0, str(GUI))

from capabilities import describe_backend  # noqa: E402
from protocol import GuiApiError, serve  # noqa: E402


class CapabilityDeclarationTests(unittest.TestCase):
    def test_all_adapters_declare_their_fixed_backend(self) -> None:
        from gtk import GtkAdapter
        from qt import QtAdapter
        from web import WebAdapter
        self.assertEqual(WebAdapter.backend, "web")
        self.assertEqual(GtkAdapter.backend, "gtk")
        self.assertEqual(QtAdapter.backend, "qt")

    def test_exact_backend_operations_and_unsupported(self) -> None:
        common = {"capabilities": [], "inspect": [], "close": [], "click": ["button"]}
        for backend in ("gtk", "qt", "web"):
            with self.subTest(backend=backend):
                value = describe_backend(backend)
                self.assertEqual(set(value), {"protocol", "v", "backend", "mode",
                    "transport", "production_available", "operations", "limits", "unsupported",
                    "actions", "viewports"})
                self.assertEqual(value["protocol"], "GuiTestApiV1")
                self.assertEqual(value["v"], 1)
                self.assertEqual(value["backend"], backend)
                self.assertEqual(value["mode"], "synthetic")
                self.assertEqual(value["transport"], "inherited-stdio")
                self.assertFalse(value["production_available"])
                expected = {**common}
                if backend == "web":
                    expected["click"] = ["button", "checkbox"]
                    expected["set_text"] = ["text"]
                    expected["choose"] = ["select"]
                    expected["action"] = []
                    expected["click_prompt"] = ["button"]
                elif backend == "qt":
                    expected["choose"] = ["select"]
                self.assertEqual(value["operations"], expected)
                unsupported = ["screenshots", "keyboard", "drag_and_drop", "file_chooser",
                               "arbitrary_code", "production_state", "network_api"]
                if backend == "web":
                    unsupported.append("arbitrary_browser_prompts")
                self.assertEqual(value["unsupported"], unsupported)
                self.assertEqual(value["actions"], ["command_palette", "command_palette_cancel",
                                                     "history_start", "history_end"] if backend == "web" else [])
                self.assertEqual(value["viewports"], ["desktop", "mobile"] if backend == "web" else [])

    def test_limits_are_fixed_and_calls_are_independent(self) -> None:
        first = describe_backend("web")
        second = describe_backend("web")
        self.assertIsNot(first, second)
        first["operations"]["click"].append("bad")
        first["limits"]["request_bytes"] = -1
        first["unsupported"].append("bad")
        self.assertNotEqual(describe_backend("web"), first)
        self.assertEqual(set(second["limits"]), {"request_bytes", "response_bytes", "commands_per_session",
                                                  "controls", "input_bytes", "label_bytes", "json_depth"})
        self.assertEqual(second["limits"], {"request_bytes": 4096, "response_bytes": 65536,
                                             "commands_per_session": 1024, "controls": 256,
                                             "input_bytes": 512, "label_bytes": 96, "json_depth": 8})
        with self.assertRaises(ValueError):
            describe_backend("unknown")
        with self.assertRaises(ValueError):
            describe_backend(None)  # type: ignore[arg-type]


class _Adapter:
    backend = "qt"
    def __init__(self):
        self.handled = 0
        self.closed = 0
    def handle(self, request):
        self.handled += 1
        raise AssertionError("capabilities must not call handle")
    def close(self):
        self.closed += 1


class ProtocolCapabilityTests(unittest.TestCase):
    def test_discovery_preserves_an_existing_control_handle(self) -> None:
        class StatefulAdapter(_Adapter):
            def __init__(self):
                super().__init__()
                self.generation = 0
                self.targets = []

            def handle(self, request):
                self.handled += 1
                if request["op"] == "click":
                    if request["target"] != f"control-{self.generation}-0":
                        raise GuiApiError("StaleTarget")
                    self.targets.append(request["target"])
                self.generation += 1
                return {"backend": self.backend, "mode": "synthetic",
                        "generation": self.generation, "controls": [{
                            "id": f"control-{self.generation}-0", "kind": "button",
                            "label": "Synthetic control", "enabled": True}],
                        "view": {"busy": False, "locked": True, "room_count": 0,
                                 "timeline_count": 0, "search_count": 0}}

        adapter = StatefulAdapter()
        source = io.BytesIO(b'{"v":1,"id":1,"op":"inspect"}\n'
                            b'{"v":1,"id":2,"op":"capabilities"}\n'
                            b'{"v":1,"id":3,"op":"click","target":"control-1-0"}\n')
        output = io.BytesIO()
        self.assertEqual(serve(adapter, source, output), 0)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(all(reply["ok"] for reply in replies))
        self.assertEqual(adapter.targets, ["control-1-0"])
        self.assertEqual(adapter.generation, 2)
        self.assertEqual(adapter.handled, 2)
        self.assertEqual(adapter.closed, 1)

    def test_repeated_ids_terminate_without_dispatch(self) -> None:
        adapter = _Adapter()
        line = b'{"v":1,"id":1,"op":"capabilities"}\n'
        output = io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(line + line), output), 2)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(replies[0]["ok"])
        self.assertEqual(replies[1], {"v": 1, "id": 0, "ok": False, "error": "Protocol"})
        self.assertEqual(adapter.handled, 0)
        self.assertEqual(adapter.closed, 1)

    def test_unknown_backend_fails_closed_without_echoing_it(self) -> None:
        adapter = _Adapter()
        adapter.backend = "private-backend-canary"
        output = io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(
            b'{"v":1,"id":1,"op":"capabilities"}\n'), output), 2)
        self.assertEqual(json.loads(output.getvalue()),
                         {"v": 1, "id": 1, "ok": False, "error": "DriverFailure"})
        self.assertNotIn(b"canary", output.getvalue())
        self.assertEqual(adapter.handled, 0)
        self.assertEqual(adapter.closed, 1)

    def test_capabilities_is_exact_request_and_does_not_advance_adapter_state(self) -> None:
        adapter = _Adapter()
        source = io.BytesIO(b'{"v":1,"id":4,"op":"capabilities"}\n'
                            b'{"v":1,"id":9,"op":"capabilities"}\n'
                            b'{"v":1,"id":10,"op":"close"}\n')
        output = io.BytesIO()
        self.assertEqual(serve(adapter, source, output), 0)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([reply["id"] for reply in replies], [4, 9, 10])
        self.assertEqual(replies[0]["result"], describe_backend("qt"))
        self.assertEqual(replies[1]["result"], replies[0]["result"])
        self.assertEqual(adapter.handled, 0)
        self.assertEqual(adapter.closed, 1)

    def test_capabilities_extra_fields_are_rejected_before_adapter_side_effects(self) -> None:
        adapter = _Adapter()
        source = io.BytesIO(b'{"v":1,"id":1,"op":"capabilities","target":"control-1-0"}\n')
        output = io.BytesIO()
        self.assertEqual(serve(adapter, source, output), 2)
        self.assertEqual(json.loads(output.getvalue())["error"], "Protocol")
        self.assertEqual(adapter.handled, 0)
        self.assertEqual(adapter.closed, 1)
        with self.assertRaises(GuiApiError):
            __import__("protocol").parse_request(b'{"v":1,"id":1,"op":"capabilities","x":1}', 0)


class LauncherCapabilityTests(unittest.TestCase):
    def run_launcher(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        # -S excludes site/third-party packages; discovery needs only the stdlib.
        return subprocess.run([sys.executable, "-S", "-B", str(GUI / "run.py"), *args],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=5, cwd=ROOT)

    def test_describe_needs_optin_and_does_not_need_optional_backend(self) -> None:
        missing = self.run_launcher("--backend", "web", "--describe")
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(missing.stdout, b"")
        for backend in ("web", "gtk", "qt"):
            with self.subTest(backend=backend):
                described = self.run_launcher("--allow-synthetic-ui", "--backend", backend, "--describe")
                self.assertEqual(described.returncode, 0)
                self.assertEqual(described.stderr, b"")
                self.assertEqual(json.loads(described.stdout), describe_backend(backend))

    def test_unknown_backend_cannot_select_a_module(self) -> None:
        result = self.run_launcher("--allow-synthetic-ui", "--backend", "arbitrary.module", "--describe")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

    def test_describe_rejects_startup_options_before_launch(self) -> None:
        for extra in (("--headed",), ("--core-host", "/missing"), ("--qt-driver", "/missing"),
                      ("--viewport", "desktop"), ("--viewport", "mobile")):
            with self.subTest(extra=extra):
                result = self.run_launcher("--allow-synthetic-ui", "--backend", "web", "--describe", *extra)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")

    def test_viewport_cannot_start_native_or_select_arbitrary_dimensions(self) -> None:
        for backend in ("gtk", "qt"):
            result = self.run_launcher("--allow-synthetic-ui", "--backend", backend,
                                       "--core-host", "/missing", "--viewport", "mobile")
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertTrue(result.stderr.splitlines()[-1].endswith(
                b"error: --viewport applies only to the web fixture"))
        for viewport in ("0x0", "99999999", "file:///tmp", "../gtk"):
            result = self.run_launcher("--allow-synthetic-ui", "--backend", "web",
                                       "--viewport", viewport)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
