"""Closed, metadata-free native observations; V1 stays the default contract."""

from __future__ import annotations

import copy
import io
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from testing.gui_api.capabilities import describe_backend
from testing.gui_api.gtk import GtkAdapter
from testing.gui_api.protocol import (GuiApiError, parse_request, serve,
                                      validate_api_version,
                                      validate_snapshot)
from testing.gui_api.qt import QtAdapter
from testing.gui_api.tests import test_gtk as doubles


ROOT = Path(__file__).resolve().parents[3]
OUTCOMES = (
    {"status": "absent"}, {"status": "queued"},
    *({"status": "in-progress", "progress_basis_points": p} for p in (2500, 5000, 7500)),
    {"status": "ready"}, {"status": "cancelled"},
    *({"status": "failed", "failure_code": code, "retryable": retryable}
      for code in ("synthetic-transient", "deadline-expired") for retryable in (True, False)),
)


def snapshot(outcome=None, *, backend="gtk", version=2):
    view = {"busy": False, "locked": False, "room_count": 2,
            "timeline_count": 1, "search_count": 0}
    if version == 2:
        view["attachment"] = dict(outcome or {"status": "absent"})
    return {"backend": backend, "mode": "synthetic", "generation": 1,
            "controls": [], "view": view}


def request(version=2, request_id=1, op="inspect", **fields):
    return json.dumps({"v": version, "id": request_id, "op": op, **fields}).encode() + b"\n"


class Adapter:
    backend = "gtk"

    def __init__(self, value=None):
        self.value = snapshot() if value is None else value
        self.calls, self.closes = [], 0

    def handle(self, value):
        self.calls.append(value)
        return self.value

    def close(self):
        self.closes += 1


class ObservationProtocolTests(unittest.TestCase):
    def assert_refused(self, value):
        with self.assertRaises(GuiApiError) as error:
            validate_snapshot(value, api_version=2)
        self.assertEqual(error.exception.code, "DriverFailure")

    def test_every_closed_shape_and_busy_accepted_projection(self):
        for backend in ("gtk", "qt"):
            for outcome in OUTCOMES:
                with self.subTest(backend=backend, outcome=outcome):
                    value = snapshot(outcome, backend=backend)
                    self.assertEqual(validate_snapshot(value, api_version=2), value)
                    value["view"]["busy"] = True
                    self.assertEqual(validate_snapshot(value, api_version=2), value)

    def test_wrong_shapes_types_ranges_and_metadata_refused(self):
        bad = [None, [], "ready", {}, {"status": True}, {"status": "unknown"},
               {"status": "in-progress"}, {"status": "failed"}]
        bad.extend({"status": "in-progress", "progress_basis_points": p}
                   for p in (True, False, 0, 1, 2499, 2501, 10000, -1, 2500.0, "2500", None))
        bad.extend({"status": "failed", "failure_code": code, "retryable": True}
                   for code in (None, True, "canary-private-diagnostic", []))
        bad.extend({"status": "failed", "failure_code": "synthetic-transient", "retryable": r}
                   for r in (None, 0, 1, "true", []))
        for outcome in OUTCOMES:
            for field in ("path", "id", "content_key", "display_name", "kind", "reason", "bytes"):
                bad.append({**outcome, field: "private-canary"})
        for outcome in bad:
            with self.subTest(outcome=outcome):
                value = snapshot()
                value["view"]["attachment"] = outcome
                self.assert_refused(value)

    def test_locked_requires_absent_and_all_counts_zero(self):
        good = snapshot()
        good["view"].update(locked=True, room_count=0, timeline_count=0)
        validate_snapshot(good, api_version=2)
        for field in ("room_count", "timeline_count", "search_count"):
            value = copy.deepcopy(good)
            value["view"][field] = 1
            self.assert_refused(value)
        for outcome in OUTCOMES[1:]:
            value = copy.deepcopy(good)
            value["view"]["attachment"] = outcome
            self.assert_refused(value)

    def test_v1_default_is_exact_and_versions_cannot_normalize(self):
        old = snapshot(version=1)
        self.assertEqual(validate_snapshot(old), old)
        with self.assertRaises(GuiApiError):
            validate_snapshot(snapshot())
        self.assert_refused(old)
        for backend in ("web", "unknown"):
            self.assert_refused(snapshot(backend=backend))
        value = snapshot()
        value["view"]["locked"] = None
        self.assert_refused(value)

    def test_invalid_configuration_and_mixed_wire_version_never_dispatch(self):
        for version in (True, False, None, 0, 3, "2", 2.0):
            with self.subTest(version=version), self.assertRaises(GuiApiError):
                validate_api_version(version)
        for configured, wire in ((1, 2), (2, 1), (2, True), (2, "2"), (2, 2.0)):
            adapter, output = Adapter(), io.BytesIO()
            self.assertEqual(serve(adapter, io.BytesIO(request(wire)), output,
                                   api_version=configured), 2)
            self.assertEqual(json.loads(output.getvalue()),
                             {"v": configured, "id": 0, "ok": False, "error": "Protocol"})
            self.assertEqual(adapter.calls, [])
            self.assertEqual(adapter.closes, 1)
        with self.assertRaises(GuiApiError):
            parse_request(request(), 0)

    def test_v2_inherits_exact_request_grammar_and_replay_limit(self):
        for fields in ({"attachment": "ready"}, {"target": "control-1-0"},
                       {"path": "private-canary"}, {"api_version": 1}):
            with self.assertRaises(GuiApiError):
                parse_request(request(**fields), 0, api_version=2)
        for op in ("upload", "decrypt", "evaluate", "advance_attachment"):
            with self.assertRaises(GuiApiError):
                parse_request(request(op=op), 0, api_version=2)
        adapter, output = Adapter(), io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(request() + request()), output, api_version=2), 2)
        self.assertEqual(len(adapter.calls), 1)
        self.assertEqual(json.loads(output.getvalue().splitlines()[1])["error"], "Protocol")

    def test_bad_backend_state_never_reaches_output_and_cleanup_runs(self):
        value = snapshot()
        value["view"]["attachment"]["filename"] = "private-canary"
        adapter, output = Adapter(value), io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(request()), output, api_version=2), 2)
        self.assertEqual(output.getvalue(), b'{"v":2,"id":1,"ok":false,"error":"DriverFailure"}\n')
        self.assertEqual(adapter.closes, 1)

    def test_v2_capabilities_then_inspect_and_close(self):
        adapter, output = Adapter(), io.BytesIO()
        data = request(op="capabilities") + request(request_id=2) + request(request_id=3, op="close")
        self.assertEqual(serve(adapter, io.BytesIO(data), output, api_version=2), 0)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([r["v"] for r in replies], [2, 2, 2])
        self.assertEqual(replies[0]["result"], describe_backend("gtk", api_version=2))
        self.assertEqual(replies[2]["result"], {"closed": True})
        self.assertEqual(len(adapter.calls), 1)
        self.assertEqual(adapter.closes, 1)

    def test_v2_invalid_backend_pairing_refused_before_any_dispatch(self):
        for backend in ("web", "private-canary", None):
            adapter, output = Adapter(), io.BytesIO()
            adapter.backend = backend
            self.assertEqual(serve(adapter, io.BytesIO(request(op="click", target="control-1-0")),
                                   output, api_version=2), 2)
            self.assertEqual(adapter.calls, [])
            self.assertEqual(adapter.closes, 1)
            self.assertEqual(output.getvalue(), b'{"v":2,"id":0,"ok":false,"error":"Unsupported"}\n')


class ObservationLauncherTests(unittest.TestCase):
    def test_native_v2_declarations_add_no_action_authority(self):
        for backend in ("gtk", "qt"):
            old, new = describe_backend(backend), describe_backend(backend, api_version=2)
            self.assertNotIn("observations", old)
            self.assertEqual(new["operations"], old["operations"])
            self.assertEqual(new["protocol"], "GuiTestApiV2")
            self.assertFalse(new["observations"]["attachment"]["metadata_available"])
            new["observations"]["attachment"]["statuses"].append("bad")
            self.assertNotIn("bad", describe_backend(backend, api_version=2)["observations"]["attachment"]["statuses"])
        with self.assertRaises(GuiApiError):
            describe_backend("web", api_version=2)

    def test_describe_is_dependency_free_and_web_v2_refused_before_startup(self):
        for backend in ("gtk", "qt", "web"):
            result = subprocess.run([sys.executable, "-S", "-B", str(ROOT / "testing/gui_api/run.py"),
                "--allow-synthetic-ui", "--backend", backend, "--gui-api-version", "2", "--describe"],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2 if backend == "web" else 0)
            if backend == "web":
                self.assertEqual(result.stdout, b"")
            else:
                self.assertEqual(result.stderr, b"")
                self.assertEqual(json.loads(result.stdout), describe_backend(backend, api_version=2))


class GtkObservationTests(unittest.TestCase):
    def setUp(self):
        self.window = doubles.Widget()
        self.window._busy = False
        self.state = NS(profile=NS(locked=False), status=object(), rooms=(1, 2),
                        timeline=(1,), search_results=(), selected_room=object(), attachment=None)
        self.window._controller = NS(state=self.state)
        self.current = patch.object(doubles, "CURRENT", doubles.App([self.window]))
        self.current.start()
        self.addCleanup(self.current.stop)
        self.adapter = GtkAdapter(doubles.Gtk, doubles.Gio, api_version=2)

    def install(self, outcome):
        if outcome["status"] == "absent":
            self.state.attachment = None
        else:
            self.state.attachment = NS(display_name="private-canary", content_key="private-canary",
                state=NS(status=NS(value=outcome["status"]),
                         progress_basis_points=outcome.get("progress_basis_points"),
                         failure_code=NS(value=outcome.get("failure_code")),
                         retryable=outcome.get("retryable")))

    def test_actual_adapter_projects_only_closed_fields(self):
        for outcome in OUTCOMES:
            self.install(outcome)
            result = self.adapter.handle({"op": "inspect"})
            self.assertEqual(result["view"]["attachment"], outcome)
            self.assertNotIn("private-canary", json.dumps(result))

    def test_missing_or_malformed_model_and_unselected_attachment_refused(self):
        self.install({"status": "queued"})
        self.state.selected_room = None
        with self.assertRaises(GuiApiError):
            self.adapter.handle({"op": "inspect"})
        self.state.selected_room = object()
        self.state.attachment = object()
        with self.assertRaises(GuiApiError):
            self.adapter.handle({"op": "inspect"})
        del self.state.attachment
        with self.assertRaises(GuiApiError):
            self.adapter.handle({"op": "inspect"})

    def test_locked_stale_content_refused_not_hidden(self):
        self.state.profile.locked = True
        with self.assertRaises(GuiApiError):
            self.adapter.handle({"op": "inspect"})
        self.state.rooms = self.state.timeline = ()
        self.install({"status": "queued"})
        with self.assertRaises(GuiApiError):
            self.adapter.handle({"op": "inspect"})
        self.state.attachment = None
        self.assertEqual(self.adapter.handle({"op": "inspect"})["view"]["attachment"], {"status": "absent"})

    def test_multiple_windows_refused_only_in_v2(self):
        doubles.CURRENT.windows.append(self.window)
        with self.assertRaises(GuiApiError):
            self.adapter.handle({"op": "inspect"})
        validate_snapshot(GtkAdapter(doubles.Gtk, doubles.Gio).handle({"op": "inspect"}))


class QtObservationTests(unittest.TestCase):
    def test_driver_selection_is_exact_and_default_argv_unchanged(self):
        driver = ROOT / "testing/gui_api/qt_driver/main.cpp"
        host = ROOT / "Cargo.toml"
        for version in (1, 2):
            with patch("testing.gui_api.qt.subprocess.Popen") as popen, \
                    patch("testing.gui_api.qt.threading.Thread"):
                QtAdapter(driver, host, api_version=version)
                expected = [str(driver), "--core-host", str(host)]
                if version == 2:
                    expected += ["--gui-api-version", "2"]
                self.assertEqual(popen.call_args.args[0], expected)
                self.assertEqual(popen.call_args.kwargs["cwd"], "/")

    def test_python_boundary_never_accepts_other_driver_version(self):
        for version in (1, 2):
            adapter = QtAdapter.__new__(QtAdapter)
            adapter._api_version = version
            with patch.object(adapter, "_exchange", return_value=snapshot(backend="qt", version=version)):
                adapter.handle({"op": "inspect"})
            with patch.object(adapter, "_exchange", return_value=snapshot(backend="qt", version=3-version)):
                with self.assertRaises(GuiApiError):
                    adapter.handle({"op": "inspect"})
            for wrong_backend in ("gtk", "web"):
                with patch.object(adapter, "_exchange", return_value=snapshot(backend=wrong_backend, version=version)):
                    with self.assertRaises(GuiApiError):
                        adapter.handle({"op": "inspect"})


if __name__ == "__main__":
    unittest.main()
