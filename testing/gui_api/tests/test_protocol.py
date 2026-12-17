"""Hostile-input tests for the source-only GUI command protocol."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "testing" / "gui_api"))
from protocol import (  # noqa: E402
    GuiApiError,
    MAX_COMMANDS,
    MAX_REQUEST,
    _write,
    parse_request,
    serve,
    strict_json,
    validate_snapshot,
)


def request(number: int, op: str = "inspect", **extra: object) -> bytes:
    value = {"v": 1, "id": number, "op": op, **extra}
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def snapshot(generation: int = 1) -> dict[str, object]:
    return {
        "backend": "web",
        "mode": "synthetic",
        "generation": generation,
        "controls": [],
        "view": {"busy": False, "locked": None, "room_count": 0,
                 "timeline_count": 0, "search_count": 0},
    }


class FakeAdapter:
    def __init__(self, result: object | None = None, error: str | None = None) -> None:
        self.result = snapshot() if result is None else result
        self.error = error
        self.calls: list[dict[str, object]] = []
        self.closes = 0

    def handle(self, value: dict[str, object]) -> object:
        self.calls.append(value)
        if self.error:
            raise GuiApiError(self.error)
        return self.result

    def close(self) -> None:
        self.closes += 1


class ProtocolTests(unittest.TestCase):
    def assert_protocol(self, data: bytes, previous: int = 0) -> None:
        with self.assertRaises(GuiApiError) as raised:
            parse_request(data, previous)
        self.assertIn(raised.exception.code, {"Protocol", "Limit"})

    def test_request_shape_rejects_duplicates_extra_members_and_bool_integer(self) -> None:
        cases = (
            b'{"v":1,"id":1,"id":2,"op":"inspect"}',
            b'{"v":1,"id":1,"op":"inspect","extra":0}',
            b'{"v":true,"id":1,"op":"inspect"}',
            b'{"v":1,"id":true,"op":"inspect"}',
            b'{"v":1,"id":1,"op":"inspect","target":"control-1-0"}',
            b'{"v":1,"id":1,"op":"click"}',
            request(1, "click", target="control-1-0", extra="x"),
        )
        for data in cases:
            with self.subTest(data=data):
                self.assert_protocol(data)

    def test_action_and_click_prompt_require_exact_web_shapes_and_bounds(self) -> None:
        valid = (
            request(1, "action", value="command_palette"),
            request(1, "action", value="command_palette_cancel"),
            request(1, "action", value="history_start"),
            request(1, "action", value="history_end"),
            request(2, "click_prompt", target="control-1-0", value=""),
            request(3, "click_prompt", target="control-1-0", value="🐟" * 128),
        )
        for data in valid:
            with self.subTest(data=data):
                parsed = parse_request(data, 0)
                self.assertIn(parsed["op"], {"action", "click_prompt"})
        for data in (
            request(1, "action", value="not-registered"),
            request(1, "action", value=1),
            request(1, "action", value=[]),
            request(1, "action", value="Control+k"),
            request(1, "action", value="Escape"),
            request(1, "action", value="command_palette_cancel", target="control-1-0"),
            request(1, "action", value="command_palette_cancel", key="Escape"),
            request(1, "action", value="e => fetch('https://example.invalid')"),
            request(1, "action"),
            request(1, "action", value="command_palette", target="control-1-0"),
            request(1, "click_prompt", target="control-1-0"),
            request(1, "click_prompt", target="control-1-0", value="x", extra=1),
            request(1, "click_prompt", target="control-0-0", value="x"),
            request(1, "click_prompt", target="control-1-0", value="🐟" * 129),
            request(1, "click_prompt", target="control-1-0", value="\0"),
            b'{"v":1,"id":1,"op":"click_prompt","target":"control-1-0","value":"\\ud800"}',
            b'{"v":1,"id":1,"op":"click_prompt","target":"control-1-0","value":"x",'
            b'"value":"y"}',
        ):
            with self.subTest(data=data):
                self.assert_protocol(data)

    def test_malformed_new_operations_never_dispatch(self) -> None:
        adapter = FakeAdapter()
        output = io.BytesIO()
        data = (request(1, "action", value="not-registered") +
                request(1, "click_prompt", target="control-1-0", value="x"))
        self.assertEqual(serve(adapter, io.BytesIO(data), output), 2)
        self.assertEqual(adapter.calls, [])
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(replies[0]["ok"] is False)
        self.assertEqual(replies[0]["error"], "Protocol")

    def test_new_operations_reject_repeated_ids_without_repeating_actions(self) -> None:
        for op, fields in (("action", {"value": "history_start"}),
                           ("action", {"value": "command_palette_cancel"}),
                           ("click_prompt", {"target": "control-1-0", "value": "test-room"})):
            adapter = FakeAdapter()
            output = io.BytesIO()
            line = request(1, op, **fields)
            self.assertEqual(serve(adapter, io.BytesIO(line + line), output), 2)
            self.assertEqual(len(adapter.calls), 1)
            replies = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertTrue(replies[0]["ok"])
            self.assertEqual(replies[1], {"v": 1, "id": 0, "ok": False, "error": "Protocol"})

    def test_ids_targets_and_values_are_strictly_bounded(self) -> None:
        for data in (
            request(0), request(-1), request(1), request(1),
            request(2**31), request(2, "click", target="control-0-0"),
            request(2, "click", target="control-1-000"),
            request(2, "set_text", target="control-1-0", value="x" * 513),
            request(2, "choose", target="control-1-0", value="\0"),
        ):
            with self.subTest(data=data):
                self.assert_protocol(data, previous=1 if data == request(1) else 0)

    def test_json_encoding_depth_size_and_newline_fail_closed(self) -> None:
        self.assert_protocol(b"\xff\n")
        self.assert_protocol(b'{"v":1,"id":1,"op":"inspect","x":"\\ud800"}\n')
        self.assert_protocol(b"{" * 9 + b"0" + b"}" * 9 + b"\n")
        self.assert_protocol(b"{" + b'"v":1,"id":1,"op":"inspect"}' + b" " * (MAX_REQUEST + 1))
        # The newline framing rule belongs to serve(), not parse_request().
        adapter = FakeAdapter()
        framed = io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(request(1).rstrip(b"\n")), framed), 2)
        self.assertEqual(adapter.calls, [])
        with self.assertRaises(GuiApiError):
            strict_json(b"[" + b"a" * (MAX_REQUEST + 1))

    def test_snapshot_schema_rejects_raw_or_secret_bearing_backend_results(self) -> None:
        bad = [
            {},
            {**snapshot(), "capability": "secretcanary"},
            {**snapshot(), "controls": [{"id": "control-1-0", "kind": "button", "label": "x", "enabled": True, "path": "/tmp"}]},
            {**snapshot(), "view": {"busy": False, "locked": None, "room_count": 0, "timeline_count": 0, "search_count": 0, "state_path": "secretcanary"}},
            {**snapshot(), "generation": True},
        ]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(GuiApiError):
                validate_snapshot(value)
        stream = io.BytesIO()
        with self.assertRaises(GuiApiError):
            _write(stream, {"x": "a" * 70000})

    def test_malformed_requests_have_no_adapter_side_effects(self) -> None:
        adapter = FakeAdapter()
        output = io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(b'{"v":1,"id":1,"op":"inspect","x":0}\n'), output), 2)
        self.assertEqual(adapter.calls, [])
        self.assertEqual(adapter.closes, 1)
        self.assertEqual(json.loads(output.getvalue())["error"], "Protocol")

    def test_recoverable_driver_errors_continue_and_terminal_errors_stop(self) -> None:
        for error in ("StaleTarget", "Unsupported", "Disabled"):
            adapter = FakeAdapter(error=error)
            output = io.BytesIO()
            result = serve(adapter, io.BytesIO(request(1) + request(2)), output)
            self.assertEqual(result, 0)
            self.assertEqual(len(adapter.calls), 2)
            self.assertEqual(adapter.closes, 1)
            replies = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([reply["error"] for reply in replies], [error, error])
        adapter = FakeAdapter(error="Unavailable")
        output = io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(request(1)), output), 2)
        self.assertEqual(adapter.closes, 1)

    def test_close_and_eof_cleanup_are_exactly_once(self) -> None:
        adapter = FakeAdapter()
        output = io.BytesIO()
        self.assertEqual(serve(adapter, io.BytesIO(request(1, "close")), output), 0)
        self.assertEqual(adapter.closes, 1)
        adapter = FakeAdapter()
        self.assertEqual(serve(adapter, io.BytesIO(), io.BytesIO()), 0)
        self.assertEqual(adapter.closes, 1)

    def test_command_cap_is_enforced(self) -> None:
        adapter = FakeAdapter()
        output = io.BytesIO()
        data = b"".join(request(index) for index in range(1, MAX_COMMANDS + 2))
        result = serve(adapter, io.BytesIO(data), output)
        self.assertEqual(result, 2)
        self.assertEqual(len(adapter.calls), MAX_COMMANDS)
        self.assertEqual(json.loads(output.getvalue().splitlines()[-1])["error"], "Limit")


if __name__ == "__main__":
    unittest.main()
