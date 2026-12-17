"""Source-only GuiTestApiV1 and opt-in native V2. No client imports this module.

The inherited pipes authorize control of one explicitly launched synthetic UI;
they are not a network protocol or a production authorization mechanism.
"""

from __future__ import annotations

import json
import re

try:
    from .capabilities import WEB_ACTIONS, describe_backend
except ImportError:
    from capabilities import WEB_ACTIONS, describe_backend

MAX_REQUEST = 4096
MAX_RESPONSE = 65536
MAX_COMMANDS = 1024
MAX_CONTROLS = 256
MAX_INPUT = 512
MAX_LABEL = 96
MAX_JSON_DEPTH = 8
MAX_INTEGER = 2**31 - 1
TARGET = re.compile(r"control-[1-9][0-9]{0,9}-(?:0|[1-9][0-9]{0,3})\Z")
ERRORS = frozenset({"Protocol", "StaleTarget", "Unavailable", "Unsupported",
                    "Disabled", "Timeout", "Limit", "DriverFailure"})


class GuiApiError(Exception):
    """Fixed diagnostics only, never user input or raw backend exceptions."""

    def __init__(self, code: str):
        self.code = code if code in ERRORS else "DriverFailure"
        super().__init__(self.code)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GuiApiError("Protocol")
        result[key] = value
    return result


def _constant(_value):
    raise GuiApiError("Protocol")


def strict_json(data: bytes, limit: int = MAX_REQUEST):
    if not data or len(data) > limit:
        raise GuiApiError("Limit")
    # Bound nesting before the allocating JSON decoder; strings do not add depth.
    quoted = escaped = False
    depth = 0
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise GuiApiError("Limit")
        elif byte in (93, 125):
            depth -= 1
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_constant)
    except (ValueError, UnicodeError, RecursionError) as error:
        raise GuiApiError("Protocol") from error


def bounded_text(value, maximum: int, *, allow_empty=True) -> bool:
    if type(value) is not str or (not allow_empty and not value) or "\0" in value:
        return False
    try:
        return len(value.encode("utf-8", errors="strict")) <= maximum
    except UnicodeError:
        return False


def integer(value, minimum=0) -> bool:
    return type(value) is int and minimum <= value <= MAX_INTEGER


def validate_api_version(api_version, backend=None):
    if type(api_version) is not int or api_version not in (1, 2):
        raise GuiApiError("Protocol")
    if api_version == 2 and backend is not None and backend not in ("gtk", "qt"):
        raise GuiApiError("Unsupported")


def parse_request(data: bytes, previous_id: int, *, api_version=1):
    validate_api_version(api_version)
    value = strict_json(data)
    if type(value) is not dict or type(value.get("v")) is not int or value["v"] != api_version:
        raise GuiApiError("Protocol")
    if not integer(value.get("id"), 1) or value["id"] <= previous_id:
        raise GuiApiError("Protocol")
    op = value.get("op")
    if type(op) is not str or op not in {"capabilities", "inspect", "click", "set_text", "choose", "close", "click_prompt", "action"}:
        raise GuiApiError("Protocol")
    expected = {"v", "id", "op"}
    if op in {"click", "set_text", "choose", "click_prompt"}:
        expected.add("target")
        if type(value.get("target")) is not str or not TARGET.fullmatch(value["target"]):
            raise GuiApiError("Protocol")
    if op in {"set_text", "choose", "click_prompt", "action"}:
        expected.add("value")
        if not bounded_text(value.get("value"), MAX_INPUT):
            raise GuiApiError("Protocol")
        if op == "action" and value["value"] not in WEB_ACTIONS:
            raise GuiApiError("Protocol")
    if set(value) != expected:
        raise GuiApiError("Protocol")
    return value


def validate_attachment(value):
    """A closed workflow outcome, never attachment metadata or a core handle."""
    if type(value) is not dict or type(value.get("status")) is not str:
        raise GuiApiError("DriverFailure")
    status = value["status"]
    expected = {"status"}
    if status == "in-progress":
        expected.add("progress_basis_points")
        progress = value.get("progress_basis_points")
        if type(progress) is not int or progress not in (2500, 5000, 7500):
            raise GuiApiError("DriverFailure")
    elif status == "failed":
        expected |= {"failure_code", "retryable"}
        if (type(value.get("failure_code")) is not str
                or value["failure_code"] not in ("synthetic-transient", "deadline-expired")
                or type(value.get("retryable")) is not bool):
            raise GuiApiError("DriverFailure")
    elif status not in ("absent", "queued", "ready", "cancelled"):
        raise GuiApiError("DriverFailure")
    if set(value) != expected:
        raise GuiApiError("DriverFailure")
    return value


def validate_snapshot(value, *, api_version=1):
    """Reject accidental raw controller/session serialization before output."""
    validate_api_version(api_version)
    if type(value) is not dict or set(value) != {"backend", "mode", "generation", "controls", "view"}:
        raise GuiApiError("DriverFailure")
    if value["backend"] not in {"web", "gtk", "qt"} or value["mode"] != "synthetic":
        raise GuiApiError("DriverFailure")
    if not integer(value["generation"], 1):
        raise GuiApiError("DriverFailure")
    controls = value["controls"]
    if type(controls) is not list or len(controls) > MAX_CONTROLS:
        raise GuiApiError("Limit")
    seen = set()
    for control in controls:
        if type(control) is not dict or not {"id", "kind", "label", "enabled"} <= set(control):
            raise GuiApiError("DriverFailure")
        if set(control) - {"id", "kind", "label", "enabled", "options"}:
            raise GuiApiError("DriverFailure")
        target = control["id"]
        if (type(target) is not str or not TARGET.fullmatch(target)
                or not target.startswith(f"control-{value['generation']}-") or target in seen):
            raise GuiApiError("DriverFailure")
        seen.add(target)
        if control["kind"] not in {"button", "text", "select", "checkbox"}:
            raise GuiApiError("DriverFailure")
        if not bounded_text(control["label"], MAX_LABEL) or type(control["enabled"]) is not bool:
            raise GuiApiError("DriverFailure")
        if "options" in control:
            if (control["kind"] != "select" or type(control["options"]) is not list
                    or len(control["options"]) > 8
                    or any(not bounded_text(x, 64) for x in control["options"])):
                raise GuiApiError("DriverFailure")
    view = value["view"]
    keys = {"busy", "locked", "room_count", "timeline_count", "search_count"}
    if api_version == 2:
        keys.add("attachment")
    if type(view) is not dict or set(view) != keys:
        raise GuiApiError("DriverFailure")
    if type(view["busy"]) is not bool or (view["locked"] is not None and type(view["locked"]) is not bool):
        raise GuiApiError("DriverFailure")
    if any(not integer(view[key]) for key in ("room_count", "timeline_count", "search_count")):
        raise GuiApiError("DriverFailure")
    if api_version == 2:
        if value["backend"] not in ("gtk", "qt") or type(view["locked"]) is not bool:
            raise GuiApiError("DriverFailure")
        validate_attachment(view["attachment"])
        if view["locked"] and (view["attachment"]["status"] != "absent"
                               or any(view[key] for key in ("room_count", "timeline_count", "search_count"))):
            raise GuiApiError("DriverFailure")
    return value


def _write(stream, value):
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"
    if len(encoded) > MAX_RESPONSE:
        raise GuiApiError("Limit")
    stream.write(encoded)
    stream.flush()


def serve(adapter, input_stream, output_stream, *, api_version=1) -> int:
    validate_api_version(api_version)
    previous_id = 0
    closed = False
    try:
        if api_version == 2 and getattr(adapter, "backend", None) not in ("gtk", "qt"):
            _write(output_stream, {"v": 2, "id": 0, "ok": False, "error": "Unsupported"})
            return 2
        for _ in range(MAX_COMMANDS):
            data = input_stream.readline(MAX_REQUEST + 1)
            if not data:
                return 0
            request_id = 0
            try:
                if len(data) > MAX_REQUEST or not data.endswith(b"\n"):
                    raise GuiApiError("Protocol")
                request = parse_request(data, previous_id, api_version=api_version)
                request_id = previous_id = request["id"]
                if request["op"] == "close":
                    adapter.close()
                    closed = True
                    _write(output_stream, {"v": api_version, "id": request_id, "ok": True,
                                           "result": {"closed": True}})
                    return 0
                if request["op"] == "capabilities":
                    # No GUI call, root walk, generation change or raw backend
                    # metadata. The launcher chose the fixed adapter already.
                    result = describe_backend(getattr(adapter, "backend", None), api_version=api_version)
                else:
                    result = validate_snapshot(adapter.handle(request), api_version=api_version)
                _write(output_stream, {"v": api_version, "id": request_id, "ok": True, "result": result})
            except GuiApiError as error:
                _write(output_stream, {"v": api_version, "id": request_id, "ok": False, "error": error.code})
                if error.code in {"Protocol", "Limit", "Timeout", "DriverFailure", "Unavailable"}:
                    return 2
            except Exception:
                _write(output_stream, {"v": api_version, "id": request_id, "ok": False, "error": "DriverFailure"})
                return 2
        _write(output_stream, {"v": api_version, "id": 0, "ok": False, "error": "Limit"})
        return 2
    finally:
        if not closed:
            try:
                adapter.close()
            except Exception:
                pass
