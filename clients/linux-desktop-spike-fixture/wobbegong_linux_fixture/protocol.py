"""Canonical fixture data and strict frozen-protocol validation."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import struct
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final


FIXTURE_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/v1"
REPORT_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/report-v1"
PROTOCOL_ID: Final = "org.wobbegong.client-core-stdio/v1"
PROTOCOL_VERSION: Final = {"major": 1, "minor": 0}
FIXTURE_VERSION: Final = {"major": 1, "minor": 0}

MAX_FRAME_BYTES: Final = 65_536
MAX_JSON_DEPTH: Final = 8
MAX_STRING_BYTES: Final = 4_096
MAX_COLLECTION_ITEMS: Final = 128
MAX_OBJECT_KEYS: Final = 32
MAX_KEY_BYTES: Final = 64
MAX_INTEGER: Final = (1 << 63) - 1

RECOVERY_WARNING: Final = (
    "Synthetic fixture only: no recovery secret exists or is accepted."
)
STATUS: Final = {
    "experimental_linux_spike": True,
    "local_only": True,
    "network_io_available": False,
    "platform_supported": False,
    "stable_projection": False,
}
ROOMS: Final = (
    ("Synthetic general", 5),
    ("Synthetic accessibility", 2),
    ("Synthetic diagnostics", 0),
)
TIMELINE: Final = (
    (0, "status", "Synthetic local status row"),
    (1, "attachment", "Synthetic attachment metadata row"),
    (2, "retry_notice", "Synthetic retry-path announcement row"),
)
CONTRIBUTIONS: Final = (
    (
        "storage",
        "Storage contribution is explanatory only; no offer is created.",
    ),
    (
        "bandwidth",
        "Bandwidth contribution is explanatory only; no relay is opened.",
    ),
    (
        "compute",
        "Compute contribution is explanatory only; no work is accepted.",
    ),
)
NONCLAIMS: Final = (
    "accessibility_result",
    "framework_selection",
    "installable_package",
    "linux_platform_support",
    "performance_result",
    "production_security_result",
    "stable_schema_or_vector",
    "ui_or_display_result",
)

_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_FIXTURE_PATH = Path(__file__).resolve().parents[1] / "fixture.v1.json"


class FixtureError(RuntimeError):
    """One bounded error category that never retains hostile bytes."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _StrictJsonError(ValueError):
    pass


def _strict_pairs(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _StrictJsonError("duplicate")
        result[key] = value
    return result


def _reject_number(_encoded: str) -> Any:
    raise _StrictJsonError("number")


def _parse_integer(encoded: str) -> int:
    if encoded.startswith("-") or len(encoded) > 19:
        raise _StrictJsonError("integer")
    value = int(encoded, 10)
    if value > MAX_INTEGER:
        raise _StrictJsonError("integer")
    return value


def _validate_json_shape(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise _StrictJsonError("depth")
    if type(value) is bool:
        return
    if type(value) is int:
        if not 0 <= value <= MAX_INTEGER:
            raise _StrictJsonError("integer")
        return
    if isinstance(value, str):
        if "\x00" in value or len(value.encode("utf-8")) > MAX_STRING_BYTES:
            raise _StrictJsonError("string")
        return
    if isinstance(value, list):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise _StrictJsonError("array")
        for item in value:
            _validate_json_shape(item, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > MAX_OBJECT_KEYS:
            raise _StrictJsonError("object")
        for key, item in value.items():
            if (
                not isinstance(key, str)
                or len(key.encode("ascii", "ignore")) != len(key)
                or len(key) > MAX_KEY_BYTES
                or _KEY_RE.fullmatch(key) is None
            ):
                raise _StrictJsonError("key")
            _validate_json_shape(item, depth + 1)
        return
    raise _StrictJsonError("type")


def strict_json_loads(payload: bytes) -> dict[str, Any]:
    """Decode one bounded object while rejecting ambiguous JSON classes."""

    if not payload or len(payload) > MAX_FRAME_BYTES:
        raise FixtureError("InvalidJson")
    try:
        decoded = json.loads(
            payload.decode("utf-8", "strict"),
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_number,
            parse_float=_reject_number,
            parse_int=_parse_integer,
        )
        _validate_json_shape(decoded)
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        _StrictJsonError,
        RecursionError,
        ValueError,
    ):
        raise FixtureError("InvalidJson") from None
    if not isinstance(decoded, dict):
        raise FixtureError("InvalidJson")
    return decoded


def canonical_json_payload(value: Any) -> bytes:
    """Return the one canonical JSON payload encoding used by this fixture."""

    try:
        _validate_json_shape(value)
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError, _StrictJsonError):
        raise FixtureError("UnrepresentableJson") from None


def canonical_json_line(value: Any) -> bytes:
    """Return canonical JSON followed by exactly one line feed."""

    return canonical_json_payload(value) + b"\n"


def _profile(lock_state: str, approval: str) -> dict[str, Any]:
    return {
        "approval": approval,
        "lock_state": lock_state,
        "recovery_warning": RECOVERY_WARNING,
    }


def _locked_snapshot(approval: str) -> dict[str, Any]:
    return {"profile": _profile("locked", approval), "status": dict(STATUS)}


def _unlocked_snapshot() -> dict[str, Any]:
    return {
        "community_title": "Synthetic local community",
        "contributions": [
            {
                "enabled": False,
                "explanation": explanation,
                "resource": resource,
            }
            for resource, explanation in CONTRIBUTIONS
        ],
        "profile": _profile("unlocked", "approved"),
        "rooms": [
            {"title": title, "unread_count": unread_count}
            for title, unread_count in ROOMS
        ],
        "status": dict(STATUS),
        "timeline": [
            {"accessible_label": label, "kind": kind, "ordinal": ordinal}
            for ordinal, kind, label in TIMELINE
        ],
        "timeline_total": 10_000,
    }


def expected_fixture() -> dict[str, Any]:
    """Build the exact committed experimental fixture value."""

    steps: list[dict[str, Any]] = [
        {
            "arguments": {},
            "expect": {"ok": True, "result": {"status": dict(STATUS)}},
            "operation": "get_status",
            "sequence": 1,
        },
        {
            "arguments": {},
            "expect": {"ok": True, "result": _locked_snapshot("pending")},
            "operation": "create_profile",
            "sequence": 2,
        },
        {
            "arguments": {},
            "expect": {"ok": True, "result": _locked_snapshot("approved")},
            "operation": "approve_second_device",
            "sequence": 3,
        },
        {
            "arguments": {},
            "expect": {"ok": True, "result": _unlocked_snapshot()},
            "operation": "unlock_profile",
            "sequence": 4,
        },
    ]
    for sequence, resource in enumerate(("storage", "bandwidth", "compute"), 5):
        steps.append(
            {
                "arguments": {"resource": resource},
                "expect": {
                    "error": {"code": "MoratoriumActive", "moratorium": "both"},
                    "ok": False,
                },
                "operation": "verify_contribution_disabled",
                "sequence": sequence,
            }
        )
    steps.append(
        {
            "arguments": {},
            "expect": {"ok": True, "result": _locked_snapshot("approved")},
            "operation": "lock_profile",
            "sequence": 8,
        }
    )
    return {
        "bounds": {
            "frame_header_bytes": 4,
            "maximum_collection_items": MAX_COLLECTION_ITEMS,
            "maximum_frame_payload_bytes": MAX_FRAME_BYTES,
            "maximum_integer": MAX_INTEGER,
            "maximum_json_depth": MAX_JSON_DEPTH,
            "maximum_key_bytes": MAX_KEY_BYTES,
            "maximum_object_keys": MAX_OBJECT_KEYS,
            "maximum_string_bytes": MAX_STRING_BYTES,
            "minimum_frame_payload_bytes": 1,
        },
        "canonical_encoding": "utf-8-json-sorted-keys-no-insignificant-whitespace-lf",
        "classification": "experimental_local_synthetic_fixture",
        "fixture_id": FIXTURE_ID,
        "fixture_version": dict(FIXTURE_VERSION),
        "moratoria": {
            "crypto_economic": {
                "prohibits": "live_or_transferable_value_and_market_paths",
                "status": "active",
            },
            "independent": True,
            "wire_denial": "both",
            "workload_safety": {
                "prohibits": "external_arbitrary_or_private_workloads",
                "status": "active",
            },
        },
        "nonclaims": list(NONCLAIMS),
        "protocol": {
            "frame_byte_order": "big_endian",
            "protocol_id": PROTOCOL_ID,
            "version": dict(PROTOCOL_VERSION),
        },
        "steps": steps,
    }


def load_fixture_bytes(payload: bytes) -> dict[str, Any]:
    """Strictly validate both fixture value and canonical artifact bytes."""

    decoded = strict_json_loads(payload)
    expected = expected_fixture()
    if decoded != expected:
        raise FixtureError("FixtureMismatch")
    if payload != canonical_json_line(expected):
        raise FixtureError("NoncanonicalFixture")
    return decoded


def load_committed_fixture() -> tuple[dict[str, Any], str]:
    """Read and validate the repository-owned canonical fixture artifact."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(_FIXTURE_PATH, flags)
    except OSError:
        raise FixtureError("FixtureUnavailable") from None
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > MAX_FRAME_BYTES
        ):
            raise FixtureError("FixtureUnavailable")
        payload = bytearray()
        while len(payload) <= MAX_FRAME_BYTES:
            chunk = os.read(descriptor, min(16_384, MAX_FRAME_BYTES + 1 - len(payload)))
            if not chunk:
                break
            payload.extend(chunk)
        after = os.fstat(descriptor)
        if (
            len(payload) != before.st_size
            or len(payload) > MAX_FRAME_BYTES
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        ):
            raise FixtureError("FixtureUnavailable")
    except OSError:
        raise FixtureError("FixtureUnavailable") from None
    finally:
        os.close(descriptor)
    immutable_payload = bytes(payload)
    fixture = load_fixture_bytes(immutable_payload)
    return fixture, hashlib.sha256(immutable_payload).hexdigest()


def request_for_step(step: Mapping[str, Any]) -> dict[str, Any]:
    """Construct one exact frozen request envelope."""

    return {
        "arguments": copy.deepcopy(step["arguments"]),
        "operation": step["operation"],
        "protocol": PROTOCOL_ID,
        "request_id": step["sequence"],
        "version": dict(PROTOCOL_VERSION),
    }


def expected_response_for_step(step: Mapping[str, Any]) -> dict[str, Any]:
    """Construct one exact expected response envelope."""

    expected = step["expect"]
    response: dict[str, Any] = {
        "ok": expected["ok"],
        "protocol": PROTOCOL_ID,
        "request_id": step["sequence"],
        "version": dict(PROTOCOL_VERSION),
    }
    if expected["ok"]:
        response["result"] = copy.deepcopy(expected["result"])
    else:
        response["error"] = copy.deepcopy(expected["error"])
    return response


def validate_response(step: Mapping[str, Any], response: Mapping[str, Any]) -> None:
    """Reject any envelope, projection, redaction, or denial drift."""

    # Ordinary Python equality aliases booleans and integers (`True == 1` and
    # `False == 0`). Compare canonical, shape-checked encodings so a host
    # cannot type-confuse an `ok`, version, count, or `enabled` field while
    # still comparing equal to the frozen oracle.
    try:
        actual = canonical_json_payload(response)
        expected = canonical_json_payload(expected_response_for_step(step))
    except FixtureError:
        raise FixtureError("ResponseMismatch") from None
    if actual != expected:
        raise FixtureError("ResponseMismatch")


def frame_payload(payload: bytes) -> bytes:
    """Frame one bounded nonempty payload using unsigned u32 big endian."""

    if not payload or len(payload) > MAX_FRAME_BYTES:
        raise FixtureError("FrameBound")
    return struct.pack(">I", len(payload)) + payload
