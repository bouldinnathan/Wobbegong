"""Strict oracle for the isolated synthetic room-browsing v2 fixture."""

from __future__ import annotations

import copy
import hashlib
import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from .protocol import (
    CONTRIBUTIONS,
    MAX_COLLECTION_ITEMS,
    MAX_FRAME_BYTES,
    MAX_INTEGER,
    MAX_JSON_DEPTH,
    MAX_KEY_BYTES,
    MAX_OBJECT_KEYS,
    MAX_STRING_BYTES,
    RECOVERY_WARNING,
    ROOMS,
    STATUS,
    FixtureError,
    canonical_json_line,
    canonical_json_payload,
    strict_json_loads,
)


FIXTURE_V2_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/v2"
REPORT_V2_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/report-v2"
PROTOCOL_V2_ID: Final = "org.wobbegong.client-core-stdio/v2"
PROTOCOL_V2_VERSION: Final = {"major": 2, "minor": 0}
FIXTURE_V2_VERSION: Final = {"major": 2, "minor": 0}

ROOM_SELECTORS: Final = (
    "synthetic-general",
    "synthetic-accessibility",
    "synthetic-diagnostics",
)
TIMELINE_KINDS: Final = ("status", "attachment", "retry_notice")
TIMELINE_LABELS: Final = (
    "Synthetic local status row",
    "Synthetic attachment metadata row",
    "Synthetic retry-path announcement row",
)
TIMELINE_TOTAL: Final = 10_000
TIMELINE_PAGE_COUNT: Final = 64
SEARCH_RESULT_COUNT: Final = 20
NONCLAIMS_V2: Final = (
    "accessibility_result",
    "framework_selection",
    "full_common_vertical_slice",
    "installable_package",
    "linux_platform_support",
    "performance_result",
    "process_sandbox_or_descendant_containment",
    "production_security_result",
    "stable_schema_or_vector",
    "ui_or_display_result",
)

_FIXTURE_V2_PATH = Path(__file__).resolve().parents[1] / "fixture.v2.json"


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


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
        "timeline": [_timeline_item(ordinal) for ordinal in range(3)],
        "timeline_total": TIMELINE_TOTAL,
    }


def _timeline_item(ordinal: int) -> dict[str, Any]:
    index = ordinal % len(TIMELINE_KINDS)
    return {
        "accessible_label": TIMELINE_LABELS[index],
        "kind": TIMELINE_KINDS[index],
        "ordinal": ordinal,
    }


def _page(start: int) -> dict[str, Any]:
    end = start + TIMELINE_PAGE_COUNT
    return {
        "page": {
            "has_more": end < TIMELINE_TOTAL,
            "items": [_timeline_item(ordinal) for ordinal in range(start, end)],
            "next_start": end,
            "total_items": TIMELINE_TOTAL,
        }
    }


def _search() -> dict[str, Any]:
    return {
        "search": {
            "items": [_timeline_item(1 + 3 * index) for index in range(SEARCH_RESULT_COUNT)],
            "truncated": True,
        }
    }


def expected_fixture_v2() -> dict[str, Any]:
    """Build the exact committed experimental v2 transcript."""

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
        {
            "arguments": {"room": "synthetic-general"},
            "expect": {
                "ok": True,
                "result": {
                    "selected_room": {
                        "selector": "synthetic-general",
                        "title": "Synthetic general",
                        "unread_count": 5,
                    }
                },
            },
            "operation": "select_room",
            "sequence": 5,
        },
        {
            "arguments": {"count": TIMELINE_PAGE_COUNT, "start": 0},
            "expect": {"ok": True, "result": _page(0)},
            "operation": "timeline_page",
            "sequence": 6,
        },
        {
            "arguments": {"count": TIMELINE_PAGE_COUNT, "start": 64},
            "expect": {"ok": True, "result": _page(64)},
            "operation": "timeline_page",
            "sequence": 7,
        },
        {
            "arguments": {"maximum_results": SEARCH_RESULT_COUNT, "term": "attachment"},
            "expect": {"ok": True, "result": _search()},
            "operation": "search_room",
            "sequence": 8,
        },
        {
            "arguments": {},
            "expect": {
                "ok": True,
                "result": {
                    "unread": {
                        "rooms": [
                            {"selector": "synthetic-general", "unread_count": 0},
                            {
                                "selector": "synthetic-accessibility",
                                "unread_count": 2,
                            },
                            {
                                "selector": "synthetic-diagnostics",
                                "unread_count": 0,
                            },
                        ],
                        "total_unread": 2,
                    }
                },
            },
            "operation": "mark_room_read",
            "sequence": 9,
        },
    ]
    for sequence, resource in enumerate(("storage", "bandwidth", "compute"), 10):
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
    steps.extend(
        [
            {
                "arguments": {},
                "expect": {"ok": True, "result": _locked_snapshot("approved")},
                "operation": "lock_profile",
                "sequence": 13,
            },
            {
                "arguments": {"count": TIMELINE_PAGE_COUNT, "start": 0},
                "expect": {"error": {"code": "ProfileLocked"}, "ok": False},
                "operation": "timeline_page",
                "sequence": 14,
            },
        ]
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
        "classification": "experimental_local_synthetic_room_browsing_fixture",
        "fixture_id": FIXTURE_V2_ID,
        "fixture_version": dict(FIXTURE_V2_VERSION),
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
        "nonclaims": list(NONCLAIMS_V2),
        "protocol": {
            "frame_byte_order": "big_endian",
            "protocol_id": PROTOCOL_V2_ID,
            "version": dict(PROTOCOL_V2_VERSION),
        },
        "steps": steps,
    }


def load_fixture_v2_bytes(payload: bytes) -> dict[str, Any]:
    """Strictly validate both the v2 fixture value and canonical bytes."""

    decoded = strict_json_loads(payload)
    expected = expected_fixture_v2()
    if canonical_json_payload(decoded) != canonical_json_payload(expected):
        raise FixtureError("FixtureMismatch")
    if payload != canonical_json_line(expected):
        raise FixtureError("NoncanonicalFixture")
    return decoded


def load_committed_fixture_v2() -> tuple[dict[str, Any], str]:
    """Boundedly read the no-follow, repository-owned v2 artifact."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(_FIXTURE_V2_PATH, flags)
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
        if len(payload) != before.st_size or len(payload) > MAX_FRAME_BYTES:
            raise FixtureError("FixtureUnavailable")
        if _file_identity(before) != _file_identity(after):
            raise FixtureError("FixtureUnavailable")
    except OSError:
        raise FixtureError("FixtureUnavailable") from None
    finally:
        os.close(descriptor)
    immutable_payload = bytes(payload)
    fixture = load_fixture_v2_bytes(immutable_payload)
    return fixture, hashlib.sha256(immutable_payload).hexdigest()


def request_for_v2_step(step: Mapping[str, Any]) -> dict[str, Any]:
    """Construct one exact v2 request envelope."""

    return {
        "arguments": copy.deepcopy(step["arguments"]),
        "operation": step["operation"],
        "protocol": PROTOCOL_V2_ID,
        "request_id": step["sequence"],
        "version": dict(PROTOCOL_V2_VERSION),
    }


def expected_v2_response_for_step(step: Mapping[str, Any]) -> dict[str, Any]:
    """Construct the exact v2 response envelope for one committed step."""

    expected = step["expect"]
    response: dict[str, Any] = {
        "ok": expected["ok"],
        "protocol": PROTOCOL_V2_ID,
        "request_id": step["sequence"],
        "version": dict(PROTOCOL_V2_VERSION),
    }
    if expected["ok"]:
        response["result"] = copy.deepcopy(expected["result"])
    else:
        response["error"] = copy.deepcopy(expected["error"])
    return response


def validate_v2_response(
    step: Mapping[str, Any], response: Mapping[str, Any]
) -> None:
    """Reject every typed envelope, room projection, or redaction drift."""

    try:
        actual = canonical_json_payload(response)
        expected = canonical_json_payload(expected_v2_response_for_step(step))
    except FixtureError:
        raise FixtureError("ResponseMismatch") from None
    if actual != expected:
        raise FixtureError("ResponseMismatch")
