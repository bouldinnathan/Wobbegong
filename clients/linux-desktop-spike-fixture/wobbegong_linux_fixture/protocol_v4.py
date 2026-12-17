"""Strict oracle for the isolated synthetic response-view v4 fixture."""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Mapping
from typing import Any, Final

from .protocol import FixtureError, canonical_json_payload
from .protocol_v3 import expected_fixture_v3

PROTOCOL_V4_ID: Final = "org.wobbegong.client-core-stdio/v4"
PROTOCOL_V4_VERSION: Final = {"major": 4, "minor": 0}
FIXTURE_V4_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/v4"
REPORT_V4_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/report-v4"
FIXTURE_V4_VERSION: Final = {"major": 4, "minor": 0}
NONCLAIMS_V4: Final = (
    "accessibility_result", "framework_selection", "installable_package",
    "linux_platform_support", "process_sandbox_or_descendant_containment",
    "production_common_vertical_slice", "production_security_result",
    "real_attachment_io_or_transfer", "real_message_composition_or_send",
    "native_lifecycle_join", "secure_ipc_or_global_reference_uniqueness",
    "stable_schema_or_vector",
    "ui_or_display_result",
)
INVALIDATES = frozenset({
    "unlock_profile", "lock_profile", "select_room", "start_attachment",
    "advance_attachment", "cancel_attachment", "retry_attachment",
    "invalidate_views",
})


def _step(sequence: int, operation: str, arguments: Mapping[str, Any], *, result=None,
          error=None) -> dict[str, Any]:
    value: dict[str, Any] = {"arguments": dict(arguments), "operation": operation,
                             "sequence": sequence}
    if error is None:
        value.update(ok=True, result=copy.deepcopy(result or {}))
    else:
        value.update(ok=False, error=copy.deepcopy(error))
    return value


def expected_fixture_v4() -> dict[str, Any]:
    """Build a fixed under-100-command v4 trace, never from caller input."""
    old = expected_fixture_v3()["steps"]
    operations: list[dict[str, Any]] = []
    # Keep the v3 state setup through the first active attachment.
    operations.extend(copy.deepcopy(old[:7]))
    operations.extend([
        _step(0, "capture_attachment_view", {}, result={"view": {"view_id": 0}}),
        _step(0, "consume_attachment_view", {"view_id": 0},
              result=copy.deepcopy(old[6]["result"])),
        _step(0, "consume_attachment_view", {"view_id": 0}, error={"code": "StaleView"}),
        _step(0, "capture_attachment_view", {}, result={"view": {"view_id": 0}}),
        _step(0, "release_attachment_view", {"view_id": 0}, result={"released": True}),
        _step(0, "release_attachment_view", {"view_id": 0}, error={"code": "StaleView"}),
        _step(0, "capture_attachment_view", {}, result={"view": {"view_id": 0}}),
        _step(0, "invalidate_views", {}, result={"invalidated": True}),
        _step(0, "consume_attachment_view", {"view_id": 0}, error={"code": "StaleView"}),
    ])
    # Eight live tickets, a ninth refusal, then release all eight.
    for _ in range(8):
        operations.append(_step(0, "capture_attachment_view", {}, result={"view": {"view_id": 0}}))
    operations.append(_step(0, "capture_attachment_view", {}, error={"code": "ViewCapacityExceeded"}))
    for view_id in range(1, 9):
        operations.append(_step(0, "release_attachment_view", {"view_id": view_id}, result={"released": True}))
    # Remaining v3 trace, with views around every invalidating attachment cut.
    for item in old[7:]:
        if item["operation"] in {"advance_attachment", "cancel_attachment", "retry_attachment", "lock_profile"}:
            operations.append(_step(0, "capture_attachment_view", {}, result={"view": {"view_id": 0}}))
        operations.append(copy.deepcopy(item))
        if item["operation"] in {"advance_attachment", "cancel_attachment", "retry_attachment", "lock_profile"}:
            operations.append(_step(0, "consume_attachment_view", {"view_id": 0}, error={"code": "StaleView"}))
        if item["operation"] == "lock_profile":
            operations.append(_step(0, "capture_attachment_view", {}, error={"code": "ProfileLocked"}))
        if item["operation"] == "select_room":
            operations.append(_step(0, "capture_attachment_view", {}, error={"code": "AttachmentRequestRequired"}))
    # Replace placeholder IDs, and retain the exact v3 state/result semantics.
    captures: list[int] = []
    for sequence, item in enumerate(operations, 1):
        item["sequence"] = sequence
        if item["operation"] == "capture_attachment_view" and item["ok"]:
            item["result"]["view"]["view_id"] = sequence
            captures.append(sequence)
        if item["operation"] in {"consume_attachment_view", "release_attachment_view"}:
            # Placeholder zero means the immediately preceding capture; explicit
            # eight-slot releases are repaired from their fixed capture range.
            if item["arguments"]["view_id"] == 0:
                item["arguments"]["view_id"] = captures[-1]
            elif item["sequence"] >= 17 and item["arguments"]["view_id"] <= 8:
                item["arguments"]["view_id"] = captures[-8 + item["arguments"]["view_id"] - 1]
    return {
        "bounds": {"maximum_frame_payload_bytes": 65_536, "maximum_json_depth": 8,
                   "maximum_pending_views": 8, "maximum_view_lifetime_ms": 5_000},
        "canonical_encoding": "utf-8-json-sorted-keys-no-insignificant-whitespace-lf",
        "classification": "experimental_local_synthetic_response_view_fixture",
        "fixture_id": FIXTURE_V4_ID, "fixture_version": dict(FIXTURE_V4_VERSION),
        "moratoria": copy.deepcopy(expected_fixture_v3()["moratoria"]),
        "nonclaims": list(NONCLAIMS_V4),
        "protocol": {"frame_byte_order": "big_endian", "protocol_id": PROTOCOL_V4_ID,
                     "version": dict(PROTOCOL_V4_VERSION)},
        "steps": operations,
    }


def _response_for(step: Mapping[str, Any], generation: int) -> dict[str, Any]:
    response = {"ok": step["ok"], "protocol": PROTOCOL_V4_ID,
                "request_id": step["sequence"], "version": dict(PROTOCOL_V4_VERSION),
                "view_generation": generation}
    if step["ok"]:
        response["result"] = copy.deepcopy(step["result"])
    else:
        response["error"] = copy.deepcopy(step["error"])
    return response


def request_for_v4_step(step: Mapping[str, Any]) -> dict[str, Any]:
    return {"arguments": copy.deepcopy(step["arguments"]), "operation": step["operation"],
            "protocol": PROTOCOL_V4_ID, "request_id": step["sequence"],
            "version": dict(PROTOCOL_V4_VERSION)}


def expected_v4_response_for_step(step: Mapping[str, Any], generation: int) -> dict[str, Any]:
    return _response_for(step, generation)


def load_fixture_v4_bytes(payload: bytes) -> dict[str, Any]:
    from .protocol import strict_json_loads, canonical_json_line
    decoded = strict_json_loads(payload)
    expected = expected_fixture_v4()
    if canonical_json_payload(decoded) != canonical_json_payload(expected):
        raise FixtureError("FixtureMismatch")
    if payload != canonical_json_line(expected):
        raise FixtureError("NoncanonicalFixture")
    return decoded


def load_fixed_fixture_v4() -> tuple[dict[str, Any], str]:
    from .protocol import canonical_json_line
    payload = canonical_json_line(expected_fixture_v4())
    return expected_fixture_v4(), hashlib.sha256(payload).hexdigest()


def validate_v4_response(step: Mapping[str, Any], response: Mapping[str, Any]) -> None:
    generation = 1
    for prior in expected_fixture_v4()["steps"]:
        if prior["sequence"] > step["sequence"]:
            break
        if prior["operation"] in INVALIDATES:
            generation += 1
    if canonical_json_payload(response) != canonical_json_payload(
        expected_v4_response_for_step(step, generation)
    ):
        raise FixtureError("ResponseMismatch")
