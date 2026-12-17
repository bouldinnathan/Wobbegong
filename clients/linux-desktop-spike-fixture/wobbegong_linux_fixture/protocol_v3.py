"""Strict oracle for the isolated synthetic composer/attachment v3 fixture."""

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


FIXTURE_V3_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/v3"
REPORT_V3_ID: Final = "org.wobbegong.linux-desktop-spike-fixture/report-v3"
PROTOCOL_V3_ID: Final = "org.wobbegong.client-core-stdio/v3"
PROTOCOL_V3_VERSION: Final = {"major": 3, "minor": 0}
FIXTURE_V3_VERSION: Final = {"major": 3, "minor": 0}

NONCLAIMS_V3: Final = (
    "accessibility_result",
    "framework_selection",
    "installable_package",
    "linux_platform_support",
    "performance_result",
    "process_sandbox_or_descendant_containment",
    "production_common_vertical_slice",
    "production_security_result",
    "real_attachment_io_or_transfer",
    "real_message_composition_or_send",
    "stable_schema_or_vector",
    "ui_or_display_result",
)

_FIXTURE_V3_PATH = Path(__file__).resolve().parents[1] / "fixture.v3.json"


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
    timeline = (
        ("Synthetic local status row", "status"),
        ("Synthetic attachment metadata row", "attachment"),
        ("Synthetic retry-path announcement row", "retry_notice"),
    )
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
            for ordinal, (label, kind) in enumerate(timeline)
        ],
        "timeline_total": 10_000,
    }


def _attachment(kind: str, state: Mapping[str, Any]) -> dict[str, Any]:
    if kind == "synthetic-image-metadata":
        display_name = "synthetic-image-metadata.bin"
        media_type = "image"
        declared_size_bytes = 32_768
    elif kind == "synthetic-document-metadata":
        display_name = "synthetic-document-metadata.bin"
        media_type = "document"
        declared_size_bytes = 65_536
    else:
        raise AssertionError("fixture attachment kind must remain closed")
    return {
        "declared_size_bytes": declared_size_bytes,
        "display_name": display_name,
        "kind": kind,
        "media_type": media_type,
        "state": copy.deepcopy(dict(state)),
    }


def _attachment_result(kind: str, state: Mapping[str, Any]) -> dict[str, Any]:
    return {"attachment": _attachment(kind, state)}


def _success(
    sequence: int,
    operation: str,
    arguments: Mapping[str, Any],
    result: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "arguments": copy.deepcopy(dict(arguments)),
        "ok": True,
        "operation": operation,
        "result": copy.deepcopy(dict(result)),
        "sequence": sequence,
    }


def _error(
    sequence: int,
    operation: str,
    arguments: Mapping[str, Any],
    code: str,
) -> dict[str, Any]:
    return {
        "arguments": copy.deepcopy(dict(arguments)),
        "error": {"code": code},
        "ok": False,
        "operation": operation,
        "sequence": sequence,
    }


def expected_fixture_v3() -> dict[str, Any]:
    """Build the exact committed local-only v3 transcript."""

    image = "synthetic-image-metadata"
    document = "synthetic-document-metadata"
    queued = {"status": "queued"}
    cancelled = {"reason": "user", "status": "cancelled"}
    failed = {
        "code": "synthetic-transient",
        "retryable": True,
        "status": "failed",
    }
    ready = {"status": "ready"}

    steps: list[dict[str, Any]] = [
        _success(1, "get_status", {}, {"status": dict(STATUS)}),
        _success(2, "create_profile", {}, _locked_snapshot("pending")),
        _success(3, "approve_second_device", {}, _locked_snapshot("approved")),
        _success(4, "unlock_profile", {}, _unlocked_snapshot()),
        _success(
            5,
            "select_room",
            {"room": "synthetic-general"},
            {
                "selected_room": {
                    "selector": "synthetic-general",
                    "title": "Synthetic general",
                    "unread_count": 5,
                }
            },
        ),
        _success(
            6,
            "composer_preview",
            {
                "attachments": [image, document],
                "template": "accessibility-check",
            },
            {
                "composer": {
                    "attachments": [
                        _attachment(image, queued),
                        _attachment(document, queued),
                    ],
                    "room": "synthetic-general",
                    "template": "accessibility-check",
                }
            },
        ),
        _success(
            7,
            "start_attachment",
            {"attachment": image, "completion": "succeed"},
            _attachment_result(image, queued),
        ),
        _success(
            8,
            "advance_attachment",
            {},
            _attachment_result(
                image, {"progress_basis_points": 2_500, "status": "in-progress"}
            ),
        ),
        _success(
            9,
            "get_attachment",
            {},
            _attachment_result(
                image, {"progress_basis_points": 2_500, "status": "in-progress"}
            ),
        ),
        _success(10, "cancel_attachment", {}, _attachment_result(image, cancelled)),
        _success(11, "get_attachment", {}, _attachment_result(image, cancelled)),
        _success(
            12,
            "composer_preview",
            {"attachments": [document], "template": "retry-path-check"},
            {
                "composer": {
                    "attachments": [_attachment(document, queued)],
                    "room": "synthetic-general",
                    "template": "retry-path-check",
                }
            },
        ),
        _success(
            13,
            "start_attachment",
            {"attachment": document, "completion": "retryable-failure"},
            _attachment_result(document, queued),
        ),
    ]
    for sequence, progress in ((14, 2_500), (15, 5_000), (16, 7_500)):
        steps.append(
            _success(
                sequence,
                "advance_attachment",
                {},
                _attachment_result(
                    document,
                    {"progress_basis_points": progress, "status": "in-progress"},
                ),
            )
        )
    steps.extend(
        [
            _success(
                17,
                "advance_attachment",
                {},
                _attachment_result(document, failed),
            ),
            _success(18, "get_attachment", {}, _attachment_result(document, failed)),
            _success(19, "retry_attachment", {}, _attachment_result(document, queued)),
            _success(20, "get_attachment", {}, _attachment_result(document, queued)),
        ]
    )
    for sequence, state in (
        (21, {"progress_basis_points": 2_500, "status": "in-progress"}),
        (22, {"progress_basis_points": 5_000, "status": "in-progress"}),
        (23, {"progress_basis_points": 7_500, "status": "in-progress"}),
        (24, ready),
    ):
        steps.append(
            _success(
                sequence,
                "advance_attachment",
                {},
                _attachment_result(document, state),
            )
        )
    steps.append(_success(25, "get_attachment", {}, _attachment_result(document, ready)))
    for sequence, resource in enumerate(("storage", "bandwidth", "compute"), 26):
        steps.append(
            {
                "arguments": {"resource": resource},
                "error": {"code": "MoratoriumActive", "moratorium": "both"},
                "ok": False,
                "operation": "verify_contribution_disabled",
                "sequence": sequence,
            }
        )
    steps.extend(
        [
            _success(29, "lock_profile", {}, _locked_snapshot("approved")),
            _error(30, "get_attachment", {}, "ProfileLocked"),
            _error(
                31,
                "composer_preview",
                {"attachments": [image], "template": "status-check"},
                "ProfileLocked",
            ),
            _success(32, "unlock_profile", {}, _unlocked_snapshot()),
            _error(
                33,
                "composer_preview",
                {"attachments": [image], "template": "status-check"},
                "RoomSelectionRequired",
            ),
            _success(
                34,
                "select_room",
                {"room": "synthetic-accessibility"},
                {
                    "selected_room": {
                        "selector": "synthetic-accessibility",
                        "title": "Synthetic accessibility",
                        "unread_count": 2,
                    }
                },
            ),
            _error(35, "get_attachment", {}, "AttachmentRequestRequired"),
            _success(
                36,
                "composer_preview",
                {"attachments": [], "template": "status-check"},
                {
                    "composer": {
                        "attachments": [],
                        "room": "synthetic-accessibility",
                        "template": "status-check",
                    }
                },
            ),
        ]
    )
    return {
        "bounds": {
            "frame_header_bytes": 4,
            "maximum_collection_items": MAX_COLLECTION_ITEMS,
            "maximum_composer_attachments": 4,
            "maximum_frame_payload_bytes": MAX_FRAME_BYTES,
            "maximum_integer": MAX_INTEGER,
            "maximum_json_depth": MAX_JSON_DEPTH,
            "maximum_key_bytes": MAX_KEY_BYTES,
            "maximum_object_keys": MAX_OBJECT_KEYS,
            "maximum_string_bytes": MAX_STRING_BYTES,
            "minimum_frame_payload_bytes": 1,
            "progress_step_basis_points": 2_500,
        },
        "canonical_encoding": "utf-8-json-sorted-keys-no-insignificant-whitespace-lf",
        "classification": "experimental_local_synthetic_composer_attachment_fixture",
        "fixture_id": FIXTURE_V3_ID,
        "fixture_version": dict(FIXTURE_V3_VERSION),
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
        "nonclaims": list(NONCLAIMS_V3),
        "protocol": {
            "frame_byte_order": "big_endian",
            "protocol_id": PROTOCOL_V3_ID,
            "version": dict(PROTOCOL_V3_VERSION),
        },
        "steps": steps,
    }


def load_fixture_v3_bytes(payload: bytes) -> dict[str, Any]:
    """Strictly validate both the v3 fixture value and canonical bytes."""

    decoded = strict_json_loads(payload)
    expected = expected_fixture_v3()
    if canonical_json_payload(decoded) != canonical_json_payload(expected):
        raise FixtureError("FixtureMismatch")
    if payload != canonical_json_line(expected):
        raise FixtureError("NoncanonicalFixture")
    return decoded


def load_committed_fixture_v3() -> tuple[dict[str, Any], str]:
    """Boundedly read the no-follow, repository-owned v3 artifact."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(_FIXTURE_V3_PATH, flags)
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
    fixture = load_fixture_v3_bytes(immutable_payload)
    return fixture, hashlib.sha256(immutable_payload).hexdigest()


def request_for_v3_step(step: Mapping[str, Any]) -> dict[str, Any]:
    """Construct one exact v3 request envelope."""

    return {
        "arguments": copy.deepcopy(step["arguments"]),
        "operation": step["operation"],
        "protocol": PROTOCOL_V3_ID,
        "request_id": step["sequence"],
        "version": dict(PROTOCOL_V3_VERSION),
    }


def expected_v3_response_for_step(step: Mapping[str, Any]) -> dict[str, Any]:
    """Construct the exact v3 response envelope for one committed step."""

    response: dict[str, Any] = {
        "ok": step["ok"],
        "protocol": PROTOCOL_V3_ID,
        "request_id": step["sequence"],
        "version": dict(PROTOCOL_V3_VERSION),
    }
    if step["ok"]:
        response["result"] = copy.deepcopy(step["result"])
    else:
        response["error"] = copy.deepcopy(step["error"])
    return response


def validate_v3_response(
    step: Mapping[str, Any], response: Mapping[str, Any]
) -> None:
    """Reject every envelope, lifecycle, metadata, or redaction drift."""

    try:
        actual = canonical_json_payload(response)
        expected = canonical_json_payload(expected_v3_response_for_step(step))
    except FixtureError:
        raise FixtureError("ResponseMismatch") from None
    if actual != expected:
        raise FixtureError("ResponseMismatch")
