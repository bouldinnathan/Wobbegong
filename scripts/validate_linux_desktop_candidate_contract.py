#!/usr/bin/env python3
"""Validate the frozen experimental Linux candidate-slice contract offline."""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CONTRACT_RELATIVE_PATH = Path(
    "clients/linux-desktop-candidate-contract/contract.v1.json"
)
MAX_CONTRACT_BYTES = 64 * 1024
MAX_JSON_DEPTH = 32
MAX_JSON_NODES = 2_000
EXPECTED_SHA256 = (
    "c179df9e55d73b671480825437c1f92bf10c0f9aebe3897874520b0239a896d2"
)

BOUNDARY_INVARIANTS = [
    "explicit_representation_and_abi",
    "unambiguous_ownership",
    "no_cross_language_unwind",
    "bounded_asynchronous_work",
    "fail_closed_versioning",
    "secret_confinement_with_honest_os_limits",
    "auditable_unsafe_surface",
]
CANDIDATE_PATHS = [
    {"path_id": "flutter_generated_bridge", "role": "serious_candidate_path"},
    {"path_id": "gtk4_gtk_rs", "role": "required_gtk_control"},
    {"path_id": "native_kmp_compose", "role": "serious_candidate_path"},
    {"path_id": "qt_quick_cxx_qt", "role": "serious_candidate_path"},
    {"path_id": "slint_rust", "role": "serious_candidate_path"},
    {"path_id": "tauri2", "role": "serious_candidate_path"},
]
EVIDENCE_OUTPUTS = [
    "accessibility_task_record",
    "boundary_safety_report",
    "build_recipe",
    "candidate_source",
    "dependency_and_license_inventory",
    "dependency_lock",
    "displayed_functional_trace",
    "native_integration_record",
    "package_lifecycle_record",
    "per_architecture_abi_manifest",
    "toolchain_manifest",
]
PLATFORM_ORDER = [
    "linux-desktop",
    "grapheneos-no-google",
    "android",
    "apple",
]
SECTIONS = [
    {
        "required_capabilities": [
            "audio_device_change",
            "bounded_synthetic_video_preview",
            "call_controls",
            "screen_share_portal_cancel",
            "screen_share_portal_select",
        ],
        "section_id": "calls_and_portal_media_controls",
    },
    {
        "required_capabilities": [
            "bandwidth_limit_explanation",
            "compute_limit_explanation",
            "no_live_offer_reward_wallet_bid_or_workload",
            "storage_limit_explanation",
        ],
        "section_id": "contribution_explanations_with_both_moratoria",
    },
    {
        "required_capabilities": [
            "crash_recovery",
            "local_service_status",
            "privacy_preserving_diagnostics_export",
            "visible_unsupported_capability",
        ],
        "section_id": "local_service_diagnostics_and_recovery",
    },
    {
        "required_capabilities": [
            "accessible_error_retry",
            "attachment_cancel",
            "attachment_picker",
            "attachment_progress",
            "community_navigation",
            "composer",
            "large_virtualized_timeline",
            "room_navigation",
            "search",
            "unread_state",
        ],
        "section_id": "navigation_timeline_search_and_composer",
    },
    {
        "required_capabilities": [
            "core_adapter_version_mismatch",
            "deep_link_routing",
            "local_database_migration",
            "notification_action",
            "offline_restart",
            "protocol_handler_rejection",
        ],
        "section_id": "notification_deep_link_offline_migration_and_mismatch",
    },
    {
        "required_capabilities": [
            "first_run_profile_creation",
            "locked_state",
            "recovery_warning",
            "simulated_second_device_approval",
            "unlocked_state",
        ],
        "section_id": "profile_lock_recovery_and_device_approval",
    },
]

EXPECTED_CONTRACT: dict[str, Any] = {
    "boundary_invariants": BOUNDARY_INVARIANTS,
    "candidate_paths": CANDIDATE_PATHS,
    "classification": (
        "experimental_linux_desktop_candidate_vertical_slice_contract"
    ),
    "completion_rule": {
        "all_active_candidates_use_identical_sections": True,
        "gtk_control_required": True,
        "minimum_materially_different_serious_candidates": 3,
        "omitted_path_requires": "reproducible_hard_gate_failure",
    },
    "contract_id": "org.wobbegong.client.linux-desktop-candidate-slice/v1",
    "contract_version": {"major": 1, "minor": 0},
    "evidence_outputs": EVIDENCE_OUTPUTS,
    "input_policy": {
        "allowed": [
            "fixed_local_synthetic_events",
            "fixed_local_synthetic_media_controls",
            "prerecorded_candidate_neutral_trace",
        ],
        "prohibited": [
            "anonymous_external_jobs",
            "external_network_peers",
            "private_models",
            "real_conversation_content",
            "real_identity_keys",
            "requester_supplied_code",
            "token_value",
        ],
    },
    "moratoria": {
        "crypto-economic": {
            "required_effect": "MoratoriumActive",
            "status": "active",
        },
        "workload-safety": {
            "required_effect": "MoratoriumActive",
            "status": "active",
        },
    },
    "nonclaims": [
        "framework_selection",
        "installable_client",
        "linux_support",
        "measurement_collection_readiness",
        "production_security",
        "stable_api_or_wire_schema",
    ],
    "platform": {
        "active": "linux-desktop",
        "delivery_order": PLATFORM_ORDER,
        "later_platform_native_work": "prohibited_until_prior_exit_gate",
    },
    "sections": SECTIONS,
    "state": "fixture_contract_only",
}


class ContractParseError(ValueError):
    """Raised for a bounded or non-strict JSON parse failure."""


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ContractParseError(f"duplicate JSON object key: {key}")
        value[key] = item
    return value


def _reject_constant(value: str) -> None:
    raise ContractParseError(f"non-standard JSON numeric constant: {value}")


def _reject_float(value: str) -> None:
    raise ContractParseError(f"floating-point JSON number is forbidden: {value}")


def _parse_integer(value: str) -> int:
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > 128:
        raise ContractParseError("JSON integer exceeds the 128-digit limit")
    return int(value)


def _bounded_shape(value: Any, *, depth: int = 0) -> int:
    if depth > MAX_JSON_DEPTH:
        raise ContractParseError(
            f"JSON nesting exceeds the {MAX_JSON_DEPTH}-level limit"
        )
    count = 1
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ContractParseError("JSON object key is not text")
            count += _bounded_shape(item, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            count += _bounded_shape(item, depth=depth + 1)
    if count > MAX_JSON_NODES:
        raise ContractParseError(
            f"JSON node count exceeds the {MAX_JSON_NODES}-node limit"
        )
    return count


def parse_contract_bytes(raw: bytes) -> dict[str, Any]:
    if not raw:
        raise ContractParseError("contract is empty")
    if len(raw) > MAX_CONTRACT_BYTES:
        raise ContractParseError(
            f"contract size exceeds the {MAX_CONTRACT_BYTES}-byte limit"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ContractParseError(f"contract is not UTF-8: {error}") from error
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
            parse_int=_parse_integer,
        )
    except (json.JSONDecodeError, ContractParseError) as error:
        raise ContractParseError(f"invalid strict JSON: {error}") from error
    _bounded_shape(value)
    if not isinstance(value, dict):
        raise ContractParseError("contract root must be an object")
    return value


def _compare(expected: Any, actual: Any, where: str, errors: list[str]) -> None:
    if type(actual) is not type(expected):
        errors.append(
            f"{where}: expected {type(expected).__name__}, "
            f"got {type(actual).__name__}"
        )
        return
    if isinstance(expected, dict):
        expected_keys = set(expected)
        actual_keys = set(actual)
        for key in sorted(expected_keys - actual_keys):
            errors.append(f"{where}: missing key {key!r}")
        for key in sorted(actual_keys - expected_keys):
            errors.append(f"{where}: unknown key {key!r}")
        for key in sorted(expected_keys & actual_keys):
            _compare(expected[key], actual[key], f"{where}.{key}", errors)
        return
    if isinstance(expected, list):
        if len(actual) != len(expected):
            errors.append(
                f"{where}: expected {len(expected)} items, got {len(actual)}"
            )
        for index, (expected_item, actual_item) in enumerate(
            zip(expected, actual)
        ):
            _compare(expected_item, actual_item, f"{where}[{index}]", errors)
        return
    if actual != expected:
        errors.append(f"{where}: expected {expected!r}, got {actual!r}")


def canonical_contract_bytes(document: dict[str, Any]) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def validate_candidate_contract(
    repository: Path = ROOT,
    relative_path: Path = CONTRACT_RELATIVE_PATH,
) -> list[str]:
    errors: list[str] = []
    path = repository / relative_path
    try:
        metadata = path.lstat()
    except OSError as error:
        return [f"{relative_path}: cannot inspect contract: {error}"]
    if stat.S_ISLNK(metadata.st_mode):
        return [f"{relative_path}: symbolic links are forbidden"]
    if not stat.S_ISREG(metadata.st_mode):
        return [f"{relative_path}: contract must be a regular file"]
    try:
        raw = path.read_bytes()
        document = parse_contract_bytes(raw)
    except (OSError, ContractParseError) as error:
        return [f"{relative_path}: {error}"]

    _compare(EXPECTED_CONTRACT, document, "$", errors)
    canonical = canonical_contract_bytes(document)
    if raw != canonical:
        errors.append("$: bytes are not canonical sorted two-space JSON")
    digest = hashlib.sha256(raw).hexdigest()
    if repository == ROOT and relative_path == CONTRACT_RELATIVE_PATH:
        if digest != EXPECTED_SHA256:
            errors.append(
                f"$: SHA-256 drifted: expected {EXPECTED_SHA256}, got {digest}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate the frozen Linux desktop candidate contract"
    )
    parser.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=ROOT / CONTRACT_RELATIVE_PATH,
    )
    arguments = parser.parse_args(argv)
    # Keep the lexical path so lstat can reject a symlink instead of resolving it.
    path = arguments.path
    errors = validate_candidate_contract(path.parent, Path(path.name))
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    raw = path.read_bytes()
    print(
        json.dumps(
            {
                "classification": EXPECTED_CONTRACT["classification"],
                "passed": True,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "state": EXPECTED_CONTRACT["state"],
            },
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
