#!/usr/bin/env python3
"""Validate the bounded ADR-0013 Linux measurement predeclaration.

This is a documentation/evaluation contract, not a product or wire schema.
The default CLI mode is deliberately collection-ready and therefore rejects
the repository's incomplete example.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
import re
import selectors
import signal
import subprocess
import stat
import sys
import time
from pathlib import Path, PurePosixPath
from typing import Any, Final


CONTRACT_ID: Final = (
    "org.wobbegong.measurement.adr-0013-linux-desktop-predeclaration/v1"
)
CLASSIFICATION: Final = "experimental_linux_desktop_measurement_predeclaration"
FIXED_REPOSITORY_ROOT: Final = Path(__file__).resolve().parent.parent
MAX_DOCUMENT_BYTES: Final = 512 * 1024
MAX_DEPTH: Final = 12
MAX_OBJECT_KEYS: Final = 64
MAX_ARRAY_ITEMS: Final = 256
MAX_STRING_BYTES: Final = 4_096
MAX_NODES: Final = 8_192
MIN_INTEGER: Final = -(2**63)
MAX_INTEGER: Final = 2**63 - 1
MAX_PATH_BYTES: Final = 255
MAX_TRIALS: Final = 100_000
MAX_RESAMPLES: Final = 1_000_000
MAX_ARTIFACT_BYTES: Final = 256 * 1024 * 1024
MAX_TOTAL_ARTIFACT_BYTES: Final = 1024 * 1024 * 1024
MAX_RAW_RECORD_BYTES: Final = 64 * 1024
MAX_RAW_SCHEMA_BYTES: Final = 128 * 1024
MAX_GIT_METADATA_BYTES: Final = 4 * 1024
MAX_GIT_INDEX_BYTES: Final = 16 * 1024 * 1024
GIT_TIMEOUT_SECONDS: Final = 10.0
EIGHT_GIB: Final = 8 * 1024 * 1024 * 1024

ID_RE: Final = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
KEY_RE: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:-]{0,127}$")
DATE_RE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

TOP_LEVEL_KEYS: Final = frozenset(
    {
        "accessibility",
        "artifacts",
        "candidate_coverage",
        "candidates",
        "classification",
        "collection_readiness",
        "contract_id",
        "contract_version",
        "decision",
        "environments",
        "hard_gates",
        "metrics",
        "moratoria",
        "nonclaims",
        "platform",
        "privacy",
        "result_binding",
        "scoring",
        "source",
        "state",
        "trial_plans",
        "workloads",
    }
)

PLATFORM_ORDER: Final = [
    "linux_desktop",
    "grapheneos_no_google",
    "broader_android",
    "apple",
]

NONCLAIMS: Final = [
    "accepted_performance_baseline",
    "framework_selection",
    "later_platform_evidence",
    "linux_platform_support",
    "live_crypto_economic_system",
    "product_client",
    "production_security_result",
    "workload_moratorium_lift",
]

FORBIDDEN_PRIVACY_FIELDS: Final = [
    "absolute_runtime_paths",
    "account_names",
    "conversation_plaintext",
    "device_serials",
    "disability_identity",
    "hostnames",
    "ip_addresses",
    "keys",
    "mac_addresses",
    "private_task_plaintext",
    "ssids",
    "stable_cross_route_ids",
    "user_content_filenames",
    "usernames",
    "wallet_secrets",
]

CANDIDATE_PATHS: Final = frozenset(
    {
        "flutter_generated_bridge",
        "gtk4_gtk_rs",
        "native_kmp_compose",
        "qt_quick_cxx_qt",
        "slint_rust",
        "tauri2",
    }
)

ARTIFACT_ROLES: Final = frozenset(
    {
        "candidate_binary",
        "candidate_source",
        "dependency_lock",
        "functional_fixture",
        "governing_adr",
        "harness",
        "instrument_config",
        "maintenance_change_commitment",
        "measurement_criterion",
        "performance_budgets",
        "raw_record_schema",
        "reproduction_recipe",
        "sample_size_rationale",
        "synthetic_input",
        "toolchain_manifest",
        "vertical_slice",
    }
)

REQUIRED_ARTIFACT_ROLES: Final = frozenset(
    {
        "functional_fixture",
        "governing_adr",
        "harness",
        "performance_budgets",
        "raw_record_schema",
        "vertical_slice",
    }
)

WORKLOAD_CATEGORIES: Final = frozenset(
    {
        "active",
        "blinded_maintenance",
        "clean_build",
        "cold_start",
        "common_vertical_slice",
        "game_coexistence",
        "idle",
        "incremental_build",
        "media_controls",
        "warm_start",
    }
)

VERTICAL_SLICE_SECTIONS: Final = [
    "calls_and_portal_media_controls",
    "contribution_explanations_with_both_moratoria",
    "local_service_diagnostics_and_recovery",
    "navigation_timeline_search_and_composer",
    "notification_deep_link_offline_migration_and_mismatch",
    "profile_lock_recovery_and_device_approval",
]

METRIC_CATEGORIES: Final = frozenset(
    {
        "accessibility_outcome",
        "active_resources",
        "artifact_size",
        "attachment_latency",
        "clean_build",
        "cold_start",
        "command_latency",
        "deep_link_latency",
        "dependency_count",
        "device_change",
        "first_usable_room",
        "frame_copy_drop",
        "game_impact",
        "idle_resources",
        "incremental_build",
        "input_latency",
        "media_setup",
        "notification_latency",
        "permission_revocation",
        "search_latency",
        "source_maintenance",
        "sustained_media",
        "timeline_latency",
        "warm_start",
    }
)

HARD_GATE_IDS: Final = frozenset(
    {
        "boundary_correctness",
        "coexistence_budget",
        "license_compatibility",
        "linux_accessibility",
        "media",
        "package_lifecycle",
        "secure_storage",
        "security",
    }
)

SCORING_DIMENSIONS: Final = frozenset(
    {
        "bounded_shared_boundary_portability",
        "dependency_risk",
        "maintainability",
        "packaging_burden",
        "performance",
    }
)

ACCESSIBILITY_MODALITIES: Final = [
    "high_contrast",
    "ime_composition",
    "keyboard_only",
    "long_translated_strings",
    "orca_at_spi",
    "reduced_motion",
    "right_to_left_layout",
    "scale_200_percent",
    "screen_magnification",
    "switch_like_navigation",
]

ACCESSIBILITY_SEMANTICS: Final = [
    "call_controls",
    "focus_order",
    "live_announcements",
    "names",
    "permission_dialogs",
    "progress",
    "roles",
    "state_changes",
    "validation_errors",
    "values",
]

ACCESSIBILITY_TRANSITIONS: Final = [
    "account_switch",
    "lock",
    "notification_action",
    "recovery_reveal",
    "room_switch",
    "window_destruction",
]

ACCESSIBILITY_PHASES: Final = ["after", "before", "during"]

REQUIRED_ENVIRONMENT_COMBINATIONS: Final = frozenset(
    (family, desktop, session)
    for family in ("arch", "debian")
    for desktop in ("gnome", "kde")
    for session in ("wayland", "x11")
)

RAW_RECORD_CONTRACT_ID: Final = (
    "org.wobbegong.measurement.adr-0013-linux-desktop-raw-record/v1"
)
RAW_RECORD_DIGEST_FIELD: Final = "predeclaration_sha256"
RAW_RECORD_ALLOWED_FIELDS: Final = [
    "attempt_status",
    "candidate_id",
    "environment_id",
    "exclusion_rule_id",
    "failure_kind",
    "metric_id",
    "predeclaration_sha256",
    "repository_commit",
    "trial_index",
    "trial_plan_id",
    "unit",
    "value",
    "workload_id",
]
RAW_RECORD_REQUIRED_FIELDS: Final = [
    "attempt_status",
    "candidate_id",
    "environment_id",
    "metric_id",
    "predeclaration_sha256",
    "repository_commit",
    "trial_index",
    "trial_plan_id",
    "unit",
    "workload_id",
]
RAW_RECORD_ATTEMPT_COHERENCE: Final = {
    "failed": {
        "exclusion_rule_id": "forbidden",
        "failure_kind": "required",
        "value": "forbidden",
    },
    "rejected": {
        "exclusion_rule_id_or_failure_kind": "exactly_one",
        "value": "forbidden",
    },
    "succeeded": {
        "exclusion_rule_id": "forbidden",
        "failure_kind": "forbidden",
        "value": "required",
    },
    "timeout": {
        "exclusion_rule_id": "forbidden",
        "failure_kind": "required",
        "value": "forbidden",
    },
}
RAW_RECORD_PREDECLARATION_REFERENCES: Final = {
    "candidate_id": "trial_plan.candidate_ids",
    "environment_id": "trial_plan.environment_ids",
    "exclusion_rule_id": "trial_plan.exclusion_rules.rule_id",
    "metric_id": "trial_plan.metric_ids",
    "trial_index": "less_than_trial_plan.trial_count",
    "unit": "metric.unit",
    "workload_id": "trial_plan.workload_ids",
}


@dataclass(frozen=True)
class RepositoryVerificationContext:
    """External, non-self-referential repository binding for a ready document."""

    repository_root: Path
    repository_commit: str
    repository_object_format: str
    predeclaration_path: Path
    predeclaration_sha256: str


@dataclass(frozen=True)
class RawRecordTrialPlanLookup:
    """Immutable membership projection for one reviewed trial plan."""

    trial_plan_id: str
    candidate_ids: frozenset[str]
    environment_ids: frozenset[str]
    workload_ids: frozenset[str]
    metric_ids: frozenset[str]
    exclusion_rule_ids: frozenset[str]
    trial_count: int


@dataclass(frozen=True)
class RawRecordValidationLookup:
    """Immutable raw-record lookup derived from a verified predeclaration."""

    predeclaration_sha256: str
    repository_commit: str
    metric_units: tuple[tuple[str, str], ...]
    trial_plans: tuple[RawRecordTrialPlanLookup, ...]


class ValidationFailure(ValueError):
    """Raised for a malformed or noncanonical predeclaration file."""


class _DuplicateKey(ValueError):
    pass


def _reject_float(_: str) -> None:
    raise ValueError("floating-point numbers are forbidden")


def _reject_constant(_: str) -> None:
    raise ValueError("non-finite numbers are forbidden")


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(f"duplicate key: {key}")
        result[key] = value
    return result


def _validate_json_shape(value: Any, depth: int = 0, nodes: list[int] | None = None) -> None:
    if nodes is None:
        nodes = [0]
    nodes[0] += 1
    if nodes[0] > MAX_NODES:
        raise ValidationFailure("document exceeds the node limit")
    if depth > MAX_DEPTH:
        raise ValidationFailure("document exceeds the nesting limit")
    if value is None:
        raise ValidationFailure("null is forbidden")
    if type(value) is bool:
        return
    if type(value) is int:
        if not MIN_INTEGER <= value <= MAX_INTEGER:
            raise ValidationFailure("integer is outside the signed 64-bit profile")
        return
    if isinstance(value, float):
        raise ValidationFailure("floating-point numbers are forbidden")
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise ValidationFailure("strings must contain Unicode scalar values") from None
        if len(encoded) > MAX_STRING_BYTES:
            raise ValidationFailure("string exceeds the byte limit")
        return
    if isinstance(value, list):
        if len(value) > MAX_ARRAY_ITEMS:
            raise ValidationFailure("array exceeds the item limit")
        for item in value:
            _validate_json_shape(item, depth + 1, nodes)
        return
    if isinstance(value, dict):
        if len(value) > MAX_OBJECT_KEYS:
            raise ValidationFailure("object exceeds the key limit")
        for key, item in value.items():
            if not isinstance(key, str) or KEY_RE.fullmatch(key) is None:
                raise ValidationFailure(f"invalid object key: {key!r}")
            _validate_json_shape(item, depth + 1, nodes)
        return
    raise ValidationFailure(f"unsupported JSON value: {type(value).__name__}")


def canonical_json_line(value: Any) -> bytes:
    _validate_json_shape(value)
    try:
        return (
            json.dumps(
                value,
                allow_nan=False,
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("ascii")
            + b"\n"
        )
    except (RecursionError, UnicodeError, ValueError):
        raise ValidationFailure("document cannot be encoded canonically") from None


def _typed_equal(left: Any, right: Any) -> bool:
    """Compare JSON values without Python's True == 1 aliasing."""

    try:
        return canonical_json_line(left) == canonical_json_line(right)
    except ValidationFailure:
        return False


def load_predeclaration_bytes(payload: bytes) -> dict[str, Any]:
    if not payload or len(payload) > MAX_DOCUMENT_BYTES:
        raise ValidationFailure("document is empty or exceeds 512 KiB")
    try:
        document = json.loads(
            payload.decode("utf-8", "strict"),
            object_pairs_hook=_strict_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except (
        UnicodeDecodeError,
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as error:
        raise ValidationFailure(f"invalid strict JSON: {error}") from None
    if not isinstance(document, dict):
        raise ValidationFailure("top-level value must be an object")
    try:
        _validate_json_shape(document)
        if payload != canonical_json_line(document):
            raise ValidationFailure("document is not canonical JSON plus one LF")
    except (RecursionError, UnicodeError):
        raise ValidationFailure("invalid bounded JSON shape") from None
    return document


def _stable_stat_tuple(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_uid,
        value.st_gid,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def load_predeclaration(path: Path) -> tuple[dict[str, Any], str]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ValidationFailure("predeclaration is unavailable") from None
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > MAX_DOCUMENT_BYTES
        ):
            raise ValidationFailure("predeclaration must be one bounded regular file")
        chunks = bytearray()
        while len(chunks) <= MAX_DOCUMENT_BYTES:
            part = os.read(descriptor, min(16_384, MAX_DOCUMENT_BYTES + 1 - len(chunks)))
            if not part:
                break
            chunks.extend(part)
        after = os.fstat(descriptor)
        if (
            len(chunks) != before.st_size
            or len(chunks) > MAX_DOCUMENT_BYTES
            or _stable_stat_tuple(before) != _stable_stat_tuple(after)
        ):
            raise ValidationFailure("predeclaration changed while being read")
    except OSError:
        raise ValidationFailure("predeclaration could not be read") from None
    finally:
        os.close(descriptor)
    payload = bytes(chunks)
    return load_predeclaration_bytes(payload), hashlib.sha256(payload).hexdigest()


def _keys(value: Any, expected: set[str] | frozenset[str], where: str, errors: list[str]) -> bool:
    if not isinstance(value, dict):
        errors.append(f"{where}: expected object")
        return False
    actual = set(value)
    missing = sorted(expected - actual)
    extra = sorted(actual - expected)
    if missing:
        errors.append(f"{where}: missing keys {missing}")
    if extra:
        errors.append(f"{where}: unknown keys {extra}")
    return not missing and not extra


def _list(value: Any, where: str, errors: list[str]) -> bool:
    if not isinstance(value, list):
        errors.append(f"{where}: expected array")
        return False
    return True


def _text(value: Any, where: str, errors: list[str], *, allow_empty: bool = False) -> bool:
    if not isinstance(value, str) or (not allow_empty and not value):
        errors.append(f"{where}: expected {'possibly empty ' if allow_empty else 'nonempty '}string")
        return False
    return True


def _identifier(value: Any, where: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or ID_RE.fullmatch(value) is None:
        errors.append(f"{where}: invalid identifier")
        return False
    return True


def _version(value: Any, where: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or VERSION_RE.fullmatch(value) is None:
        errors.append(f"{where}: invalid pinned version")
        return False
    if value.lower() in {"current", "latest", "tbd", "unknown", "unset"}:
        errors.append(f"{where}: version is not pinned")
        return False
    return True


def _integer(
    value: Any,
    where: str,
    errors: list[str],
    *,
    minimum: int = 0,
    maximum: int = MAX_INTEGER,
) -> bool:
    if type(value) is not int or not minimum <= value <= maximum:
        errors.append(f"{where}: expected integer in [{minimum}, {maximum}]")
        return False
    return True


def _boolean(value: Any, where: str, errors: list[str]) -> bool:
    if type(value) is not bool:
        errors.append(f"{where}: expected boolean")
        return False
    return True


def _enum(value: Any, allowed: set[str] | frozenset[str], where: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or value not in allowed:
        errors.append(f"{where}: expected one of {sorted(allowed)}")
        return False
    return True


def _sorted_unique_strings(value: Any, where: str, errors: list[str]) -> bool:
    if not _list(value, where, errors):
        return False
    if any(not isinstance(item, str) or not item for item in value):
        errors.append(f"{where}: entries must be nonempty strings")
        return False
    if value != sorted(set(value)):
        errors.append(f"{where}: set-like array must be sorted and unique")
        return False
    return True


def _sha256(value: Any, where: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        errors.append(f"{where}: expected lowercase SHA-256")
        return False
    return True


def _safe_repo_path(value: Any, where: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or not value:
        errors.append(f"{where}: expected nonempty repository-relative path")
        return False
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError:
        errors.append(f"{where}: path must be ASCII")
        return False
    if any(byte < 0x21 or byte == 0x7F for byte in encoded):
        errors.append(f"{where}: path contains a control or space byte")
        return False
    path = PurePosixPath(value)
    parts = path.parts
    if (
        len(encoded) > MAX_PATH_BYTES
        or value.startswith("/")
        or value.lower().startswith("file:")
        or "\\" in value
        or "//" in value
        or value != path.as_posix()
        or not parts
        or any(part in {"", ".", ".."} for part in parts)
    ):
        errors.append(f"{where}: unsafe repository-relative path")
        return False
    return True


def _refs_exist(
    values: list[str], known: set[str], where: str, errors: list[str]
) -> None:
    for value in values:
        if value not in known:
            errors.append(f"{where}: unknown reference {value!r}")


def _validate_artifacts(
    value: Any, errors: list[str]
) -> tuple[set[str], set[str], dict[str, dict[str, Any]]]:
    ids: set[str] = set()
    roles: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}
    paths: set[str] = set()
    total_size = 0
    if not _list(value, "artifacts", errors):
        return ids, roles, by_id
    previous = ""
    for index, artifact in enumerate(value):
        where = f"artifacts[{index}]"
        if not _keys(
            artifact,
            {"artifact_id", "path", "role", "sha256", "size_bytes"},
            where,
            errors,
        ):
            continue
        artifact_id = artifact["artifact_id"]
        if _identifier(artifact_id, f"{where}.artifact_id", errors):
            if artifact_id in ids:
                errors.append(f"{where}: duplicate artifact_id")
            if artifact_id <= previous:
                errors.append("artifacts: entries must be sorted by artifact_id")
            previous = artifact_id
            ids.add(artifact_id)
            by_id[artifact_id] = artifact
        if _safe_repo_path(artifact["path"], f"{where}.path", errors):
            if artifact["path"] in paths:
                errors.append(f"{where}.path: duplicate artifact path")
            paths.add(artifact["path"])
        if _enum(artifact["role"], ARTIFACT_ROLES, f"{where}.role", errors):
            roles.add(artifact["role"])
        _sha256(artifact["sha256"], f"{where}.sha256", errors)
        if _integer(
            artifact["size_bytes"],
            f"{where}.size_bytes",
            errors,
            minimum=1,
            maximum=MAX_ARTIFACT_BYTES,
        ):
            total_size += artifact["size_bytes"]
            if total_size > MAX_TOTAL_ARTIFACT_BYTES:
                errors.append(
                    "artifacts: aggregate declared size exceeds the 1-GiB verification ceiling"
                )
                total_size = MAX_TOTAL_ARTIFACT_BYTES + 1
    return ids, roles, by_id


def _reference_has_role(
    artifact_id: Any,
    artifacts: dict[str, dict[str, Any]],
    expected_roles: set[str] | frozenset[str],
    where: str,
    errors: list[str],
) -> bool:
    if not _identifier(artifact_id, where, errors):
        return False
    artifact = artifacts.get(artifact_id)
    if artifact is None:
        errors.append(f"{where}: unknown artifact reference {artifact_id!r}")
        return False
    role = artifact.get("role")
    if not isinstance(role, str) or role not in expected_roles:
        errors.append(
            f"{where}: artifact role must be one of {sorted(expected_roles)}"
        )
        return False
    return True


def _validate_source(value: Any, errors: list[str]) -> bool:
    if not isinstance(value, dict):
        errors.append("source: expected object")
        return False
    status = value.get("status")
    if status == "unrecorded":
        return _keys(value, {"status"}, "source", errors)
    if status == "recorded":
        if not _keys(value, {"dirty", "object_format", "status"}, "source", errors):
            return False
        _enum(value["object_format"], {"sha1", "sha256"}, "source.object_format", errors)
        _boolean(value["dirty"], "source.dirty", errors)
        return True
    errors.append("source.status: expected recorded or unrecorded")
    return False


def _validate_candidate_coverage(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> tuple[dict[str, str], dict[str, str]]:
    active: dict[str, str] = {}
    omitted: dict[str, str] = {}
    if not _list(value, "candidate_coverage", errors):
        return active, omitted
    previous = ""
    seen: set[str] = set()
    for index, entry in enumerate(value):
        where = f"candidate_coverage[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{where}: expected object")
            continue
        status = entry.get("status")
        expected = (
            {"candidate_id", "path_id", "status"}
            if status == "active"
            else {"evidence_artifact_id", "path_id", "status"}
        )
        if not _keys(entry, expected, where, errors):
            continue
        path_id = entry["path_id"]
        if not _enum(path_id, CANDIDATE_PATHS, f"{where}.path_id", errors):
            continue
        if path_id in seen:
            errors.append(f"{where}: duplicate path_id")
        if path_id <= previous:
            errors.append("candidate_coverage: entries must be sorted by path_id")
        previous = path_id
        seen.add(path_id)
        if status == "active":
            candidate_id = entry["candidate_id"]
            if _identifier(candidate_id, f"{where}.candidate_id", errors):
                active[path_id] = candidate_id
        elif status == "omitted_hard_gate_failure":
            artifact_id = entry["evidence_artifact_id"]
            if _reference_has_role(
                artifact_id,
                artifacts,
                {"measurement_criterion"},
                f"{where}.evidence_artifact_id",
                errors,
            ):
                omitted[path_id] = artifact_id
        else:
            errors.append(
                f"{where}.status: expected active or omitted_hard_gate_failure"
            )
    return active, omitted


def _validate_candidates(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> tuple[set[str], dict[str, dict[str, Any]]]:
    ids: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}
    if not _list(value, "candidates", errors):
        return ids, by_id
    previous = ""
    for index, candidate in enumerate(value):
        where = f"candidates[{index}]"
        required = {
            "boundary_kind",
            "build",
            "candidate_id",
            "framework",
            "path_id",
            "process_model",
            "role",
        }
        if not _keys(candidate, required, where, errors):
            continue
        candidate_id = candidate["candidate_id"]
        if _identifier(candidate_id, f"{where}.candidate_id", errors):
            if candidate_id in ids:
                errors.append(f"{where}: duplicate candidate_id")
            if candidate_id <= previous:
                errors.append("candidates: entries must be sorted by candidate_id")
            previous = candidate_id
            ids.add(candidate_id)
            by_id[candidate_id] = candidate
        _identifier(candidate["boundary_kind"], f"{where}.boundary_kind", errors)
        _enum(candidate["path_id"], CANDIDATE_PATHS, f"{where}.path_id", errors)
        _enum(
            candidate["process_model"],
            {"hybrid", "in_process", "per_user_child", "per_user_daemon"},
            f"{where}.process_model",
            errors,
        )
        _enum(candidate["role"], {"gtk_control", "serious_candidate"}, f"{where}.role", errors)

        framework = candidate["framework"]
        if _keys(framework, {"name", "version"}, f"{where}.framework", errors):
            _text(framework["name"], f"{where}.framework.name", errors)
            _version(framework["version"], f"{where}.framework.version", errors)

        build = candidate["build"]
        build_keys = {
            "artifact_id",
            "dependency_lock_artifact_id",
            "flags",
            "instrumentation_changes_timing",
            "profile",
            "recipe_artifact_id",
            "source_artifact_id",
            "toolchain_artifact_id",
        }
        if _keys(build, build_keys, f"{where}.build", errors):
            expected_references = {
                "artifact_id": {"candidate_binary"},
                "dependency_lock_artifact_id": {"dependency_lock"},
                "recipe_artifact_id": {"reproduction_recipe"},
                "source_artifact_id": {"candidate_source"},
                "toolchain_artifact_id": {"toolchain_manifest"},
            }
            for field, expected_roles in expected_references.items():
                _reference_has_role(
                    build[field],
                    artifacts,
                    expected_roles,
                    f"{where}.build.{field}",
                    errors,
                )
            _sorted_unique_strings(build["flags"], f"{where}.build.flags", errors)
            _boolean(
                build["instrumentation_changes_timing"],
                f"{where}.build.instrumentation_changes_timing",
                errors,
            )
            if build["profile"] != "release":
                errors.append(f"{where}.build.profile: collection requires release")
    return ids, by_id


def _validate_environments(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> tuple[set[str], list[dict[str, Any]]]:
    ids: set[str] = set()
    environments: list[dict[str, Any]] = []
    if not _list(value, "environments", errors):
        return ids, environments
    previous = ""
    for index, environment in enumerate(value):
        where = f"environments[{index}]"
        required = {
            "desktop",
            "distribution",
            "environment_id",
            "hardware",
            "inventory_artifact_id",
            "reference_8_gib",
        }
        if not _keys(environment, required, where, errors):
            continue
        environment_id = environment["environment_id"]
        if _identifier(environment_id, f"{where}.environment_id", errors):
            if environment_id in ids:
                errors.append(f"{where}: duplicate environment_id")
            if environment_id <= previous:
                errors.append("environments: entries must be sorted by environment_id")
            previous = environment_id
            ids.add(environment_id)
            environments.append(environment)
        inventory = environment["inventory_artifact_id"]
        _reference_has_role(
            inventory,
            artifacts,
            {"instrument_config"},
            f"{where}.inventory_artifact_id",
            errors,
        )
        _boolean(environment["reference_8_gib"], f"{where}.reference_8_gib", errors)

        distribution = environment["distribution"]
        if _keys(
            distribution,
            {"family", "kernel", "release", "repository_snapshot"},
            f"{where}.distribution",
            errors,
        ):
            _enum(distribution["family"], {"arch", "debian"}, f"{where}.distribution.family", errors)
            _version(distribution["kernel"], f"{where}.distribution.kernel", errors)
            _version(distribution["release"], f"{where}.distribution.release", errors)
            _text(
                distribution["repository_snapshot"],
                f"{where}.distribution.repository_snapshot",
                errors,
            )
            if distribution["family"] == "arch" and (
                not isinstance(distribution["repository_snapshot"], str)
                or DATE_RE.fullmatch(distribution["repository_snapshot"]) is None
            ):
                errors.append(f"{where}: Arch requires a YYYY-MM-DD repository snapshot")

        desktop = environment["desktop"]
        if _keys(
            desktop,
            {"compositor", "desktop_environment", "scale_percent", "session_type"},
            f"{where}.desktop",
            errors,
        ):
            _version(desktop["compositor"], f"{where}.desktop.compositor", errors)
            _enum(desktop["desktop_environment"], {"gnome", "kde"}, f"{where}.desktop.desktop_environment", errors)
            _integer(desktop["scale_percent"], f"{where}.desktop.scale_percent", errors, minimum=50, maximum=400)
            _enum(desktop["session_type"], {"wayland", "x11"}, f"{where}.desktop.session_type", errors)

        hardware = environment["hardware"]
        hardware_keys = {
            "architecture",
            "audio_profile",
            "cpu_model",
            "display_profile",
            "driver_versions",
            "firmware_version",
            "gpu_model",
            "installed_memory_bytes",
            "logical_threads",
            "network_profile",
            "physical_cores",
            "storage_filesystem",
            "storage_model",
        }
        if _keys(hardware, hardware_keys, f"{where}.hardware", errors):
            _enum(hardware["architecture"], {"aarch64", "x86_64"}, f"{where}.hardware.architecture", errors)
            for field in sorted(hardware_keys - {"architecture", "driver_versions", "installed_memory_bytes", "logical_threads", "physical_cores"}):
                _text(hardware[field], f"{where}.hardware.{field}", errors)
            _sorted_unique_strings(hardware["driver_versions"], f"{where}.hardware.driver_versions", errors)
            _integer(hardware["installed_memory_bytes"], f"{where}.hardware.installed_memory_bytes", errors, minimum=1)
            _integer(hardware["logical_threads"], f"{where}.hardware.logical_threads", errors, minimum=1, maximum=65_536)
            _integer(hardware["physical_cores"], f"{where}.hardware.physical_cores", errors, minimum=1, maximum=65_536)
            if (
                type(hardware["logical_threads"]) is int
                and type(hardware["physical_cores"]) is int
                and hardware["logical_threads"] < hardware["physical_cores"]
            ):
                errors.append(f"{where}: logical_threads cannot be below physical_cores")
            if environment["reference_8_gib"] is True and hardware["installed_memory_bytes"] != EIGHT_GIB:
                errors.append(f"{where}: reference_8_gib requires exactly 8589934592 installed bytes")
    return ids, environments


def _validate_workloads(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> tuple[set[str], set[str]]:
    ids: set[str] = set()
    categories: set[str] = set()
    if not _list(value, "workloads", errors):
        return ids, categories
    previous = ""
    for index, workload in enumerate(value):
        where = f"workloads[{index}]"
        required = {
            "artifact_ids",
            "cache_state",
            "category",
            "input_class",
            "vertical_slice_sections",
            "workload_id",
        }
        if not _keys(workload, required, where, errors):
            continue
        workload_id = workload["workload_id"]
        if _identifier(workload_id, f"{where}.workload_id", errors):
            if workload_id in ids:
                errors.append(f"{where}: duplicate workload_id")
            if workload_id <= previous:
                errors.append("workloads: entries must be sorted by workload_id")
            previous = workload_id
            ids.add(workload_id)
        category = workload["category"]
        if _enum(category, WORKLOAD_CATEGORIES, f"{where}.category", errors):
            categories.add(category)
        _enum(workload["cache_state"], {"cold", "not_applicable", "warm"}, f"{where}.cache_state", errors)
        _enum(workload["input_class"], {"reviewed_local_fixed", "synthetic"}, f"{where}.input_class", errors)
        if _sorted_unique_strings(workload["artifact_ids"], f"{where}.artifact_ids", errors):
            if not workload["artifact_ids"]:
                errors.append(f"{where}.artifact_ids: supporting artifacts are required")
            for artifact_id in workload["artifact_ids"]:
                _reference_has_role(
                    artifact_id,
                    artifacts,
                    {
                        "functional_fixture",
                        "reproduction_recipe",
                        "synthetic_input",
                        "vertical_slice",
                    },
                    f"{where}.artifact_ids",
                    errors,
                )
        if _sorted_unique_strings(workload["vertical_slice_sections"], f"{where}.vertical_slice_sections", errors):
            if category == "common_vertical_slice":
                if workload["vertical_slice_sections"] != VERTICAL_SLICE_SECTIONS:
                    errors.append(f"{where}: common vertical slice coverage is incomplete")
            elif workload["vertical_slice_sections"]:
                errors.append(f"{where}: only common_vertical_slice declares vertical sections")
    return ids, categories


def _validate_metric_decision(
    value: Any,
    artifacts: dict[str, dict[str, Any]],
    where: str,
    errors: list[str],
) -> str:
    if not isinstance(value, dict):
        errors.append(f"{where}: expected object")
        return ""
    kind = value.get("kind")
    if kind == "descriptive":
        _keys(value, {"kind"}, where, errors)
    elif kind == "threshold":
        if _keys(value, {"comparator", "kind", "unit", "value"}, where, errors):
            _enum(value["comparator"], {"eq", "gte", "gt", "lte", "lt"}, f"{where}.comparator", errors)
            _text(value["unit"], f"{where}.unit", errors)
            _integer(value["value"], f"{where}.value", errors, minimum=MIN_INTEGER)
    elif kind == "rubric":
        if _keys(value, {"artifact_id", "kind"}, where, errors):
            _reference_has_role(
                value["artifact_id"],
                artifacts,
                {"measurement_criterion"},
                f"{where}.artifact_id",
                errors,
            )
    else:
        errors.append(f"{where}.kind: expected descriptive, threshold, or rubric")
    return kind if isinstance(kind, str) else ""


def _validate_metrics(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> tuple[set[str], set[str], dict[str, dict[str, Any]]]:
    ids: set[str] = set()
    categories: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}
    if not _list(value, "metrics", errors):
        return ids, categories, by_id
    previous = ""
    for index, metric in enumerate(value):
        where = f"metrics[{index}]"
        required = {
            "applicability",
            "boundary",
            "category",
            "decision",
            "decision_use",
            "direction",
            "hard_gate_ids",
            "instrument",
            "metric_id",
            "statistic",
            "unit",
        }
        if not _keys(metric, required, where, errors):
            continue
        metric_id = metric["metric_id"]
        if _identifier(metric_id, f"{where}.metric_id", errors):
            if metric_id in ids:
                errors.append(f"{where}: duplicate metric_id")
            if metric_id <= previous:
                errors.append("metrics: entries must be sorted by metric_id")
            previous = metric_id
            ids.add(metric_id)
            by_id[metric_id] = metric
        category = metric["category"]
        if _enum(category, METRIC_CATEGORIES, f"{where}.category", errors):
            categories.add(category)
        decision_use_ok = _enum(
            metric["decision_use"],
            {"descriptive", "hard_gate", "scored"},
            f"{where}.decision_use",
            errors,
        )
        _enum(metric["direction"], {"higher_is_better", "lower_is_better", "none"}, f"{where}.direction", errors)
        _text(metric["unit"], f"{where}.unit", errors)
        hard_gate_references = metric["hard_gate_ids"]
        if _sorted_unique_strings(
            hard_gate_references, f"{where}.hard_gate_ids", errors
        ):
            for gate_id in hard_gate_references:
                _enum(gate_id, HARD_GATE_IDS, f"{where}.hard_gate_ids", errors)
            if decision_use_ok and metric["decision_use"] == "hard_gate":
                if not hard_gate_references:
                    errors.append(f"{where}: hard_gate metric requires a gate reference")
            elif hard_gate_references:
                errors.append(
                    f"{where}: only hard_gate metrics may reference hard gates"
                )

        applicability = metric["applicability"]
        if isinstance(applicability, dict) and applicability.get("status") == "measured":
            _keys(applicability, {"status"}, f"{where}.applicability", errors)
        elif isinstance(applicability, dict) and applicability.get("status") == "unavailable":
            if _keys(applicability, {"evidence_artifact_id", "status"}, f"{where}.applicability", errors):
                evidence = applicability["evidence_artifact_id"]
                _reference_has_role(
                    evidence,
                    artifacts,
                    {"measurement_criterion"},
                    f"{where}.applicability.evidence_artifact_id",
                    errors,
                )
        else:
            errors.append(f"{where}.applicability.status: expected measured or unavailable")

        boundary = metric["boundary"]
        if _keys(boundary, {"end", "start"}, f"{where}.boundary", errors):
            _text(boundary["start"], f"{where}.boundary.start", errors)
            _text(boundary["end"], f"{where}.boundary.end", errors)

        instrument = metric["instrument"]
        if _keys(instrument, {"artifact_id", "name", "version"}, f"{where}.instrument", errors):
            _reference_has_role(
                instrument["artifact_id"],
                artifacts,
                {"instrument_config"},
                f"{where}.instrument.artifact_id",
                errors,
            )
            _text(instrument["name"], f"{where}.instrument.name", errors)
            _version(instrument["version"], f"{where}.instrument.version", errors)

        statistic = metric["statistic"]
        if _keys(statistic, {"confidence_interval", "primary"}, f"{where}.statistic", errors):
            _boolean(statistic["confidence_interval"], f"{where}.statistic.confidence_interval", errors)
            _enum(statistic["primary"], {"count", "maximum", "median", "minimum", "p50", "p95", "p99", "rate", "total"}, f"{where}.statistic.primary", errors)

        decision_kind = _validate_metric_decision(
            metric["decision"], artifacts, f"{where}.decision", errors
        )
        if decision_use_ok:
            if (
                metric["decision_use"] in {"hard_gate", "scored"}
                and decision_kind == "descriptive"
            ):
                errors.append(
                    f"{where}: gated/scored metric requires a predeclared threshold or rubric"
                )
            if (
                metric["decision_use"] == "descriptive"
                and decision_kind != "descriptive"
            ):
                errors.append(
                    f"{where}: descriptive metric cannot carry a selection threshold"
                )
    return ids, categories, by_id


def _validate_trial_plans(
    value: Any,
    candidate_ids: set[str],
    environment_ids: set[str],
    workload_ids: set[str],
    metric_ids: set[str],
    artifacts: dict[str, dict[str, Any]],
    errors: list[str],
) -> tuple[set[str], list[dict[str, Any]]]:
    ids: set[str] = set()
    plans: list[dict[str, Any]] = []
    if not _list(value, "trial_plans", errors):
        return ids, plans
    previous = ""
    for index, plan in enumerate(value):
        where = f"trial_plans[{index}]"
        required = {
            "candidate_ids",
            "coverage_model",
            "environment_ids",
            "exclusion_rules",
            "failure_policy",
            "independent_unit",
            "metric_ids",
            "order",
            "statistics",
            "timeout_ns",
            "trial_count",
            "trial_plan_id",
            "warmup_count",
            "workload_ids",
        }
        if not _keys(plan, required, where, errors):
            continue
        plan_id = plan["trial_plan_id"]
        if _identifier(plan_id, f"{where}.trial_plan_id", errors):
            if plan_id in ids:
                errors.append(f"{where}: duplicate trial_plan_id")
            if plan_id <= previous:
                errors.append("trial_plans: entries must be sorted by trial_plan_id")
            previous = plan_id
            ids.add(plan_id)
            plans.append(plan)
        for field, known in (
            ("candidate_ids", candidate_ids),
            ("environment_ids", environment_ids),
            ("metric_ids", metric_ids),
            ("workload_ids", workload_ids),
        ):
            if _sorted_unique_strings(plan[field], f"{where}.{field}", errors):
                _refs_exist(plan[field], known, f"{where}.{field}", errors)
        if plan["coverage_model"] != "full_cartesian_product":
            errors.append(
                f"{where}.coverage_model: expected full_cartesian_product"
            )
        _enum(plan["independent_unit"], {"build", "machine_run", "process_launch", "user_session"}, f"{where}.independent_unit", errors)
        _integer(plan["trial_count"], f"{where}.trial_count", errors, minimum=1, maximum=MAX_TRIALS)
        _integer(plan["warmup_count"], f"{where}.warmup_count", errors, minimum=0, maximum=MAX_TRIALS)
        if type(plan["trial_count"]) is int and type(plan["warmup_count"]) is int and plan["warmup_count"] >= plan["trial_count"]:
            errors.append(f"{where}: warmup_count must be below trial_count")
        _integer(plan["timeout_ns"], f"{where}.timeout_ns", errors, minimum=1)

        order = plan["order"]
        if _keys(order, {"method", "seed_sha256"}, f"{where}.order", errors):
            _enum(order["method"], {"seeded_balanced_blocks", "seeded_randomized"}, f"{where}.order.method", errors)
            _sha256(order["seed_sha256"], f"{where}.order.seed_sha256", errors)

        policy = plan["failure_policy"]
        expected_policy = {
            "candidate_failure",
            "environment_failure",
            "raw_attempts_retained",
            "rejected_run",
            "timeout",
        }
        if _keys(policy, expected_policy, f"{where}.failure_policy", errors):
            exact = {
                "candidate_failure": "retain_and_count",
                "environment_failure": "retain_and_apply_only_predeclared_exclusion",
                "raw_attempts_retained": True,
                "rejected_run": "retain_and_count",
                "timeout": "retain_as_failure_and_tail",
            }
            if policy != exact:
                errors.append(f"{where}.failure_policy: fail-closed policy drift")

        rules = plan["exclusion_rules"]
        if _list(rules, f"{where}.exclusion_rules", errors):
            rule_ids: list[str] = []
            for rule_index, rule in enumerate(rules):
                rule_where = f"{where}.exclusion_rules[{rule_index}]"
                if _keys(rule, {"predicate", "requires_before_candidate_start", "rule_id"}, rule_where, errors):
                    if _identifier(rule["rule_id"], f"{rule_where}.rule_id", errors):
                        rule_ids.append(rule["rule_id"])
                    _enum(
                        rule["predicate"],
                        {
                            "environment_admission_failed_before_candidate_start",
                            "harness_failed_before_candidate_start",
                            "instrumentation_failed_before_candidate_start",
                        },
                        f"{rule_where}.predicate",
                        errors,
                    )
                    if rule["requires_before_candidate_start"] is not True:
                        errors.append(f"{rule_where}: exclusion must be decided before candidate start")
            if rule_ids != sorted(set(rule_ids)):
                errors.append(f"{where}.exclusion_rules: rules must be sorted and unique")

        statistics = plan["statistics"]
        statistics_keys = {
            "confidence_level_bps",
            "confidence_method",
            "quantiles_bps",
            "resamples",
            "sample_size_rationale_artifact_id",
        }
        if _keys(statistics, statistics_keys, f"{where}.statistics", errors):
            _integer(statistics["confidence_level_bps"], f"{where}.statistics.confidence_level_bps", errors, minimum=1, maximum=9_999)
            method_ok = _enum(statistics["confidence_method"], {"analytical", "bootstrap_bca", "bootstrap_percentile"}, f"{where}.statistics.confidence_method", errors)
            _integer(statistics["resamples"], f"{where}.statistics.resamples", errors, minimum=0, maximum=MAX_RESAMPLES)
            if method_ok:
                if statistics["confidence_method"] == "analytical" and statistics["resamples"] != 0:
                    errors.append(f"{where}: analytical confidence method requires zero resamples")
                if statistics["confidence_method"].startswith("bootstrap") and statistics["resamples"] < 1:
                    errors.append(f"{where}: bootstrap confidence requires resamples")
            if statistics["quantiles_bps"] != [5000, 9500, 9900]:
                errors.append(f"{where}: reporting quantiles must be [5000, 9500, 9900]")
            rationale = statistics["sample_size_rationale_artifact_id"]
            _reference_has_role(
                rationale,
                artifacts,
                {"sample_size_rationale"},
                f"{where}.statistics.sample_size_rationale_artifact_id",
                errors,
            )
    return ids, plans


def _validate_hard_gates(
    value: Any,
    candidate_ids: set[str],
    metric_ids: set[str],
    metrics: dict[str, dict[str, Any]],
    artifacts: dict[str, dict[str, Any]],
    errors: list[str],
) -> set[str]:
    gate_ids: set[str] = set()
    if not _list(value, "hard_gates", errors):
        return gate_ids
    previous = ""
    for index, gate in enumerate(value):
        where = f"hard_gates[{index}]"
        required = {
            "candidate_ids",
            "criterion_artifact_id",
            "evidence_metric_ids",
            "failure_disposition",
            "gate_id",
        }
        if not _keys(gate, required, where, errors):
            continue
        gate_id = gate["gate_id"]
        if _enum(gate_id, HARD_GATE_IDS, f"{where}.gate_id", errors):
            if gate_id in gate_ids:
                errors.append(f"{where}: duplicate gate_id")
            if gate_id <= previous:
                errors.append("hard_gates: entries must be sorted by gate_id")
            previous = gate_id
            gate_ids.add(gate_id)
        if _sorted_unique_strings(gate["candidate_ids"], f"{where}.candidate_ids", errors):
            _refs_exist(gate["candidate_ids"], candidate_ids, where, errors)
            if not gate["candidate_ids"]:
                errors.append(f"{where}: hard gate requires active candidates")
        if _sorted_unique_strings(gate["evidence_metric_ids"], f"{where}.evidence_metric_ids", errors):
            _refs_exist(gate["evidence_metric_ids"], metric_ids, where, errors)
            if not gate["evidence_metric_ids"]:
                errors.append(f"{where}: hard gate requires measured evidence")
            for metric_id in gate["evidence_metric_ids"]:
                metric = metrics.get(metric_id)
                if metric is None:
                    continue
                applicability = metric.get("applicability")
                metric_gate_ids = metric.get("hard_gate_ids")
                if (
                    metric.get("decision_use") != "hard_gate"
                    or not isinstance(applicability, dict)
                    or applicability.get("status") != "measured"
                    or not isinstance(metric_gate_ids, list)
                    or gate_id not in metric_gate_ids
                ):
                    errors.append(
                        f"{where}: evidence metric {metric_id!r} is not a relevant measured hard_gate metric"
                    )
        criterion = gate["criterion_artifact_id"]
        _reference_has_role(
            criterion,
            artifacts,
            {"measurement_criterion"},
            f"{where}.criterion_artifact_id",
            errors,
        )
        if gate["failure_disposition"] != "ineligible_before_scoring":
            errors.append(f"{where}: hard-gate failure must make candidate ineligible before scoring")
    return gate_ids


def _validate_scoring(
    value: Any,
    metric_ids: set[str],
    metrics: dict[str, dict[str, Any]],
    artifacts: dict[str, dict[str, Any]],
    errors: list[str],
) -> set[str]:
    required = {
        "dimensions",
        "hard_gate_first",
        "later_platform_unknown_policy",
        "pareto_dimensions",
        "status",
        "tie_policy",
    }
    if not _keys(value, required, "scoring", errors):
        return set()
    _enum(value["status"], {"predeclared", "unset"}, "scoring.status", errors)
    if value["hard_gate_first"] is not True:
        errors.append("scoring.hard_gate_first must be true")
    if value["later_platform_unknown_policy"] != "cannot_reduce_linux_hard_gate":
        errors.append("scoring later-platform unknown policy drift")
    if value["tie_policy"] != "no_automatic_winner":
        errors.append("scoring.tie_policy must be no_automatic_winner")
    dimensions = value["dimensions"]
    dimension_ids: set[str] = set()
    total_weight = 0
    if _list(dimensions, "scoring.dimensions", errors):
        previous = ""
        for index, dimension in enumerate(dimensions):
            where = f"scoring.dimensions[{index}]"
            required_dimension = {
                "component_metric_ids",
                "dimension_id",
                "normalization",
                "rubric_artifact_id",
                "weight_bps",
            }
            if not _keys(dimension, required_dimension, where, errors):
                continue
            dimension_id = dimension["dimension_id"]
            if _enum(dimension_id, SCORING_DIMENSIONS, f"{where}.dimension_id", errors):
                if dimension_id in dimension_ids:
                    errors.append(f"{where}: duplicate dimension_id")
                if dimension_id <= previous:
                    errors.append("scoring.dimensions must be sorted by dimension_id")
                previous = dimension_id
                dimension_ids.add(dimension_id)
            if _integer(dimension["weight_bps"], f"{where}.weight_bps", errors, minimum=1, maximum=10_000):
                total_weight += dimension["weight_bps"]
            if dimension["normalization"] != "predeclared_fixed":
                errors.append(f"{where}: data-dependent normalization is forbidden")
            metric_references = dimension["component_metric_ids"]
            if _sorted_unique_strings(metric_references, f"{where}.component_metric_ids", errors):
                if not metric_references:
                    errors.append(f"{where}: scoring dimension requires component metrics")
                _refs_exist(metric_references, metric_ids, where, errors)
                for metric_id in metric_references:
                    metric = metrics.get(metric_id)
                    if metric is None:
                        continue
                    applicability = metric.get("applicability")
                    if (
                        metric.get("decision_use") != "scored"
                        or not isinstance(applicability, dict)
                        or applicability.get("status") != "measured"
                    ):
                        errors.append(
                            f"{where}: component {metric_id!r} is not a measured scored metric"
                        )
            rubric = dimension["rubric_artifact_id"]
            _reference_has_role(
                rubric,
                artifacts,
                {"measurement_criterion"},
                f"{where}.rubric_artifact_id",
                errors,
            )
    if value.get("status") == "predeclared" and total_weight != 10_000:
        errors.append("scoring dimension weights must sum exactly to 10000 basis points")

    pareto = value["pareto_dimensions"]
    if _list(pareto, "scoring.pareto_dimensions", errors):
        pareto_ids: list[str] = []
        for index, entry in enumerate(pareto):
            where = f"scoring.pareto_dimensions[{index}]"
            if _keys(entry, {"dimension_id", "direction"}, where, errors):
                if _enum(entry["dimension_id"], SCORING_DIMENSIONS, f"{where}.dimension_id", errors):
                    pareto_ids.append(entry["dimension_id"])
                _enum(entry["direction"], {"higher_is_better", "lower_is_better"}, f"{where}.direction", errors)
        if pareto_ids != sorted(set(pareto_ids)):
            errors.append("scoring.pareto_dimensions must be sorted and unique")
        if set(pareto_ids) != dimension_ids:
            errors.append("scoring Pareto view must include every weighted dimension")
    return dimension_ids


def _validate_accessibility(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> None:
    required = {
        "automated_only_can_pass",
        "critical_defect_policy_artifact_id",
        "hostile_enumeration_phases",
        "hostile_enumeration_transitions",
        "manual_disabled_user_sessions_required",
        "modalities",
        "participant_reporting",
        "planned_disabled_user_sessions",
        "semantic_checks",
        "status",
        "task_protocol_artifact_id",
    }
    if not _keys(value, required, "accessibility", errors):
        return
    _enum(value["status"], {"predeclared", "unset"}, "accessibility.status", errors)
    if value["automated_only_can_pass"] is not False:
        errors.append("accessibility.automated_only_can_pass must be false")
    if value["manual_disabled_user_sessions_required"] is not True:
        errors.append("accessibility requires manual sessions with disabled users")
    if value["participant_reporting"] != "aggregate_only_no_direct_identifiers":
        errors.append("accessibility participant reporting must be aggregate-only")
    _integer(value["planned_disabled_user_sessions"], "accessibility.planned_disabled_user_sessions", errors, minimum=0, maximum=MAX_TRIALS)
    for field in (
        "critical_defect_policy_artifact_id",
        "task_protocol_artifact_id",
    ):
        field_value = value[field]
        if value["status"] == "unset":
            if field_value != "unrecorded":
                errors.append(f"accessibility.{field}: unset document must say unrecorded")
        else:
            _reference_has_role(
                field_value,
                artifacts,
                {"measurement_criterion"},
                f"accessibility.{field}",
                errors,
            )
    expected_lists = {
        "hostile_enumeration_phases": ACCESSIBILITY_PHASES,
        "hostile_enumeration_transitions": ACCESSIBILITY_TRANSITIONS,
        "modalities": ACCESSIBILITY_MODALITIES,
        "semantic_checks": ACCESSIBILITY_SEMANTICS,
    }
    for field, expected in expected_lists.items():
        if _sorted_unique_strings(value[field], f"accessibility.{field}", errors):
            if value["status"] == "predeclared" and value[field] != expected:
                errors.append(f"accessibility.{field}: required ADR-0013 coverage is incomplete")
            if value["status"] == "unset" and value[field]:
                errors.append(f"accessibility.{field}: unset example must not invent a protocol")
    if (
        value["status"] == "predeclared"
        and type(value["planned_disabled_user_sessions"]) is int
        and value["planned_disabled_user_sessions"] < 1
    ):
        errors.append("accessibility requires a positive predeclared disabled-user session count")


def _validate_privacy(value: Any, errors: list[str]) -> None:
    required = {
        "direct_identifiers_collected",
        "forbidden_fields",
        "hardware_fingerprinting_risk_acknowledged",
        "participant_reporting",
        "raw_access",
        "stable_cross_route_ids_collected",
    }
    if not _keys(value, required, "privacy", errors):
        return
    if value["direct_identifiers_collected"] is not False:
        errors.append("privacy.direct_identifiers_collected must be false")
    if value["stable_cross_route_ids_collected"] is not False:
        errors.append("privacy.stable_cross_route_ids_collected must be false")
    if value["hardware_fingerprinting_risk_acknowledged"] is not True:
        errors.append("privacy must acknowledge hardware/timing fingerprinting risk")
    if value["participant_reporting"] != "aggregate_only_no_direct_identifiers":
        errors.append("privacy participant reporting must be aggregate-only")
    _enum(value["raw_access"], {"not_configured", "restricted_redacted", "public_redacted"}, "privacy.raw_access", errors)
    if value["forbidden_fields"] != FORBIDDEN_PRIVACY_FIELDS:
        errors.append("privacy.forbidden_fields must equal the fixed sorted denylist")


def _validate_result_binding(
    value: Any, artifacts: dict[str, dict[str, Any]], errors: list[str]
) -> None:
    if not isinstance(value, dict):
        errors.append("result_binding: expected object")
        return
    status = value.get("status")
    base = {
        "predeclaration_digest_algorithm",
        "raw_records_must_bind_digest",
        "status",
    }
    if status == "unimplemented":
        _keys(value, base, "result_binding", errors)
    elif status == "predeclared":
        if _keys(
            value,
            base
            | {
                "raw_record_schema_artifact_id",
                "raw_records_must_bind_repository_commit",
            },
            "result_binding",
            errors,
        ):
            _reference_has_role(
                value["raw_record_schema_artifact_id"],
                artifacts,
                {"raw_record_schema"},
                "result_binding.raw_record_schema_artifact_id",
                errors,
            )
    else:
        errors.append("result_binding.status: expected unimplemented or predeclared")
    if value.get("predeclaration_digest_algorithm") != "sha256":
        errors.append("result_binding digest algorithm must be sha256")
    if value.get("raw_records_must_bind_digest") is not True:
        errors.append("raw records must bind the exact predeclaration digest")
    if (
        status == "predeclared"
        and value.get("raw_records_must_bind_repository_commit") is not True
    ):
        errors.append("raw records must bind the exact repository commit")


def _validate_raw_record_contract(
    value: Any, errors: list[str], *, where: str = "raw_record_contract"
) -> None:
    required = {
        "allowed_fields",
        "attempt_coherence",
        "contract_id",
        "contract_version",
        "forbidden_fields",
        "max_record_bytes",
        "predeclaration_digest",
        "predeclaration_references",
        "reject_unknown_fields",
        "repository_commit",
        "required_fields",
        "value_profile",
    }
    if not _keys(value, required, where, errors):
        return
    if value["contract_id"] != RAW_RECORD_CONTRACT_ID:
        errors.append(f"{where}.contract_id mismatch")
    if not _typed_equal(value["contract_version"], {"major": 1, "minor": 0}):
        errors.append(f"{where}.contract_version must be exactly 1.0")
    if value["allowed_fields"] != RAW_RECORD_ALLOWED_FIELDS:
        errors.append(f"{where}.allowed_fields must equal the fixed field set")
    if value["required_fields"] != RAW_RECORD_REQUIRED_FIELDS:
        errors.append(f"{where}.required_fields must equal the fixed required set")
    if value["forbidden_fields"] != FORBIDDEN_PRIVACY_FIELDS:
        errors.append(f"{where}.forbidden_fields must equal the privacy denylist")
    if value["max_record_bytes"] != MAX_RAW_RECORD_BYTES:
        errors.append(f"{where}.max_record_bytes must be {MAX_RAW_RECORD_BYTES}")
    if value["reject_unknown_fields"] is not True:
        errors.append(f"{where}.reject_unknown_fields must be true")
    if value["value_profile"] != "flat_bounded_integer_no_null_no_float":
        errors.append(f"{where}.value_profile mismatch")
    if not _typed_equal(
        value["attempt_coherence"], RAW_RECORD_ATTEMPT_COHERENCE
    ):
        errors.append(f"{where}.attempt_coherence mismatch")
    if not _typed_equal(
        value["predeclaration_references"],
        RAW_RECORD_PREDECLARATION_REFERENCES,
    ):
        errors.append(f"{where}.predeclaration_references mismatch")
    digest = value["predeclaration_digest"]
    if not _typed_equal(
        digest,
        {
            "algorithm": "sha256",
            "field": RAW_RECORD_DIGEST_FIELD,
            "required": True,
        },
    ):
        errors.append(f"{where}.predeclaration_digest contract mismatch")
    if not _typed_equal(
        value["repository_commit"],
        {"field": "repository_commit", "required": True},
    ):
        errors.append(f"{where}.repository_commit contract mismatch")


def validate_raw_record_bytes(
    payload: bytes,
    *,
    contract: dict[str, Any],
    lookup: RawRecordValidationLookup,
) -> list[str]:
    """Validate one raw record against a reviewed predeclaration lookup."""

    errors: list[str] = []
    if len(payload) > MAX_RAW_RECORD_BYTES:
        return ["raw_record: record exceeds the byte limit"]
    if type(lookup) is not RawRecordValidationLookup:
        return ["raw_record: reviewed predeclaration lookup is required"]
    _validate_raw_record_contract(contract, errors)
    if errors:
        return errors
    try:
        metric_units = dict(lookup.metric_units)
        trial_plans = {
            plan.trial_plan_id: plan for plan in lookup.trial_plans
        }
        valid_lookup = (
            type(lookup.metric_units) is tuple
            and type(lookup.trial_plans) is tuple
            and SHA256_RE.fullmatch(lookup.predeclaration_sha256) is not None
            and re.fullmatch(
                r"(?:[0-9a-f]{40}|[0-9a-f]{64})",
                lookup.repository_commit,
            )
            is not None
            and len(metric_units) == len(lookup.metric_units)
            and len(trial_plans) == len(lookup.trial_plans)
            and all(
                type(plan) is RawRecordTrialPlanLookup
                and ID_RE.fullmatch(plan.trial_plan_id) is not None
                and type(plan.trial_count) is int
                and plan.trial_count >= 1
                and all(
                    type(values) is frozenset
                    for values in (
                        plan.candidate_ids,
                        plan.environment_ids,
                        plan.workload_ids,
                        plan.metric_ids,
                        plan.exclusion_rule_ids,
                    )
                )
                and all(
                    isinstance(item, str) and ID_RE.fullmatch(item) is not None
                    for values in (
                        plan.candidate_ids,
                        plan.environment_ids,
                        plan.workload_ids,
                        plan.metric_ids,
                        plan.exclusion_rule_ids,
                    )
                    for item in values
                )
                for plan in lookup.trial_plans
            )
            and all(
                isinstance(metric_id, str)
                and ID_RE.fullmatch(metric_id) is not None
                and isinstance(unit, str)
                and bool(unit)
                for metric_id, unit in lookup.metric_units
            )
        )
    except (AttributeError, TypeError, ValueError):
        valid_lookup = False
        metric_units = {}
        trial_plans = {}
    if not valid_lookup:
        return ["raw_record: reviewed predeclaration lookup is malformed"]
    try:
        record = load_predeclaration_bytes(payload)
    except ValidationFailure as error:
        return [f"raw_record: {error}"]
    actual_fields = set(record)
    allowed_fields = set(RAW_RECORD_ALLOWED_FIELDS)
    required_fields = set(RAW_RECORD_REQUIRED_FIELDS)
    unknown = sorted(actual_fields - allowed_fields)
    missing = sorted(required_fields - actual_fields)
    if unknown:
        errors.append(f"raw_record: unknown or forbidden fields {unknown}")
    if missing:
        errors.append(f"raw_record: missing required fields {missing}")
    if any(field in actual_fields for field in FORBIDDEN_PRIVACY_FIELDS):
        errors.append("raw_record: privacy-forbidden field present")
    if errors:
        return errors
    if record[RAW_RECORD_DIGEST_FIELD] != lookup.predeclaration_sha256:
        errors.append("raw_record: predeclaration digest mismatch")
    if record["repository_commit"] != lookup.repository_commit:
        errors.append("raw_record: repository commit mismatch")
    for field in (
        "candidate_id",
        "environment_id",
        "metric_id",
        "trial_plan_id",
        "workload_id",
    ):
        _identifier(record[field], f"raw_record.{field}", errors)
    _integer(record["trial_index"], "raw_record.trial_index", errors)
    _enum(
        record["attempt_status"],
        {"failed", "rejected", "succeeded", "timeout"},
        "raw_record.attempt_status",
        errors,
    )
    _text(record["unit"], "raw_record.unit", errors)
    if "value" in record:
        _integer(record["value"], "raw_record.value", errors, minimum=MIN_INTEGER)
    for field in ("exclusion_rule_id", "failure_kind"):
        if field in record:
            _identifier(record[field], f"raw_record.{field}", errors)
    if errors:
        return errors

    plan = trial_plans.get(record["trial_plan_id"])
    if plan is None:
        errors.append("raw_record: trial_plan_id is not in the reviewed predeclaration")
    else:
        for field, known in (
            ("candidate_id", plan.candidate_ids),
            ("environment_id", plan.environment_ids),
            ("workload_id", plan.workload_ids),
            ("metric_id", plan.metric_ids),
        ):
            if record[field] not in known:
                errors.append(
                    f"raw_record: {field} is not declared by the named trial plan"
                )
        if record["trial_index"] >= plan.trial_count:
            errors.append("raw_record: trial_index is outside the named trial plan")

    expected_unit = metric_units.get(record["metric_id"])
    if expected_unit is None:
        errors.append("raw_record: metric_id is not in the reviewed predeclaration")
    elif record["unit"] != expected_unit:
        errors.append("raw_record: unit does not match the referenced metric")

    status = record["attempt_status"]
    has_value = "value" in record
    has_failure = "failure_kind" in record
    has_exclusion = "exclusion_rule_id" in record
    if status == "succeeded":
        if not has_value or has_failure or has_exclusion:
            errors.append(
                "raw_record: succeeded requires value and forbids failure or exclusion"
            )
    elif status in {"failed", "timeout"}:
        if not has_failure or has_value or has_exclusion:
            errors.append(
                f"raw_record: {status} requires failure_kind and forbids value or exclusion"
            )
    elif status == "rejected":
        if has_value or has_failure == has_exclusion:
            errors.append(
                "raw_record: rejected forbids value and requires exactly one failure or exclusion"
            )
        if has_exclusion and (
            plan is None
            or record["exclusion_rule_id"] not in plan.exclusion_rule_ids
        ):
            errors.append(
                "raw_record: exclusion_rule_id is not declared by the named trial plan"
            )
    return errors


def _terminate_git_process(process: subprocess.Popen[bytes]) -> None:
    """Kill and reap the isolated Git process group without an unbounded wait."""

    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    try:
        process.wait(timeout=1)
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=1)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _start_git_process(
    repository_root: Path, arguments: list[str]
) -> subprocess.Popen[bytes]:
    environment = {
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "0",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_DISCOVERY_ACROSS_FILESYSTEM": "0",
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_TERMINAL_PROMPT": "0",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": os.environ.get("PATH") or os.defpath,
    }
    try:
        process = subprocess.Popen(
            [
                "git",
                "--no-pager",
                "--no-replace-objects",
                "-c",
                "core.fsmonitor=false",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "core.untrackedCache=false",
                "-C",
                os.fspath(repository_root),
                *arguments,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            env=environment,
            start_new_session=True,
        )
    except OSError:
        raise ValidationFailure("Git repository verification is unavailable") from None
    if process.stdout is None:
        _terminate_git_process(process)
        raise ValidationFailure("Git repository verification has no output pipe")
    return process


def _consume_bounded_git_stdout(
    process: subprocess.Popen[bytes],
    *,
    maximum_bytes: int,
    timeout: float,
    consume: Any,
) -> int:
    """Stream one Git stdout pipe under one byte bound and aggregate deadline."""

    if maximum_bytes < 1 or timeout <= 0:
        _terminate_git_process(process)
        raise ValidationFailure("Git repository verification bound is invalid")
    output = process.stdout
    if output is None:
        _terminate_git_process(process)
        raise ValidationFailure("Git repository verification has no output pipe")
    selector = selectors.DefaultSelector()
    success = False
    total = 0
    deadline = time.monotonic() + timeout
    try:
        os.set_blocking(output.fileno(), False)
        selector.register(output.fileno(), selectors.EVENT_READ)
        reached_eof = False
        while not reached_eof:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValidationFailure("Git repository verification timed out")
            events = selector.select(remaining)
            if not events:
                raise ValidationFailure("Git repository verification timed out")
            for key, _ in events:
                try:
                    chunk = os.read(
                        key.fd,
                        min(64 * 1024, maximum_bytes + 1 - total),
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    reached_eof = True
                    break
                total += len(chunk)
                if total > maximum_bytes:
                    raise ValidationFailure(
                        "Git repository verification output exceeds its bound"
                    )
                consume(chunk)

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValidationFailure("Git repository verification timed out")
        try:
            return_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise ValidationFailure("Git repository verification timed out") from None
        if return_code != 0:
            raise ValidationFailure("Git repository verification failed")
        success = True
        return total
    except ValidationFailure:
        raise
    except (OSError, ValueError):
        raise ValidationFailure("Git repository verification failed") from None
    finally:
        try:
            selector.close()
        finally:
            output.close()
            if not success:
                _terminate_git_process(process)


def _git_output(
    repository_root: Path,
    arguments: list[str],
    *,
    maximum_bytes: int = MAX_GIT_METADATA_BYTES,
    timeout: float = GIT_TIMEOUT_SECONDS,
) -> bytes:
    output = bytearray()
    process = _start_git_process(repository_root, arguments)
    _consume_bounded_git_stdout(
        process,
        maximum_bytes=maximum_bytes,
        timeout=timeout,
        consume=output.extend,
    )
    return bytes(output)


def _single_git_line(payload: bytes, description: str) -> str:
    if not payload.endswith(b"\n") or payload.count(b"\n") != 1:
        raise ValidationFailure(f"Git {description} output is malformed")
    try:
        value = payload[:-1].decode("ascii", "strict")
    except UnicodeError:
        raise ValidationFailure(f"Git {description} output is malformed") from None
    if not value:
        raise ValidationFailure(f"Git {description} output is malformed")
    return value


def discover_repository_commit(repository_root: Path) -> str:
    """Return the clean repository HEAD used as the external evidence binding."""

    commit = _single_git_line(
        _git_output(
            repository_root,
            ["rev-parse", "--verify", "HEAD"],
            maximum_bytes=65,
        ),
        "HEAD",
    )
    if re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", commit) is None:
        raise ValidationFailure("Git HEAD output is not a legal object identifier")
    return commit


def discover_repository_object_format(repository_root: Path) -> str:
    object_format = _single_git_line(
        _git_output(
            repository_root,
            ["rev-parse", "--show-object-format"],
            maximum_bytes=7,
        ),
        "object-format",
    )
    if object_format not in {"sha1", "sha256"}:
        raise ValidationFailure("Git object-format output is unsupported")
    return object_format


def _git_tree_blob_mode(
    repository_root: Path, repository_commit: str, relative_path: str
) -> None:
    output = _git_output(
        repository_root,
        ["ls-tree", "-z", repository_commit, "--", relative_path],
        maximum_bytes=1_024,
    )
    entries = [entry for entry in output.split(b"\0") if entry]
    if len(entries) != 1:
        raise ValidationFailure("repository evidence path is not tracked exactly once")
    try:
        metadata, recorded_path = entries[0].split(b"\t", 1)
        mode, kind, _ = metadata.split(b" ", 2)
        decoded_path = recorded_path.decode("utf-8", "strict")
    except (UnicodeError, ValueError):
        raise ValidationFailure("repository evidence tree entry is malformed") from None
    if mode not in {b"100644", b"100755"} or kind != b"blob":
        raise ValidationFailure("repository evidence must be a regular tracked file")
    if decoded_path != relative_path:
        raise ValidationFailure("repository evidence path identity mismatch")


def _verify_no_hidden_index_entries(repository_root: Path) -> None:
    output = _git_output(
        repository_root,
        ["ls-files", "-v", "-z"],
        maximum_bytes=MAX_GIT_INDEX_BYTES,
    )
    if output and not output.endswith(b"\0"):
        raise ValidationFailure("Git index inspection output is malformed")
    for entry in output.split(b"\0"):
        if not entry:
            continue
        if len(entry) < 3 or entry[1:2] != b" ":
            raise ValidationFailure("Git index inspection output is malformed")
        tag = entry[0]
        if tag == ord("S") or ord("a") <= tag <= ord("z"):
            raise ValidationFailure(
                "Git index contains assume-unchanged or skip-worktree entries"
            )


def _git_blob_sha256(
    repository_root: Path,
    repository_commit: str,
    relative_path: str,
    *,
    maximum_bytes: int,
) -> tuple[int, str]:
    digest = hashlib.sha256()
    process = _start_git_process(
        repository_root,
        ["cat-file", "blob", f"{repository_commit}:{relative_path}"],
    )
    total = _consume_bounded_git_stdout(
        process,
        maximum_bytes=maximum_bytes,
        timeout=GIT_TIMEOUT_SECONDS,
        consume=digest.update,
    )
    return total, digest.hexdigest()


def _read_repository_file(
    repository_root: Path,
    relative_path: str,
    *,
    maximum_bytes: int,
    capture: bool,
) -> tuple[int, str, bytes | None]:
    path = PurePosixPath(relative_path)
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(
        os, "O_NOFOLLOW", 0
    )
    descriptors: list[int] = []
    try:
        descriptors.append(os.open(repository_root, directory_flags))
        for component in path.parts[:-1]:
            descriptor = os.open(component, directory_flags, dir_fd=descriptors[-1])
            if not stat.S_ISDIR(os.fstat(descriptor).st_mode):
                os.close(descriptor)
                raise ValidationFailure("repository path component is not a directory")
            descriptors.append(descriptor)
        descriptor = os.open(path.parts[-1], file_flags, dir_fd=descriptors[-1])
        descriptors.append(descriptor)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > maximum_bytes
        ):
            raise ValidationFailure("repository evidence must be one bounded regular file")
        digest = hashlib.sha256()
        captured = bytearray() if capture else None
        total = 0
        while total <= maximum_bytes:
            chunk = os.read(descriptor, min(64 * 1024, maximum_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
            if captured is not None:
                captured.extend(chunk)
        after = os.fstat(descriptor)
        if (
            total != before.st_size
            or total > maximum_bytes
            or _stable_stat_tuple(before) != _stable_stat_tuple(after)
        ):
            raise ValidationFailure("repository evidence changed while being read")
        return total, digest.hexdigest(), bytes(captured) if captured is not None else None
    except (OSError, IndexError):
        raise ValidationFailure("repository evidence cannot be opened safely") from None
    finally:
        for descriptor in reversed(descriptors):
            try:
                os.close(descriptor)
            except OSError:
                pass


def _repository_relative_path(repository_root: Path, path: Path) -> str:
    try:
        canonical_root = repository_root.resolve(strict=True)
        canonical_path = path.resolve(strict=True)
    except OSError:
        raise ValidationFailure("repository binding path is unavailable") from None
    if repository_root != canonical_root or path != canonical_path:
        raise ValidationFailure("repository binding paths must be absolute and canonical")
    try:
        relative = canonical_path.relative_to(canonical_root).as_posix()
    except ValueError:
        raise ValidationFailure("predeclaration must be inside the fixed repository") from None
    path_errors: list[str] = []
    if not _safe_repo_path(relative, "predeclaration_path", path_errors):
        raise ValidationFailure(path_errors[0])
    return relative


def _verify_repository_context(
    document: dict[str, Any],
    artifacts: dict[str, dict[str, Any]],
    context: RepositoryVerificationContext,
    errors: list[str],
) -> None:
    try:
        repository_root = context.repository_root
        predeclaration_relative = _repository_relative_path(
            repository_root, context.predeclaration_path
        )
        if not SHA256_RE.fullmatch(context.predeclaration_sha256):
            raise ValidationFailure("predeclaration binding digest is invalid")
        if (
            hashlib.sha256(canonical_json_line(document)).hexdigest()
            != context.predeclaration_sha256
        ):
            raise ValidationFailure(
                "validated document does not match the predeclaration digest"
            )

        actual_root = Path(
            _single_git_line(
                _git_output(
                    repository_root,
                    ["rev-parse", "--show-toplevel"],
                    maximum_bytes=MAX_GIT_METADATA_BYTES,
                ),
                "repository-root",
            )
        ).resolve(strict=True)
        if actual_root != repository_root:
            raise ValidationFailure("fixed repository root does not match Git")
        object_format = discover_repository_object_format(repository_root)
        if object_format != context.repository_object_format:
            raise ValidationFailure("repository object format differs from context")
        if document["source"].get("object_format") != object_format:
            raise ValidationFailure("source object format does not match Git")
        actual_head = discover_repository_commit(repository_root)
        if actual_head != context.repository_commit:
            raise ValidationFailure("repository HEAD differs from the declared evidence commit")
        expected_commit_length = 40 if object_format == "sha1" else 64
        if (
            len(context.repository_commit) != expected_commit_length
            or re.fullmatch(r"[0-9a-f]+", context.repository_commit) is None
        ):
            raise ValidationFailure("repository evidence commit is malformed")
        _verify_no_hidden_index_entries(repository_root)
        if _git_output(
            repository_root,
            [
                "status",
                "--porcelain=v1",
                "--untracked-files=all",
                "--ignore-submodules=none",
            ],
            maximum_bytes=MAX_GIT_METADATA_BYTES,
        ):
            raise ValidationFailure("collection requires an actually clean repository")
        predeclaration_size, predeclaration_digest, _ = _read_repository_file(
            repository_root,
            predeclaration_relative,
            maximum_bytes=MAX_DOCUMENT_BYTES,
            capture=False,
        )
        if predeclaration_digest != context.predeclaration_sha256:
            raise ValidationFailure("predeclaration bytes differ from the loaded digest")
        _git_tree_blob_mode(
            repository_root, context.repository_commit, predeclaration_relative
        )
        committed_size, committed_digest = _git_blob_sha256(
            repository_root,
            context.repository_commit,
            predeclaration_relative,
            maximum_bytes=MAX_DOCUMENT_BYTES,
        )
        if (committed_size, committed_digest) != (
            predeclaration_size,
            predeclaration_digest,
        ):
            raise ValidationFailure(
                "predeclaration is not byte-identical at the evidence commit"
            )

        total_declared_bytes = 0
        for artifact in artifacts.values():
            declared_size = artifact["size_bytes"]
            if declared_size > MAX_TOTAL_ARTIFACT_BYTES - total_declared_bytes:
                raise ValidationFailure(
                    "aggregate artifact verification exceeds the 1-GiB ceiling"
                )
            total_declared_bytes += declared_size

        raw_contracts: dict[str, dict[str, Any]] = {}
        for artifact_id in sorted(artifacts):
            artifact = artifacts[artifact_id]
            relative_path = artifact["path"]
            if (
                artifact["role"] == "raw_record_schema"
                and artifact["size_bytes"] > MAX_RAW_SCHEMA_BYTES
            ):
                raise ValidationFailure("raw-record contract exceeds its bound")
            size, digest, payload = _read_repository_file(
                repository_root,
                relative_path,
                maximum_bytes=artifact["size_bytes"],
                capture=artifact["role"] == "raw_record_schema",
            )
            if size != artifact["size_bytes"] or digest != artifact["sha256"]:
                raise ValidationFailure(
                    f"artifact {artifact_id!r} size or SHA-256 mismatch"
                )
            _git_tree_blob_mode(repository_root, context.repository_commit, relative_path)
            committed_size, committed_digest = _git_blob_sha256(
                repository_root,
                context.repository_commit,
                relative_path,
                maximum_bytes=artifact["size_bytes"],
            )
            if (committed_size, committed_digest) != (size, digest):
                raise ValidationFailure(
                    f"artifact {artifact_id!r} is not byte-identical at the evidence commit"
                )
            if artifact["role"] == "raw_record_schema":
                if size > MAX_RAW_SCHEMA_BYTES or payload is None:
                    raise ValidationFailure("raw-record contract exceeds its bound")
                raw_contracts[artifact_id] = load_predeclaration_bytes(payload)
        referenced_contract = document["result_binding"].get(
            "raw_record_schema_artifact_id"
        )
        if set(raw_contracts) != {referenced_contract}:
            raise ValidationFailure(
                "exactly one validated referenced raw-record contract is required"
            )
        raw_errors: list[str] = []
        _validate_raw_record_contract(
            raw_contracts[referenced_contract], raw_errors
        )
        if raw_errors:
            raise ValidationFailure(raw_errors[0])
    except (UnicodeError, ValidationFailure) as error:
        errors.append(f"repository_verification: {error}")
    except Exception as error:
        errors.append(
            "repository_verification: failed closed on " + type(error).__name__
        )


def _validate_predeclaration(
    document: Any,
    *,
    require_collection_ready: bool,
    repository_context: RepositoryVerificationContext | None,
) -> list[str]:
    errors: list[str] = []
    if not _keys(document, TOP_LEVEL_KEYS, "document", errors):
        return errors
    if document["contract_id"] != CONTRACT_ID:
        errors.append("contract_id mismatch")
    if document["classification"] != CLASSIFICATION:
        errors.append("classification mismatch")
    _enum(document["state"], {"frozen", "incomplete"}, "state", errors)
    _enum(
        document["collection_readiness"],
        {"collection_ready", "not_collection_ready"},
        "collection_readiness",
        errors,
    )
    version = document["contract_version"]
    if _keys(version, {"major", "minor"}, "contract_version", errors):
        if not _typed_equal(version, {"major": 1, "minor": 0}):
            errors.append("contract_version must be exactly 1.0")

    decision = document["decision"]
    if _keys(decision, {"adr_id", "adr_path", "performance_budgets_path"}, "decision", errors):
        if decision["adr_id"] != "ADR-0013":
            errors.append("decision.adr_id must be ADR-0013")
        if decision["adr_path"] != "docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md":
            errors.append("decision.adr_path mismatch")
        if decision["performance_budgets_path"] != "docs/PERFORMANCE_BUDGETS.md":
            errors.append("decision.performance_budgets_path mismatch")

    platform = document["platform"]
    if _keys(platform, {"delivery_order", "early_probe", "later_platform_artifacts", "measurement_stage"}, "platform", errors):
        if platform["measurement_stage"] != "linux_desktop":
            errors.append("only the Linux desktop measurement stage is permitted")
        if platform["delivery_order"] != PLATFORM_ORDER:
            errors.append("platform delivery order drift")
        if platform["early_probe"] != "none":
            errors.append("this Linux contract cannot authorize an early later-platform probe")
        if platform["later_platform_artifacts"] != []:
            errors.append("later-platform artifacts are forbidden in this contract")

    expected_moratoria = {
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
    }
    if not _typed_equal(document["moratoria"], expected_moratoria):
        errors.append("both independent moratoria must remain exactly active")
    if document["nonclaims"] != NONCLAIMS:
        errors.append("nonclaims must equal the fixed sorted list")

    artifact_ids, artifact_roles, artifacts = _validate_artifacts(
        document["artifacts"], errors
    )
    _validate_source(document["source"], errors)
    active_coverage, omitted_coverage = _validate_candidate_coverage(
        document["candidate_coverage"], artifacts, errors
    )
    candidate_ids, candidates = _validate_candidates(
        document["candidates"], artifacts, errors
    )
    environment_ids, environments = _validate_environments(
        document["environments"], artifacts, errors
    )
    workload_ids, workload_categories = _validate_workloads(
        document["workloads"], artifacts, errors
    )
    metric_ids, metric_categories, metrics = _validate_metrics(
        document["metrics"], artifacts, errors
    )
    _, trial_plans = _validate_trial_plans(
        document["trial_plans"],
        candidate_ids,
        environment_ids,
        workload_ids,
        metric_ids,
        artifacts,
        errors,
    )
    hard_gate_ids = _validate_hard_gates(
        document["hard_gates"],
        candidate_ids,
        metric_ids,
        metrics,
        artifacts,
        errors,
    )
    scoring_dimensions = _validate_scoring(
        document["scoring"], metric_ids, metrics, artifacts, errors
    )
    _validate_accessibility(document["accessibility"], artifacts, errors)
    _validate_privacy(document["privacy"], errors)
    _validate_result_binding(document["result_binding"], artifacts, errors)

    structurally_incomplete = document["state"] == "incomplete"
    explicitly_not_ready = document["collection_readiness"] == "not_collection_ready"
    if structurally_incomplete != explicitly_not_ready:
        errors.append("incomplete state must pair with not_collection_ready, frozen with collection_ready")

    if not require_collection_ready:
        if not structurally_incomplete or not explicitly_not_ready:
            errors.append("structural-incomplete mode accepts only the explicit incomplete example state")
        return errors

    # Do not traverse malformed nested values again while computing aggregate
    # readiness coverage. Any structural error already blocks collection.
    if errors:
        return errors

    if document["state"] != "frozen" or document["collection_readiness"] != "collection_ready":
        errors.append("collection is blocked until state=frozen and collection_readiness=collection_ready")
    if document["source"].get("status") != "recorded" or document["source"].get("dirty") is not False:
        errors.append(
            "collection requires recorded clean source metadata for external HEAD binding"
        )
    missing_roles = sorted(REQUIRED_ARTIFACT_ROLES - artifact_roles)
    if missing_roles:
        errors.append(f"collection is missing artifact roles {missing_roles}")
    if set(active_coverage) | set(omitted_coverage) != CANDIDATE_PATHS:
        errors.append("every ADR-0013 candidate path must be active or have hard-gate-failure evidence")
    if set(active_coverage.values()) != candidate_ids:
        errors.append("active candidate coverage must match candidates exactly")
    for path_id, candidate_id in active_coverage.items():
        candidate = candidates.get(candidate_id)
        if candidate is not None and candidate["path_id"] != path_id:
            errors.append(f"candidate {candidate_id!r} path does not match coverage")
    gtk_id = active_coverage.get("gtk4_gtk_rs")
    if gtk_id is None or candidates.get(gtk_id, {}).get("role") != "gtk_control":
        errors.append("collection requires an active GTK4/gtk-rs Linux control")
    serious = [
        candidate
        for candidate in candidates.values()
        if candidate.get("role") == "serious_candidate"
    ]
    if len(serious) < 3:
        errors.append("collection requires at least three materially different serious candidates")
    boundaries = [candidate.get("boundary_kind") for candidate in serious]
    if len(boundaries) != len(set(boundaries)):
        errors.append("serious candidates must use materially distinct boundaries")

    if not environment_ids:
        errors.append("collection requires pinned Linux environments")
    else:
        families = {entry["distribution"]["family"] for entry in environments}
        desktops = {entry["desktop"]["desktop_environment"] for entry in environments}
        sessions = {entry["desktop"]["session_type"] for entry in environments}
        combinations = {
            (
                entry["distribution"]["family"],
                entry["desktop"]["desktop_environment"],
                entry["desktop"]["session_type"],
            )
            for entry in environments
        }
        if families != {"arch", "debian"}:
            errors.append("environment matrix must cover Debian and dated Arch")
        if desktops != {"gnome", "kde"}:
            errors.append("environment matrix must cover GNOME and KDE")
        if sessions != {"wayland", "x11"}:
            errors.append("environment matrix must cover native Wayland and labeled X11")
        if combinations != REQUIRED_ENVIRONMENT_COMBINATIONS:
            errors.append(
                "environment matrix must cover every distribution/desktop/session combination"
            )
        if not any(entry["reference_8_gib"] is True for entry in environments):
            errors.append("environment matrix requires the named 8-GiB reference machine")
        if not any(entry["desktop"]["scale_percent"] == 200 for entry in environments):
            errors.append("environment matrix requires the 200-percent accessibility case")
    if workload_categories != WORKLOAD_CATEGORIES:
        errors.append(f"workload categories incomplete: missing {sorted(WORKLOAD_CATEGORIES - workload_categories)}")
    if metric_categories != METRIC_CATEGORIES:
        errors.append(f"metric categories incomplete: missing {sorted(METRIC_CATEGORIES - metric_categories)}")
    if not trial_plans:
        errors.append("collection requires predeclared trial plans")
    else:
        complete_plans = [
            plan
            for plan in trial_plans
            if set(plan["candidate_ids"]) == candidate_ids
            and set(plan["environment_ids"]) == environment_ids
            and set(plan["workload_ids"]) == workload_ids
            and set(plan["metric_ids"]) == metric_ids
            and plan["coverage_model"] == "full_cartesian_product"
        ]
        if not complete_plans:
            errors.append(
                "trial plans require one explicit full Cartesian candidate/environment/workload/metric plan"
            )
    if hard_gate_ids != HARD_GATE_IDS:
        errors.append("hard-gate set is incomplete")
    for gate in document["hard_gates"]:
        if set(gate["candidate_ids"]) != candidate_ids:
            errors.append(
                f"hard gate {gate['gate_id']!r} must apply to every active candidate"
            )
    if scoring_dimensions != SCORING_DIMENSIONS or document["scoring"].get("status") != "predeclared":
        errors.append("all five scoring dimensions must be predeclared")
    if document["accessibility"].get("status") != "predeclared":
        errors.append("accessibility protocol must be predeclared")
    if document["privacy"].get("raw_access") == "not_configured":
        errors.append("privacy.raw_access must be configured before collection")
    if document["result_binding"].get("status") != "predeclared":
        errors.append("raw-result digest binding must be predeclared before collection")
    if not errors:
        if repository_context is None:
            errors.append(
                "collection-ready validation requires an explicit repository verification context"
            )
        else:
            _verify_repository_context(document, artifacts, repository_context, errors)
    return errors


def validate_predeclaration(
    document: Any,
    *,
    require_collection_ready: bool,
    repository_context: RepositoryVerificationContext | None = None,
) -> list[str]:
    """Validate without raising for any bounded JSON-compatible semantic value."""

    try:
        return _validate_predeclaration(
            document,
            require_collection_ready=require_collection_ready,
            repository_context=repository_context,
        )
    except Exception as error:
        return ["semantic validation failed closed on " + type(error).__name__]


def derive_raw_record_lookup(
    document: Any,
    *,
    repository_context: RepositoryVerificationContext,
) -> RawRecordValidationLookup:
    """Derive immutable record membership only from verified ready semantics."""

    errors = validate_predeclaration(
        document,
        require_collection_ready=True,
        repository_context=repository_context,
    )
    if errors:
        raise ValidationFailure(
            "raw-record lookup requires a verified collection-ready predeclaration: "
            + errors[0]
        )
    try:
        metric_units = tuple(
            sorted((metric["metric_id"], metric["unit"]) for metric in document["metrics"])
        )
        trial_plans = tuple(
            RawRecordTrialPlanLookup(
                trial_plan_id=plan["trial_plan_id"],
                candidate_ids=frozenset(plan["candidate_ids"]),
                environment_ids=frozenset(plan["environment_ids"]),
                workload_ids=frozenset(plan["workload_ids"]),
                metric_ids=frozenset(plan["metric_ids"]),
                exclusion_rule_ids=frozenset(
                    rule["rule_id"] for rule in plan["exclusion_rules"]
                ),
                trial_count=plan["trial_count"],
            )
            for plan in document["trial_plans"]
        )
    except (KeyError, TypeError, ValueError):
        raise ValidationFailure(
            "verified predeclaration could not produce a raw-record lookup"
        ) from None
    return RawRecordValidationLookup(
        predeclaration_sha256=repository_context.predeclaration_sha256,
        repository_commit=repository_context.repository_commit,
        metric_units=metric_units,
        trial_plans=trial_plans,
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument(
        "--mode",
        choices=("collection-ready", "structural-incomplete"),
        default="collection-ready",
    )
    options = parser.parse_args(arguments)
    try:
        document, digest = load_predeclaration(options.path)
    except ValidationFailure as error:
        print(f"invalid: {error}", file=sys.stderr)
        return 1
    require_collection_ready = options.mode == "collection-ready"
    repository_context: RepositoryVerificationContext | None = None
    errors = validate_predeclaration(
        document, require_collection_ready=require_collection_ready
    )
    missing_context = (
        "collection-ready validation requires an explicit repository verification context"
    )
    if require_collection_ready and errors == [missing_context]:
        try:
            repository_commit = discover_repository_commit(FIXED_REPOSITORY_ROOT)
            repository_object_format = discover_repository_object_format(
                FIXED_REPOSITORY_ROOT
            )
            repository_context = RepositoryVerificationContext(
                repository_root=FIXED_REPOSITORY_ROOT,
                repository_commit=repository_commit,
                repository_object_format=repository_object_format,
                predeclaration_path=options.path.resolve(strict=True),
                predeclaration_sha256=digest,
            )
        except (OSError, UnicodeError, ValidationFailure) as error:
            errors = [f"repository_verification: {error}"]
        else:
            errors = validate_predeclaration(
                document,
                require_collection_ready=True,
                repository_context=repository_context,
            )
    if errors:
        for error in errors:
            print(f"invalid: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "collection_ready": options.mode == "collection-ready",
                "passed": True,
                **(
                    {"repository_commit": repository_context.repository_commit}
                    if repository_context is not None
                    else {}
                ),
                **(
                    {
                        "repository_object_format": repository_context.repository_object_format
                    }
                    if repository_context is not None
                    else {}
                ),
                "sha256": digest,
            },
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
