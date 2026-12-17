#!/usr/bin/env python3
"""Validate the machine-readable Phase-0 gate matrix.

This validator is deliberately offline and fail closed.  The JSON companion is
traceability metadata, not product, platform-support, or gate-passing evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
from typing import Any, Final


ROOT: Final = Path(__file__).resolve().parent.parent
CONTRACT_ID: Final = "org.wobbegong.phase0-gate-matrix/v1"
CLASSIFICATION: Final = "phase0_traceability_snapshot_not_product_evidence"
SNAPSHOT_DATE: Final = "2026-08-29"
MAX_DOCUMENT_BYTES: Final = 512 * 1024
MAX_DEPTH: Final = 12
MAX_NODES: Final = 8192
MAX_KEYS: Final = 64
MAX_ITEMS: Final = 256
MAX_STRING_BYTES: Final = 4096
MIN_INTEGER: Final = -(2**63)
MAX_INTEGER: Final = 2**63 - 1
KEY_RE: Final = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.-]{0,127}$")
GATE_ID_RE: Final = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
DATE_RE: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")

STATUS_VOCABULARY: Final = [
    {
        "meaning": "Maintained prose exists, but implementation or review may still be open",
        "status": "present/documentary",
    },
    {
        "meaning": "Bounded executable evidence exists only for the explicitly named local fixture",
        "status": "partial/synthetic",
    },
    {
        "meaning": "A required decision, implementation, test, or independent review is missing",
        "status": "open",
    },
    {
        "meaning": "Completion requires an unavailable tool/runtime/device or externally verifiable repository state",
        "status": "environment-blocked",
    },
    {
        "meaning": "Proceeding would require a policy choice the repository cannot infer",
        "status": "owner-decision",
    },
    {
        "meaning": "Specifications/models are permitted, but live capability is deliberately prohibited",
        "status": "moratorium-gated",
    },
    {
        "meaning": "The complete named gate has retained, reviewable evidence under its declared assumptions",
        "status": "pass",
    },
]
STATUSES: Final = tuple(item["status"] for item in STATUS_VOCABULARY)
BLOCKER_CLASSES: Final = [
    "decision",
    "environment",
    "evidence",
    "implementation",
    "moratorium",
    "none",
    "owner-decision",
    "review",
]
OWNER_ROLES: Final = [
    "documentation-maintainer",
    "linux-client-owner",
    "protocol-owner",
    "release-owner",
    "repository-owner",
    "research-owner",
    "security-owner",
    "unassigned",
]
CLAIMS: Final = [
    "blocker-status-only",
    "bounded-synthetic-evidence-only",
    "complete-gate-pass",
    "decision-required-only",
    "documentary-presence-only",
    "specification-or-valueless-model-only",
]
CLAIM_BY_STATUS: Final = {
    "environment-blocked": "blocker-status-only",
    "moratorium-gated": "specification-or-valueless-model-only",
    "open": "blocker-status-only",
    "owner-decision": "decision-required-only",
    "partial/synthetic": "bounded-synthetic-evidence-only",
    "pass": "complete-gate-pass",
    "present/documentary": "documentary-presence-only",
}
OUTCOME_BY_STATUS: Final = {
    "environment-blocked": "environment-unavailable",
    "moratorium-gated": "moratorium-active",
    "open": "required-proof-missing",
    "owner-decision": "owner-decision-required",
    "partial/synthetic": "bounded-synthetic-evidence-present",
    "pass": "complete-gate-pass",
    "present/documentary": "documentary-evidence-present",
}
ALLOWED_BLOCKERS: Final = {
    "environment-blocked": {"environment"},
    "moratorium-gated": {"moratorium"},
    "open": {"decision", "evidence", "implementation", "review"},
    "owner-decision": {"owner-decision"},
    "partial/synthetic": {"evidence", "implementation"},
    "pass": {"none"},
    "present/documentary": {"evidence", "review"},
}
COMMIT_REQUIREMENTS: Final = {
    "later-explicit-adr-after-independent-review",
    "normal-clean-tracked-head",
}
ENVIRONMENTS: Final = {
    "deterministic-simulation",
    "independent-security-review",
    "linux-clean-package-machines",
    "linux-desktop",
    "linux-displayed-accessibility",
    "linux-wayland-portal-media",
    "multi-node-test-network",
    "repository-offline",
}

EXPECTED_GATE_STATUSES: Final = {
    "capacity.contributor_consent_pause_and_drain": "present/documentary",
    "capacity.encrypted_object_durability": "open",
    "capacity.exact_class_personal_storage": "partial/synthetic",
    "capacity.installation_physical_accounting": "partial/synthetic",
    "capacity.participating_bandwidth_and_relays": "partial/synthetic",
    "capacity.useful_capacity_claim": "open",
    "communication.adapter_capability_and_imports": "present/documentary",
    "communication.carrier_envelope_and_paths": "partial/synthetic",
    "communication.hosted_media_and_extensions": "present/documentary",
    "communication.webrtc_sfu_protected_media": "open",
    "linux.accessibility_and_localization": "environment-blocked",
    "linux.candidate_measurement_readiness": "environment-blocked",
    "linux.common_candidate_vertical_slice": "partial/synthetic",
    "linux.files_links_notifications_and_oauth": "open",
    "linux.framework_selection": "open",
    "linux.native_secure_storage_and_local_state": "open",
    "linux.packaging_and_updates": "owner-decision",
    "linux.shared_logical_client_boundary": "partial/synthetic",
    "linux.wayland_capture_audio_media_and_sfu_e2ee": "open",
    "product.consequential_decisions": "open",
    "product.cryptographic_suite_and_lifecycle": "open",
    "product.human_readable_artifact_set": "present/documentary",
    "product.machine_readable_contracts_and_vectors": "open",
    "product.native_protocol_and_authorization": "open",
    "product.performance_method_and_budgets": "partial/synthetic",
    "product.product_model_and_trust_flows": "present/documentary",
    "research.fixed_runner_compute": "moratorium-gated",
    "research.live_economic_or_anonymous_workloads": "moratorium-gated",
    "research.mandatory_shielded_fixed_supply": "moratorium-gated",
    "research.private_market_and_reservations": "moratorium-gated",
    "research.uniform_private_reclamation": "moratorium-gated",
}
EXPECTED_GATE_IDS: Final = sorted(EXPECTED_GATE_STATUSES)
PLATFORM: Final = {
    "active_stage": "linux_desktop",
    "delivery_order": [
        "linux_desktop",
        "grapheneos_no_google",
        "broader_android",
        "apple",
    ],
    "early_later_platform_boundary_probe_used": False,
    "later_platform_implementation_authorized": False,
}
REPOSITORY_CONTEXT: Final = {
    "evidence_scope": "managed-workspace-snapshot-only",
    "git_state": "mounted-dot-git-placeholder-without-externally-verifiable-tracked-head",
    "normal_clean_tracked_head_available": False,
}
STATUS_OVERLAYS: Final = [
    {
        "gate_id": "linux.packaging_and_updates",
        "status": "open",
    }
]
MORATORIA: Final = [
    {
        "blocks": [
            "live-or-value-bearing-token-wallet-reward-or-validator-network",
            "live-auction-slashing-contract-bridge-cash-path-or-public-market",
        ],
        "independent_from": "workload-safety",
        "moratorium_id": "crypto-economic",
        "status": "active",
    },
    {
        "blocks": [
            "external-anonymous-job-intake",
            "requester-supplied-code-private-ai-work-or-training-fine-tuning",
        ],
        "independent_from": "crypto-economic",
        "moratorium_id": "workload-safety",
        "status": "active",
    },
]
AGGREGATE: Final = {
    "aggregate_pass_count": 0,
    "candidate_measurement_readiness": {
        "gate_id": "linux.candidate_measurement_readiness",
        "ready": False,
        "status": "environment-blocked",
    },
    "installable_linux_readiness": {
        "installable_client_exists": False,
        "ready": False,
        "required_gate_ids": [
            "linux.candidate_measurement_readiness",
            "linux.framework_selection",
            "linux.packaging_and_updates",
        ],
        "separate_from": "linux.candidate_measurement_readiness",
        "status": "open",
    },
    "mandatory_gate_count": 31,
    "phase0_exit_passed": False,
    "serious_candidate_count": 0,
}


class ValidationFailure(ValueError):
    """Raised when a matrix or its schema projection is malformed."""


class _DuplicateKey(ValueError):
    pass


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(f"duplicate key: {key}")
        result[key] = value
    return result


def _reject_float(_: str) -> None:
    raise ValueError("floating-point numbers are forbidden")


def _reject_constant(_: str) -> None:
    raise ValueError("non-finite numbers are forbidden")


def _validate_shape(value: Any, depth: int = 0, nodes: list[int] | None = None) -> None:
    if nodes is None:
        nodes = [0]
    nodes[0] += 1
    if nodes[0] > MAX_NODES:
        raise ValidationFailure("document exceeds the node limit")
    if depth > MAX_DEPTH:
        raise ValidationFailure("document exceeds the nesting limit")
    if value is None or isinstance(value, float):
        raise ValidationFailure("null and floating-point values are forbidden")
    if type(value) is bool:
        return
    if type(value) is int:
        if not MIN_INTEGER <= value <= MAX_INTEGER:
            raise ValidationFailure("integer is outside the signed 64-bit profile")
        return
    if isinstance(value, str):
        try:
            encoded = value.encode("utf-8", "strict")
        except UnicodeEncodeError:
            raise ValidationFailure("strings must contain Unicode scalar values") from None
        if len(encoded) > MAX_STRING_BYTES:
            raise ValidationFailure("string exceeds the byte limit")
        return
    if isinstance(value, list):
        if len(value) > MAX_ITEMS:
            raise ValidationFailure("array exceeds the item limit")
        for item in value:
            _validate_shape(item, depth + 1, nodes)
        return
    if isinstance(value, dict):
        if len(value) > MAX_KEYS:
            raise ValidationFailure("object exceeds the key limit")
        for key, item in value.items():
            if not isinstance(key, str) or KEY_RE.fullmatch(key) is None:
                raise ValidationFailure(f"invalid object key: {key!r}")
            _validate_shape(item, depth + 1, nodes)
        return
    raise ValidationFailure(f"unsupported JSON value: {type(value).__name__}")


def load_json_bytes(payload: bytes) -> dict[str, Any]:
    if not payload or len(payload) > MAX_DOCUMENT_BYTES:
        raise ValidationFailure("document is empty or exceeds 512 KiB")
    if b"\r" in payload or not payload.endswith(b"\n"):
        raise ValidationFailure("document must use LF and end with one LF")
    try:
        document = json.loads(
            payload.decode("utf-8", "strict"),
            object_pairs_hook=_strict_pairs,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError) as error:
        raise ValidationFailure(f"invalid strict JSON: {error}") from None
    if not isinstance(document, dict):
        raise ValidationFailure("top-level value must be an object")
    _validate_shape(document)
    return document


def _stable_stat(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def load_json(path: Path) -> tuple[dict[str, Any], str]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ValidationFailure("document is unavailable") from None
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_nlink != 1
            or before.st_size < 1
            or before.st_size > MAX_DOCUMENT_BYTES
        ):
            raise ValidationFailure("document must be one bounded regular file")
        payload = bytearray()
        while len(payload) <= MAX_DOCUMENT_BYTES:
            part = os.read(descriptor, min(16384, MAX_DOCUMENT_BYTES + 1 - len(payload)))
            if not part:
                break
            payload.extend(part)
        after = os.fstat(descriptor)
        if len(payload) != before.st_size or _stable_stat(before) != _stable_stat(after):
            raise ValidationFailure("document changed while being read")
    except OSError:
        raise ValidationFailure("document could not be read") from None
    finally:
        os.close(descriptor)
    raw = bytes(payload)
    return load_json_bytes(raw), hashlib.sha256(raw).hexdigest()


def _keys(value: Any, expected: set[str], where: str, errors: list[str]) -> bool:
    if not isinstance(value, dict):
        errors.append(f"{where}: expected object")
        return False
    missing = sorted(expected - set(value))
    extra = sorted(set(value) - expected)
    if missing:
        errors.append(f"{where}: missing keys {missing}")
    if extra:
        errors.append(f"{where}: unknown keys {extra}")
    return not missing and not extra


def _typed_equal(actual: Any, expected: Any) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return set(actual) == set(expected) and all(
            _typed_equal(actual[key], expected[key]) for key in expected
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _typed_equal(left, right) for left, right in zip(actual, expected)
        )
    return bool(actual == expected)


def _exact(actual: Any, expected: Any, where: str, errors: list[str]) -> None:
    if not _typed_equal(actual, expected):
        errors.append(f"{where}: exact value mismatch")


def _string_list(
    value: Any,
    where: str,
    errors: list[str],
    *,
    allowed: set[str] | None = None,
) -> bool:
    if not isinstance(value, list):
        errors.append(f"{where}: expected array")
        return False
    if any(not isinstance(item, str) or not item for item in value):
        errors.append(f"{where}: entries must be nonempty strings")
        return False
    if value != sorted(set(value)):
        errors.append(f"{where}: entries must be sorted and unique")
    if allowed is not None:
        unknown = sorted(set(value) - allowed)
        if unknown:
            errors.append(f"{where}: unknown entries {unknown}")
    return True


def _artifact_path(value: str, where: str, errors: list[str]) -> None:
    if "\\" in value or any(ord(character) < 32 for character in value):
        errors.append(f"{where}: unsafe artifact path")
        return
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        errors.append(f"{where}: artifact path must be safe and repository-relative")
        return
    target = ROOT.joinpath(*path.parts)
    try:
        resolved = target.resolve(strict=True)
        resolved.relative_to(ROOT.resolve(strict=True))
    except (OSError, ValueError):
        errors.append(f"{where}: artifact does not resolve inside the repository")
        return
    if target.is_symlink() or not resolved.is_file():
        errors.append(f"{where}: artifact must be a non-symlink regular file")


def _validate_gate(value: Any, index: int, errors: list[str]) -> str | None:
    where = f"gates[{index}]"
    expected_keys = {
        "blocker_class",
        "claim_permitted",
        "evidence",
        "gate_id",
        "last_observed_result",
        "mandatory",
        "owner_role",
        "required_context",
        "status",
    }
    if not _keys(value, expected_keys, where, errors):
        return value.get("gate_id") if isinstance(value, dict) else None
    gate_id = value["gate_id"]
    status = value["status"]
    if not isinstance(gate_id, str) or GATE_ID_RE.fullmatch(gate_id) is None:
        errors.append(f"{where}.gate_id: invalid gate identifier")
        gate_id = None
    if status not in STATUSES:
        errors.append(f"{where}.status: unknown status")
    elif gate_id in EXPECTED_GATE_STATUSES and status != EXPECTED_GATE_STATUSES[gate_id]:
        errors.append(f"{where}.status: prose-matrix status mismatch")
    if value["mandatory"] is not True:
        errors.append(f"{where}.mandatory: every listed Phase-0 gate is mandatory")
    if value["blocker_class"] not in BLOCKER_CLASSES:
        errors.append(f"{where}.blocker_class: unknown blocker class")
    elif status in ALLOWED_BLOCKERS and value["blocker_class"] not in ALLOWED_BLOCKERS[status]:
        errors.append(f"{where}.blocker_class: incompatible with status")
    if value["owner_role"] not in OWNER_ROLES:
        errors.append(f"{where}.owner_role: unknown owner role")
    if status in CLAIM_BY_STATUS and value["claim_permitted"] != CLAIM_BY_STATUS[status]:
        errors.append(f"{where}.claim_permitted: status laundering is forbidden")

    evidence = value["evidence"]
    if _keys(evidence, {"artifacts", "commands"}, f"{where}.evidence", errors):
        if _string_list(evidence["artifacts"], f"{where}.evidence.artifacts", errors):
            if not evidence["artifacts"]:
                errors.append(f"{where}.evidence.artifacts: at least one exact artifact is required")
            for item_index, path in enumerate(evidence["artifacts"]):
                _artifact_path(path, f"{where}.evidence.artifacts[{item_index}]", errors)
        if _string_list(evidence["commands"], f"{where}.evidence.commands", errors):
            for command_index, command in enumerate(evidence["commands"]):
                if len(command.encode("utf-8")) > 2048 or any(
                    ord(character) < 32 for character in command
                ):
                    errors.append(
                        f"{where}.evidence.commands[{command_index}]: command must be one bounded printable line"
                    )

    context = value["required_context"]
    if _keys(context, {"commit", "environments"}, f"{where}.required_context", errors):
        if context["commit"] not in COMMIT_REQUIREMENTS:
            errors.append(f"{where}.required_context.commit: unknown requirement")
        _string_list(
            context["environments"],
            f"{where}.required_context.environments",
            errors,
            allowed=ENVIRONMENTS,
        )
        if isinstance(context["environments"], list) and not context["environments"]:
            errors.append(f"{where}.required_context.environments: cannot be empty")

    result = value["last_observed_result"]
    if _keys(result, {"date", "outcome", "summary"}, f"{where}.last_observed_result", errors):
        if result["date"] != SNAPSHOT_DATE or DATE_RE.fullmatch(str(result["date"])) is None:
            errors.append(f"{where}.last_observed_result.date: snapshot date mismatch")
        if status in OUTCOME_BY_STATUS and result["outcome"] != OUTCOME_BY_STATUS[status]:
            errors.append(f"{where}.last_observed_result.outcome: status/result mismatch")
        summary = result["summary"]
        if (
            not isinstance(summary, str)
            or not summary
            or len(summary.encode("utf-8")) > 1024
            or any(ord(character) < 32 for character in summary)
        ):
            errors.append(f"{where}.last_observed_result.summary: invalid bounded summary")
    return gate_id


def validate_matrix(document: Any) -> list[str]:
    """Return every semantic error without promoting any gate by inference."""

    errors: list[str] = []
    try:
        top_keys = {
            "aggregate",
            "blocker_class_vocabulary",
            "claim_vocabulary",
            "classification",
            "contract_id",
            "contract_version",
            "gates",
            "moratoria",
            "owner_role_vocabulary",
            "platform",
            "repository_context",
            "snapshot_date",
            "source_document",
            "status_overlays",
            "status_vocabulary",
        }
        if not _keys(document, top_keys, "matrix", errors):
            return errors
        _exact(document["contract_id"], CONTRACT_ID, "contract_id", errors)
        _exact(document["contract_version"], {"major": 1, "minor": 0}, "contract_version", errors)
        _exact(document["classification"], CLASSIFICATION, "classification", errors)
        _exact(document["snapshot_date"], SNAPSHOT_DATE, "snapshot_date", errors)
        _exact(document["source_document"], "docs/PHASE0_GATE_MATRIX.md", "source_document", errors)
        _exact(document["status_overlays"], STATUS_OVERLAYS, "status_overlays", errors)
        _exact(document["status_vocabulary"], STATUS_VOCABULARY, "status_vocabulary", errors)
        _exact(document["blocker_class_vocabulary"], BLOCKER_CLASSES, "blocker_class_vocabulary", errors)
        _exact(document["owner_role_vocabulary"], OWNER_ROLES, "owner_role_vocabulary", errors)
        _exact(document["claim_vocabulary"], CLAIMS, "claim_vocabulary", errors)
        _exact(document["aggregate"], AGGREGATE, "aggregate", errors)
        _exact(document["platform"], PLATFORM, "platform", errors)
        _exact(document["repository_context"], REPOSITORY_CONTEXT, "repository_context", errors)
        _exact(document["moratoria"], MORATORIA, "moratoria", errors)
        gates = document["gates"]
        if not isinstance(gates, list):
            errors.append("gates: expected array")
            return errors
        gate_ids = [_validate_gate(gate, index, errors) for index, gate in enumerate(gates)]
        if gate_ids != EXPECTED_GATE_IDS:
            errors.append("gates: gate IDs must exactly match the 31 sorted prose-matrix rows")
        if len(set(item for item in gate_ids if isinstance(item, str))) != len(gate_ids):
            errors.append("gates: gate IDs must be unique")
        pass_count = sum(
            1 for gate in gates if isinstance(gate, dict) and gate.get("status") == "pass"
        )
        if pass_count != 0 or pass_count != document["aggregate"]["aggregate_pass_count"]:
            errors.append("aggregate: no Phase-0 gate may be reported as passed")
        serious_count = document["aggregate"]["serious_candidate_count"]
        if type(serious_count) is not int or serious_count != 0:
            errors.append("aggregate: serious candidate count must remain zero")
    except (KeyError, TypeError, UnicodeError, ValueError) as error:
        errors.append(f"matrix: malformed value ({error})")
    return errors


def validate_schema_projection(document: Any) -> list[str]:
    """Check that the checked JSON Schema remains aligned with this validator."""

    errors: list[str] = []
    try:
        if document.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            errors.append("schema: draft identifier mismatch")
        if document.get("$id") != "https://wobbegong.invalid/schemas/phase0-gate-matrix.v1.json":
            errors.append("schema: stable identifier mismatch")
        if document.get("type") != "object" or document.get("additionalProperties") is not False:
            errors.append("schema: top-level object must be closed")
        required = document.get("required")
        properties = document.get("properties")
        if not isinstance(required, list) or not isinstance(properties, dict) or sorted(required) != sorted(properties):
            errors.append("schema: every top-level property must be required")
        definitions = document.get("$defs")
        gate = definitions.get("gate") if isinstance(definitions, dict) else None
        if not isinstance(gate, dict) or gate.get("additionalProperties") is not False:
            errors.append("schema: gate objects must be closed")
        else:
            gate_properties = gate.get("properties", {})
            if gate_properties.get("gate_id", {}).get("enum") != EXPECTED_GATE_IDS:
                errors.append("schema: gate identifier enum mismatch")
            if gate_properties.get("status", {}).get("enum") != list(STATUSES):
                errors.append("schema: status enum mismatch")
            if gate_properties.get("blocker_class", {}).get("enum") != BLOCKER_CLASSES:
                errors.append("schema: blocker class enum mismatch")
            if gate_properties.get("owner_role", {}).get("enum") != OWNER_ROLES:
                errors.append("schema: owner role enum mismatch")
            if gate_properties.get("claim_permitted", {}).get("enum") != CLAIMS:
                errors.append("schema: claim enum mismatch")
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        errors.append(f"schema: malformed projection ({error})")
    return errors


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    options = parser.parse_args(arguments)
    try:
        document, digest = load_json(options.path)
    except ValidationFailure as error:
        print(f"invalid: {error}", file=sys.stderr)
        return 1
    errors = validate_matrix(document)
    if errors:
        for error in errors:
            print(f"invalid: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "aggregate_pass_count": 0,
                "mandatory_gate_count": 31,
                "passed": True,
                "phase0_exit_passed": False,
                "sha256": digest,
            },
            separators=(",", ":"),
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
