#!/usr/bin/env python3
"""Validate the master-plan documentation traceability ledger.

The ledger proves bounded documentation coverage only.  It deliberately keeps
every delivery-complete count at zero and cannot promote prose, a proposed ADR,
or synthetic evidence into product, platform-support, or release evidence.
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

from validate_phase0_gate_matrix import ValidationFailure, load_json


ROOT: Final = Path(__file__).resolve().parent.parent
DEFAULT_LEDGER: Final = ROOT / "docs/master-requirement-traceability.v1.json"
DEFAULT_SCHEMA: Final = ROOT / "docs/master-requirement-traceability.schema.v1.json"
CONTRACT_ID: Final = "org.wobbegong.master-requirement-traceability/v1"
CLASSIFICATION: Final = (
    "documentation-coverage-ledger-not-product-or-release-evidence"
)
SNAPSHOT_DATE: Final = "2026-08-02"
SOURCE: Final = "MASTER_BUILD_PROMPT.md"
AUTHORITY: Final = (
    "MASTER_BUILD_PROMPT.md remains authoritative; this ledger only maps "
    "requirement families to maintained evidence and unresolved gates."
)
EVIDENCE_BINDING: Final = (
    "normalized nonempty regular non-symlink path presence; cited file content "
    "requires semantic review and is not hashed by this ledger"
)
ID_RE: Final = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
HEADING_RE: Final = re.compile(r"^#{2,4} (.+?)\s*$", re.MULTILINE)
SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")
MAX_SOURCE_BYTES: Final = 2 * 1024 * 1024

EXPECTED_ROWS: Final = (
    ("foundation.mission", "Mission"),
    ("foundation.working_method", "Working method"),
    ("foundation.non_negotiable_principles", "Non-negotiable principles"),
    ("foundation.competitor_lessons", "Lessons that the design must address"),
    ("section01.product_information_architecture", "1. Product and information architecture"),
    ("section02.gamer_experience", "2. Gamer experience"),
    ("section03.programmer_experience", "3. Programmer experience and durable knowledge"),
    ("section04.multimodal_and_imports", "4. Multimodal content, GIFs, memes, and imports"),
    ("section05.overlay_and_transports", "5. Encrypted overlay, P2P, and transport adapters"),
    ("section06.federation_architecture", "6. Federation and distributed architecture"),
    ("section06.cooperative_storage_and_custody", "Cooperative Capacity Mesh"),
    ("section06.storage_reciprocity", "Cooperative Capacity Mesh"),
    ("section06.bandwidth_scaling_and_relays", "Cooperative Capacity Mesh"),
    ("section06.capacity_federation", "Cooperative Capacity Mesh"),
    ("section06.compute_federation", "Cooperative Capacity Mesh"),
    ("section07.identity_authentication_keys", "7. Identity, authentication, and key lifecycle"),
    ("section08.cryptography_and_privacy", "8. Cryptography and privacy"),
    ("section09.text_sync_search", "9. Text, offline sync, and search"),
    ("section10.voice_video_screen_security", "10. Voice, video, and screen sharing security"),
    ("section11.encrypted_files", "11. Encrypted file sharing"),
    ("section12.extensions_bots_webhooks", "12. Extensions, bots, webhooks, and third-party APIs"),
    ("section12.bad_bot_controls", "Bad-bot and compromised-integration controls"),
    ("section13.youtube_media_provider", "13. YouTube and media-provider integration"),
    (
        "section14.moderation_and_governance",
        "14. Moderation, privacy-preserving reports, and governance",
    ),
    ("section15.legal_policy_operations", "15. Legal and policy operations"),
    ("section15.license_and_governance", "15. Legal and policy operations"),
    ("section16.platform_delivery_order", "16. Platform and packaging requirements"),
    ("section16.platform_features_and_packages", "16. Platform and packaging requirements"),
    ("section17.client_core_stack", "17. Implementation stack decision"),
    ("section17.protocol_media_storage_dependencies", "17. Implementation stack decision"),
    ("section18.deployment_and_resilience", "18. Operations and resilience"),
    ("section18.contributor_operations", "18. Operations and resilience"),
    ("section18.observability_and_overload", "18. Operations and resilience"),
    ("section19.human_artifact_set", "19. Required repository artifacts"),
    ("section19.machine_readable_contracts", "19. Required repository artifacts"),
    ("section19.tests_fixtures_and_examples", "19. Required repository artifacts"),
    ("section19.trust_and_data_diagrams", "19. Required repository artifacts"),
    ("section20.phase0", "Phase 0: evidence and risk retirement"),
    ("section20.phase1", "Phase 1: secure vertical slice"),
    ("section20.phase2", "Phase 2: core experience completion"),
    ("section20.phase3", "Phase 3: communities and safety"),
    ("section20.phase4", "Phase 4: open ecosystem"),
    ("section20.phase5", "Phase 5: hardening and releases"),
    ("section21.security_privacy_tests", "Security and privacy"),
    ("section21.carrier_failover_tests", "Carrier boundary, P2P, and failover"),
    ("section21.capacity_storage_scale_tests", "Cooperative capacity, storage, and scale"),
    ("section21.multimodal_import_tests", "Multimodal content and imports"),
    ("section21.federation_resilience_tests", "Federation and resilience"),
    ("section21.bot_integration_tests", "Bots and integrations"),
    ("section21.file_tests", "Files"),
    ("section21.voice_video_tests", "Voice/video"),
    ("section21.ux_accessibility_tests", "UX and accessibility"),
    ("section21.performance_platform_tests", "Performance and platforms"),
    ("section21.youtube_tests", "YouTube"),
    ("section22.release_definition_of_done", "22. Definition of done for every release"),
    ("references.primary_sources", "Primary standards and policy references"),
)
EXPECTED_IDS: Final = tuple(row[0] for row in EXPECTED_ROWS)
EXPECTED_HEADING_BY_ID: Final = dict(EXPECTED_ROWS)
EXPECTED_MASTER_HEADING_SEQUENCE: Final = (
    "BEGIN PROMPT",
    "Mission",
    "Working method",
    "Non-negotiable principles",
    "Lessons that the design must address",
    "1. Product and information architecture",
    "2. Gamer experience",
    "3. Programmer experience and durable knowledge",
    "4. Multimodal content, GIFs, memes, and imports",
    "5. Encrypted overlay, P2P, and transport adapters",
    "6. Federation and distributed architecture",
    "Cooperative Capacity Mesh",
    "7. Identity, authentication, and key lifecycle",
    "8. Cryptography and privacy",
    "9. Text, offline sync, and search",
    "10. Voice, video, and screen sharing security",
    "11. Encrypted file sharing",
    "12. Extensions, bots, webhooks, and third-party APIs",
    "Bad-bot and compromised-integration controls",
    "13. YouTube and media-provider integration",
    "14. Moderation, privacy-preserving reports, and governance",
    "15. Legal and policy operations",
    "16. Platform and packaging requirements",
    "17. Implementation stack decision",
    "18. Operations and resilience",
    "19. Required repository artifacts",
    "20. Phased delivery plan",
    "Phase 0: evidence and risk retirement",
    "Phase 1: secure vertical slice",
    "Phase 2: core experience completion",
    "Phase 3: communities and safety",
    "Phase 4: open ecosystem",
    "Phase 5: hardening and releases",
    "21. Measurable acceptance tests",
    "Security and privacy",
    "Carrier boundary, P2P, and failover",
    "Cooperative capacity, storage, and scale",
    "Multimodal content and imports",
    "Federation and resilience",
    "Bots and integrations",
    "Files",
    "Voice/video",
    "UX and accessibility",
    "Performance and platforms",
    "YouTube",
    "22. Definition of done for every release",
    "Primary standards and policy references",
    "END PROMPT",
)

PLATFORM_ORDER: Final = [
    "linux_desktop",
    "grapheneos_no_google",
    "broader_android",
    "apple",
]
MORATORIA: Final = [
    {
        "id": "crypto-economic",
        "status": "active",
        "independent_from": "workload-safety",
    },
    {
        "id": "workload-safety",
        "status": "active",
        "independent_from": "crypto-economic",
    },
]
PARENT_SCOPE_BINDINGS: Final = [
    {
        "source_heading": "20. Phased delivery plan",
        "child_id_prefix": "section20.",
        "child_count": 6,
    },
    {
        "source_heading": "21. Measurable acceptance tests",
        "child_id_prefix": "section21.",
        "child_count": 11,
    },
]
STATUS_COUNT_KEY: Final = {
    "environment-blocked": "environment_blocked",
    "moratorium-gated": "moratorium_gated",
    "open": "open",
    "owner-decision": "owner_decision",
    "partial/synthetic": "partial_synthetic",
    "present/documentary": "present_documentary",
}
DELIVERY_STATUS_COUNTS: Final = {
    "environment_blocked": 0,
    "moratorium_gated": 2,
    "open": 36,
    "owner_decision": 1,
    "partial_synthetic": 7,
    "present_documentary": 10,
}
EXPECTED_REQUIREMENTS_SHA256: Final = (
    "142c60ef2b0109e84a46f0300a4f5da8716aa27be56a08000d7112407d90a000"
)
EXPECTED_SCHEMA_SEMANTIC_SHA256: Final = (
    "12e3c6dd57e30c82e87b36b959a54f93a2bf67152ca847ca561393606c678d95"
)
TOP_KEYS: Final = {
    "contract_id",
    "contract_version",
    "snapshot_date",
    "source",
    "source_sha256",
    "classification",
    "authority",
    "evidence_binding",
    "aggregate",
    "platform_order",
    "moratoria",
    "parent_scope_bindings",
    "requirements",
}
AGGREGATE_KEYS: Final = {
    "requirement_group_count",
    "documentation_covered_count",
    "delivery_complete_count",
    "delivery_status_counts",
    "active_native_stage",
    "later_platform_implementation_authorized",
}
ENTRY_KEYS: Final = {
    "id",
    "source_heading",
    "requirement_family",
    "documentation_evidence",
    "documentation_coverage",
    "delivery_status",
    "blocker_class",
    "claim_permitted",
    "next_gate",
}
STATUS_TO_CLAIM: Final = {
    "present/documentary": "documentary-presence-only",
    "partial/synthetic": "bounded-synthetic-evidence-only",
    "open": "blocker-status-only",
    "environment-blocked": "blocker-status-only",
    "owner-decision": "decision-required-only",
    "moratorium-gated": "specification-or-valueless-model-only",
}
ALLOWED_BLOCKERS: Final = {
    "present/documentary": {"evidence", "implementation", "review"},
    "partial/synthetic": {"evidence", "implementation"},
    "open": {"decision", "evidence", "implementation", "review"},
    "environment-blocked": {"environment"},
    "owner-decision": {"owner-decision"},
    "moratorium-gated": {"moratorium"},
}


def _key_errors(value: Any, expected: set[str], label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label} must be an object"]
    actual = set(value)
    errors: list[str] = []
    missing = sorted(expected - actual)
    unknown = sorted(actual - expected)
    if missing:
        errors.append(f"{label} missing keys: {missing}")
    if unknown:
        errors.append(f"{label} unknown keys: {unknown}")
    return errors


def _exact_equal(actual: Any, expected: Any) -> bool:
    """Compare strict JSON values without Python's bool/int equivalence."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return set(actual) == set(expected) and all(
            _exact_equal(actual[key], expected[key]) for key in expected
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _exact_equal(left, right) for left, right in zip(actual, expected)
        )
    return actual == expected


def _read_source() -> tuple[tuple[str, ...], str]:
    path = ROOT / SOURCE
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        raise ValidationFailure("MASTER_BUILD_PROMPT.md is unavailable") from None
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_size < 1
            or before.st_size > MAX_SOURCE_BYTES
        ):
            raise ValidationFailure(
                "MASTER_BUILD_PROMPT.md must be one bounded regular file"
            )
        payload = bytearray()
        while len(payload) <= MAX_SOURCE_BYTES:
            chunk = os.read(
                descriptor,
                min(16384, MAX_SOURCE_BYTES + 1 - len(payload)),
            )
            if not chunk:
                break
            payload.extend(chunk)
        after = os.fstat(descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if (
            len(payload) != before.st_size
            or any(getattr(before, field) != getattr(after, field) for field in stable_fields)
        ):
            raise ValidationFailure("MASTER_BUILD_PROMPT.md changed while being read")
    except OSError:
        raise ValidationFailure("MASTER_BUILD_PROMPT.md could not be read safely") from None
    finally:
        os.close(descriptor)
    try:
        text = bytes(payload).decode("utf-8", "strict")
    except UnicodeError:
        raise ValidationFailure("MASTER_BUILD_PROMPT.md is not strict UTF-8") from None
    return tuple(HEADING_RE.findall(text)), hashlib.sha256(payload).hexdigest()


def _validate_artifact(relative: Any) -> str | None:
    if not isinstance(relative, str) or not relative or len(relative) > 256:
        return "artifact path must be a nonempty bounded string"
    if "\x00" in relative:
        return "artifact path contains a NUL byte"
    if "\\" in relative:
        return f"artifact path uses a backslash: {relative!r}"
    pure = PurePosixPath(relative)
    if (
        pure.is_absolute()
        or relative != pure.as_posix()
        or any(part in {"", ".", ".."} for part in pure.parts)
    ):
        return f"artifact path is not a normalized repository-relative path: {relative!r}"
    path = ROOT.joinpath(*pure.parts)
    component = ROOT
    try:
        for part in pure.parts:
            component /= part
            if stat.S_ISLNK(component.lstat().st_mode):
                return f"artifact path crosses a symlink component: {relative}"
    except OSError:
        return f"artifact path does not exist: {relative}"
    try:
        info = path.lstat()
    except OSError:
        return f"artifact path does not exist: {relative}"
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_size < 1
    ):
        return f"artifact path is not a nonempty regular non-symlink file: {relative}"
    try:
        path.resolve(strict=True).relative_to(ROOT.resolve(strict=True))
    except (OSError, ValueError):
        return f"artifact path escapes the repository: {relative}"
    return None


def validate_ledger(document: dict[str, Any]) -> list[str]:
    errors = _key_errors(document, TOP_KEYS, "ledger")
    if errors:
        return errors

    expected_scalars = {
        "contract_id": CONTRACT_ID,
        "contract_version": 1,
        "snapshot_date": SNAPSHOT_DATE,
        "source": SOURCE,
        "classification": CLASSIFICATION,
        "authority": AUTHORITY,
        "evidence_binding": EVIDENCE_BINDING,
    }
    for key, expected in expected_scalars.items():
        if not _exact_equal(document.get(key), expected):
            errors.append(f"{key} must equal {expected!r}")
    headings, actual_source_sha = _read_source()
    if headings != EXPECTED_MASTER_HEADING_SEQUENCE:
        errors.append(
            "MASTER_BUILD_PROMPT.md heading inventory changed; every new, removed, "
            "renamed, or reordered scope requires an explicit traceability review"
        )
    source_sha = document.get("source_sha256")
    if not isinstance(source_sha, str) or SHA256_RE.fullmatch(source_sha) is None:
        errors.append("source_sha256 must be 64 lowercase hexadecimal characters")
    elif source_sha != actual_source_sha:
        errors.append("source_sha256 does not match MASTER_BUILD_PROMPT.md")

    if not _exact_equal(document.get("platform_order"), PLATFORM_ORDER):
        errors.append("platform_order must preserve Linux, GrapheneOS, Android, Apple")
    if not _exact_equal(document.get("moratoria"), MORATORIA):
        errors.append("both moratoria must remain active, ordered, and independent")
    if not _exact_equal(document.get("parent_scope_bindings"), PARENT_SCOPE_BINDINGS):
        errors.append("Phase 20 and acceptance-test parent scope bindings are not exact")

    requirements = document.get("requirements")
    if not isinstance(requirements, list):
        errors.append("requirements must be an array")
        requirements = []
    requirements_digest = hashlib.sha256(
        json.dumps(
            requirements,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if requirements_digest != EXPECTED_REQUIREMENTS_SHA256:
        errors.append(
            "requirement-row semantics differ from the reviewed frozen snapshot"
        )
    actual_ids = [item.get("id") if isinstance(item, dict) else None for item in requirements]
    if tuple(actual_ids) != EXPECTED_IDS:
        errors.append("requirement IDs must exactly match the frozen ordered inventory")

    for index, item in enumerate(requirements):
        label = f"requirements[{index}]"
        item_errors = _key_errors(item, ENTRY_KEYS, label)
        errors.extend(item_errors)
        if item_errors:
            continue
        requirement_id = item["id"]
        if not isinstance(requirement_id, str) or ID_RE.fullmatch(requirement_id) is None:
            errors.append(f"{label}.id is invalid")
            continue
        expected_heading = EXPECTED_HEADING_BY_ID.get(requirement_id)
        if item["source_heading"] != expected_heading:
            errors.append(f"{label}.source_heading does not match its frozen source mapping")
        if item["source_heading"] not in headings:
            errors.append(f"{label}.source_heading is absent from MASTER_BUILD_PROMPT.md")
        for field in ("requirement_family", "next_gate"):
            value = item[field]
            if not isinstance(value, str) or not value or len(value) > 512:
                errors.append(f"{label}.{field} must be a nonempty bounded string")
        evidence = item["documentation_evidence"]
        if not isinstance(evidence, list) or not 1 <= len(evidence) <= 8:
            errors.append(f"{label}.documentation_evidence must contain one to eight paths")
        elif not all(isinstance(artifact, str) for artifact in evidence):
            errors.append(
                f"{label}.documentation_evidence paths must all be strings"
            )
        else:
            if len(evidence) != len(set(evidence)):
                errors.append(f"{label}.documentation_evidence contains duplicate paths")
            for artifact in evidence:
                artifact_error = _validate_artifact(artifact)
                if artifact_error:
                    errors.append(f"{label}: {artifact_error}")
        if item["documentation_coverage"] != "covered":
            errors.append(f"{label}.documentation_coverage cannot claim an untracked gap")
        status = item["delivery_status"]
        if not isinstance(status, str) or status not in STATUS_TO_CLAIM:
            errors.append(f"{label}.delivery_status is outside the closed vocabulary")
            continue
        if item["claim_permitted"] != STATUS_TO_CLAIM[status]:
            errors.append(f"{label} launders a broader claim than its delivery status permits")
        blocker = item["blocker_class"]
        if not isinstance(blocker, str) or blocker not in ALLOWED_BLOCKERS[status]:
            errors.append(f"{label}.blocker_class is inconsistent with its delivery status")

    for binding in PARENT_SCOPE_BINDINGS:
        prefix = binding["child_id_prefix"]
        child_count = sum(
            isinstance(requirement_id, str) and requirement_id.startswith(prefix)
            for requirement_id in actual_ids
        )
        if child_count != binding["child_count"]:
            errors.append(
                f"parent scope {binding['source_heading']!r} has {child_count} "
                f"children instead of {binding['child_count']}"
            )
        if binding["source_heading"] not in headings:
            errors.append(
                f"parent scope heading is absent from MASTER_BUILD_PROMPT.md: "
                f"{binding['source_heading']}"
            )

    actual_status_counts = {key: 0 for key in DELIVERY_STATUS_COUNTS}
    for item in requirements:
        if not isinstance(item, dict):
            continue
        status = item.get("delivery_status")
        count_key = STATUS_COUNT_KEY.get(status) if isinstance(status, str) else None
        if count_key is not None:
            actual_status_counts[count_key] += 1
    if actual_status_counts != DELIVERY_STATUS_COUNTS:
        errors.append(
            "delivery status counts do not match the frozen honest snapshot: "
            f"{actual_status_counts}"
        )

    aggregate = document.get("aggregate")
    aggregate_errors = _key_errors(aggregate, AGGREGATE_KEYS, "aggregate")
    errors.extend(aggregate_errors)
    if not aggregate_errors:
        expected_aggregate = {
            "requirement_group_count": len(EXPECTED_ROWS),
            "documentation_covered_count": len(EXPECTED_ROWS),
            "delivery_complete_count": 0,
            "delivery_status_counts": DELIVERY_STATUS_COUNTS,
            "active_native_stage": "linux_desktop",
            "later_platform_implementation_authorized": False,
        }
        if not _exact_equal(aggregate, expected_aggregate):
            errors.append(
                "aggregate must preserve complete documentation coverage, zero "
                "delivery completion, and the Linux-only stage"
            )

    numbered_sections = {
        int(match.group(1))
        for requirement_id in EXPECTED_IDS
        if (match := re.match(r"^section([0-9]{2})\.", requirement_id)) is not None
    }
    if numbered_sections != set(range(1, 23)):
        errors.append(
            "traceability inventory must cover every numbered master section "
            "1 through 22"
        )
    return errors


def validate_schema_projection(schema: dict[str, Any]) -> list[str]:
    semantic_digest = hashlib.sha256(
        json.dumps(
            schema,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    if semantic_digest != EXPECTED_SCHEMA_SEMANTIC_SHA256:
        return ["schema semantics differ from the reviewed frozen projection"]
    errors: list[str] = []
    required_top = {
        "$schema",
        "$id",
        "title",
        "description",
        "type",
        "additionalProperties",
        "required",
        "properties",
        "$defs",
    }
    errors.extend(_key_errors(schema, required_top, "schema"))
    if errors:
        return errors
    if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema":
        errors.append("schema must declare Draft 2020-12")
    if schema["$id"] != (
        "https://wobbegong.invalid/schemas/"
        "master-requirement-traceability.schema.v1.json"
    ):
        errors.append("schema $id is not the frozen governance identifier")
    if schema["type"] != "object" or schema["additionalProperties"] is not False:
        errors.append("schema top level must be a closed object")
    required = schema["required"]
    if not isinstance(required, list) or not all(
        isinstance(item, str) for item in required
    ) or set(required) != TOP_KEYS:
        errors.append("schema top-level required fields do not match the ledger")
    properties = schema["properties"]
    if not isinstance(properties, dict) or set(properties) != TOP_KEYS:
        errors.append("schema top-level properties do not match the ledger")
        return errors
    for key, expected in (
        ("contract_id", CONTRACT_ID),
        ("contract_version", 1),
        ("snapshot_date", SNAPSHOT_DATE),
        ("source", SOURCE),
        ("classification", CLASSIFICATION),
        ("evidence_binding", EVIDENCE_BINDING),
    ):
        definition = properties.get(key)
        if not isinstance(definition, dict) or definition.get("const") != expected:
            errors.append(f"schema constant for {key} is incorrect")
    if properties.get("source_sha256") != {
        "type": "string",
        "pattern": "^[0-9a-f]{64}$",
    }:
        errors.append("schema source_sha256 profile is not exact")
    if properties.get("platform_order") != {"const": PLATFORM_ORDER}:
        errors.append("schema platform_order constant is not exact")

    aggregate_definition = properties.get("aggregate")
    if not isinstance(aggregate_definition, dict):
        errors.append("schema aggregate definition must be an object")
        aggregate_definition = {}
    if aggregate_definition.get("additionalProperties") is not False:
        errors.append("schema aggregate must be closed")
    aggregate_required = aggregate_definition.get("required")
    if not isinstance(aggregate_required, list) or set(aggregate_required) != AGGREGATE_KEYS:
        errors.append("schema aggregate required fields do not match the ledger")
    aggregate = aggregate_definition.get("properties", {})
    if not isinstance(aggregate, dict) or set(aggregate) != AGGREGATE_KEYS:
        errors.append("schema aggregate properties do not match the ledger")
        aggregate = {}
    for key, expected in (
        ("requirement_group_count", len(EXPECTED_ROWS)),
        ("documentation_covered_count", len(EXPECTED_ROWS)),
        ("delivery_complete_count", 0),
        ("active_native_stage", "linux_desktop"),
        ("later_platform_implementation_authorized", False),
    ):
        if aggregate.get(key, {}).get("const") != expected:
            errors.append(f"schema aggregate constant for {key} is incorrect")
    requirements = properties.get("requirements", {})
    if not isinstance(requirements, dict):
        errors.append("schema requirements definition must be an object")
        requirements = {}
    if (
        requirements.get("type") != "array"
        or requirements.get("minItems") != len(EXPECTED_ROWS)
        or requirements.get("maxItems") != len(EXPECTED_ROWS)
        or requirements.get("items") != {"$ref": "#/$defs/requirement"}
    ):
        errors.append("schema requirement count is not closed to the frozen inventory")
    definitions = schema.get("$defs")
    if not isinstance(definitions, dict) or set(definitions) != {
        "cryptoMoratorium",
        "workloadMoratorium",
        "requirement",
    }:
        errors.append("schema definitions do not match the closed projection")
        definitions = {}
    requirement = definitions.get("requirement", {})
    if not isinstance(requirement, dict):
        errors.append("schema requirement definition must be an object")
        requirement = {}
    if requirement.get("additionalProperties") is not False:
        errors.append("schema requirement entries must be closed")
    requirement_required = requirement.get("required")
    if not isinstance(requirement_required, list) or set(requirement_required) != ENTRY_KEYS:
        errors.append("schema requirement-entry fields do not match the ledger")
    entry_properties = requirement.get("properties")
    if not isinstance(entry_properties, dict) or set(entry_properties) != ENTRY_KEYS:
        errors.append("schema requirement-entry properties do not match the ledger")
        return errors
    if entry_properties.get("documentation_coverage") != {"const": "covered"}:
        errors.append("schema documentation coverage cannot be relaxed")
    expected_statuses = list(STATUS_TO_CLAIM)
    if entry_properties.get("delivery_status", {}).get("enum") != expected_statuses:
        errors.append("schema delivery-status vocabulary is not exact")
    expected_claims = [
        "blocker-status-only",
        "bounded-synthetic-evidence-only",
        "decision-required-only",
        "documentary-presence-only",
        "specification-or-valueless-model-only",
    ]
    if entry_properties.get("claim_permitted", {}).get("enum") != expected_claims:
        errors.append("schema claim vocabulary is not exact")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ledger", nargs="?", type=Path, default=DEFAULT_LEDGER)
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    arguments = parser.parse_args(argv)
    try:
        ledger, ledger_digest = load_json(arguments.ledger)
        schema, schema_digest = load_json(arguments.schema)
        errors = validate_ledger(ledger)
        errors.extend(validate_schema_projection(schema))
    except ValidationFailure as error:
        print(f"master requirement traceability validation failed: {error}", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(f"master requirement traceability validation failed: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "documentation_covered_count": len(EXPECTED_ROWS),
                "delivery_complete_count": 0,
                "delivery_status_counts": DELIVERY_STATUS_COUNTS,
                "ledger_sha256": ledger_digest,
                "later_platform_implementation_authorized": False,
                "passed": True,
                "requirement_group_count": len(EXPECTED_ROWS),
                "requirements_semantic_sha256": EXPECTED_REQUIREMENTS_SHA256,
                "schema_sha256": schema_digest,
                "schema_semantic_sha256": EXPECTED_SCHEMA_SEMANTIC_SHA256,
                "source_sha256": ledger["source_sha256"],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
