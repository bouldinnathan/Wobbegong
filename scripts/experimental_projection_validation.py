#!/usr/bin/env python3
"""Validate the quarantined experimental M0 projection bundle offline.

This is deliberately a shape-and-integrity validator.  It checks the local
bundle boundary, registration bindings, quarantine metadata, and the narrow
JSON Schema shapes used by these projections.  It is *not* a JSON Schema
Draft 2020-12 metaschema or instance-conformance validator.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


ROOT = Path(__file__).resolve().parents[1]
BUNDLE_RELATIVE_PATH = Path("experimental-schemas/m0-json-projections")
README_FILENAME = "README.md"
MAX_SCHEMA_BYTES = 128 * 1024
MAX_README_BYTES = 128 * 1024
MAX_BUNDLE_BYTES = 512 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 20_000
JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
PLATFORM_ORDER = (
    "linux-desktop",
    "grapheneos-no-google",
    "android",
    "apple",
)
MORATORIA = ("crypto-economic", "workload-safety")

PROJECTION_METADATA_KEYS = frozenset(
    {
        "maturity",
        "normative_protocol",
        "wire_encoding",
        "canonical_encoding",
        "registry_status_change",
        "rust_source",
        "platform_order",
        "moratoria",
    }
)
QUARANTINE_FLAGS = (
    "normative_protocol",
    "wire_encoding",
    "canonical_encoding",
    "registry_status_change",
)
QUARANTINE_COMMENT_MARKERS = (
    "QUARANTINED",
    "projection-only",
    "non-wire",
    "non-canonical",
    "experimental",
    "unstable",
    "ineligible for schema-registry promotion",
)
NUMERIC_SCHEMA_KEYWORDS = frozenset(
    {
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
        "minProperties",
        "maxProperties",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
    }
)
BOOLEAN_SCHEMA_KEYWORDS = frozenset({"additionalProperties", "uniqueItems"})
LOCAL_REF_RE = re.compile(r"^#/\$defs/[A-Za-z][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class ProjectionRegistration:
    """One reviewed binding between a filename and a public Rust model."""

    model: str
    slug: str
    rust_source: str
    properties: tuple[str, ...]
    definitions: tuple[str, ...]
    has_all_of: bool = False

    @property
    def schema_id(self) -> str:
        return (
            "https://wobbegong.invalid/experimental/m0-json-projections/"
            f"{self.slug}/v0"
        )

    @property
    def title(self) -> str:
        return f"{self.model} experimental M0 JSON projection"


REGISTRATIONS: dict[str, ProjectionRegistration] = {
    "relay-offer.experimental.schema.json": ProjectionRegistration(
        model="RelayOffer",
        slug="relay-offer",
        rust_source="crates/relay-pool/src/lib.rs::RelayOffer",
        properties=(
            "offer_id",
            "operator",
            "physical_link",
            "failure_domain",
            "generation",
            "advertised_bps",
            "protected_headroom_bps",
            "lanes",
            "privacy",
            "expires_at_ms",
        ),
        definitions=(
            "u64_decimal",
            "nonzero_u64_decimal",
            "nonzero_u128_decimal",
            "nonzero_hex32",
        ),
    ),
    "relay-reservation.experimental.schema.json": ProjectionRegistration(
        model="RelayReservation",
        slug="relay-reservation",
        rust_source="crates/relay-pool/src/lib.rs::RelayReservation",
        properties=(
            "request",
            "qualified_capacity_bps",
            "admitted_at",
            "qualified_offer",
            "state",
            "settlement_receipt",
            "no_delivery_closed_at",
        ),
        definitions=(
            "u64_decimal",
            "nonzero_u64_decimal",
            "nonzero_u128_decimal",
            "nonzero_hex32",
            "relay_lane",
            "privacy_class",
            "privacy_requirement",
            "relay_time_point",
            "relay_offer",
            "relay_reservation_request",
            "relay_delivery_evidence",
            "relay_settlement_receipt",
        ),
        has_all_of=True,
    ),
    "storage-evidence.experimental.schema.json": ProjectionRegistration(
        model="StorageEvidence",
        slug="storage-evidence",
        rust_source="crates/storage-match/src/lib.rs::StorageEvidence",
        properties=(
            "evidence_id",
            "assignment_use_id",
            "object_lease_commitment",
            "contributor",
            "assignment_owner",
            "class",
            "provider_bytes",
            "interval_start_ms",
            "interval_end_ms",
            "challenge_epoch",
            "quality_numerator",
            "quality_denominator",
            "verified_at_ms",
            "holdback_until_ms",
            "assignment",
            "audit",
        ),
        definitions=(
            "u64_decimal",
            "nonzero_u64_decimal",
            "nonzero_u128_decimal",
            "nonzero_hex32",
            "storage_class",
        ),
    ),
    (
        "storage-match-reservation.experimental.schema.json"
    ): ProjectionRegistration(
        model="StorageMatchReservation",
        slug="storage-match-reservation",
        rust_source=(
            "crates/storage-match/src/lib.rs::StorageMatchReservation"
        ),
        properties=(
            "request",
            "reserved_units",
            "funding",
            "admitted_at_ms",
            "admission_authority_epoch",
            "state",
        ),
        definitions=(
            "u64_decimal",
            "nonzero_u64_decimal",
            "nonzero_u128_decimal",
            "nonzero_hex32",
            "storage_class",
            "storage_reservation_request",
            "funding_slice",
            "storage_settlement_decision",
            "storage_cancellation_decision",
            "reservation_state",
        ),
    ),
    (
        "storage-slash-record.experimental.schema.json"
    ): ProjectionRegistration(
        model="StorageSlashRecord",
        slug="storage-slash-record",
        rust_source="crates/storage-match/src/lib.rs::StorageSlashRecord",
        properties=(
            "slash_id",
            "failed_evidence_id",
            "class",
            "units",
            "decided_at_ms",
            "appeal_until_ms",
            "appeal",
            "appeal_decided_at_ms",
        ),
        definitions=("nonzero_u64_decimal", "nonzero_u128_decimal"),
        has_all_of=True,
    ),
    "work-unit-manifest.experimental.schema.json": ProjectionRegistration(
        model="WorkUnitManifest",
        slug="work-unit-manifest",
        rust_source="crates/work-verification/src/lib.rs::WorkUnitManifest",
        properties=(
            "manifest_id",
            "requester",
            "runner",
            "resource",
            "compatibility",
            "issuance_ceiling",
            "deadline_ms",
            "max_copies",
            "input_commitment",
            "output_schema_commitment",
            "data_policy",
            "verification",
        ),
        definitions=(
            "nonzero_u64_decimal",
            "nonzero_u128_decimal",
            "nonzero_hex32",
            "verification_policy",
        ),
    ),
}

EXPECTED_BUNDLE_FILENAMES = frozenset({README_FILENAME, *REGISTRATIONS})
COMMON_TOP_LEVEL_KEYS = frozenset(
    {
        "$schema",
        "$id",
        "title",
        "description",
        "$comment",
        "x-wobbegong-projection",
        "type",
        "additionalProperties",
        "required",
        "properties",
        "$defs",
    }
)


def _scan_json_depth(text: str) -> None:
    """Reject excessive nesting before recursive decoded-tree traversal."""

    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(
                    f"JSON nesting exceeds the {MAX_JSON_DEPTH}-level limit"
                )
        elif character in "]}":
            depth -= 1


def strict_json_loads(text: str) -> object:
    """Load bounded-shape JSON with duplicate/non-finite defenses.

    Projection schemas currently require only integer JSON numbers.  Rejecting
    floats also avoids silently converting very large exponents into infinity.
    """

    _scan_json_depth(text)

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise ValueError(f"non-standard JSON numeric constant {value!r}")

    def reject_float(value: str) -> object:
        raise ValueError(
            f"floating-point JSON number {value!r} is not allowed in this bundle"
        )

    def bounded_integer(value: str) -> int:
        digits = value.removeprefix("-")
        if len(digits) > 128:
            raise ValueError("JSON integer exceeds the 128-digit limit")
        return int(value)

    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
        parse_float=reject_float,
        parse_int=bounded_integer,
    )


def read_bounded_utf8(path: Path, maximum_bytes: int) -> str:
    """Read a regular, non-symlink file after bounding its encoded size."""

    if path.is_symlink():
        raise ValueError("symbolic links are not allowed in the bundle")
    if not path.is_file():
        raise ValueError("expected a regular file")
    size = path.stat().st_size
    if size > maximum_bytes:
        raise ValueError(f"file has {size} bytes; limit is {maximum_bytes}")
    return path.read_text(encoding="utf-8", errors="strict")


def _walk_json(value: object, path: str = "$") -> Iterator[tuple[str, object]]:
    """Yield a decoded JSON tree iteratively so hostile depth stays bounded."""

    stack: list[tuple[str, object]] = [(path, value)]
    visited = 0
    while stack:
        item_path, item = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            raise ValueError(
                f"decoded JSON exceeds the {MAX_JSON_NODES}-node limit"
            )
        yield item_path, item
        if isinstance(item, dict):
            for key, child in reversed(tuple(item.items())):
                stack.append((f"{item_path}/{key}", child))
        elif isinstance(item, list):
            for index in range(len(item) - 1, -1, -1):
                stack.append((f"{item_path}/{index}", item[index]))


def _exact_string_list(value: object, expected: tuple[str, ...]) -> bool:
    return (
        isinstance(value, list)
        and all(type(item) is str for item in value)
        and tuple(value) == expected
    )


def _validate_metadata(
    schema: dict[str, object],
    registration: ProjectionRegistration,
    errors: list[str],
) -> None:
    metadata = schema.get("x-wobbegong-projection")
    if not isinstance(metadata, dict):
        errors.append("x-wobbegong-projection must be an object")
        return

    actual_keys = frozenset(metadata)
    if actual_keys != PROJECTION_METADATA_KEYS:
        missing = sorted(PROJECTION_METADATA_KEYS - actual_keys)
        extra = sorted(actual_keys - PROJECTION_METADATA_KEYS)
        errors.append(
            "projection metadata keys do not match the quarantined shape; "
            f"missing={missing}, extra={extra}"
        )

    if metadata.get("maturity") != "experimental-m0-projection":
        errors.append(
            "projection maturity must be exactly 'experimental-m0-projection'"
        )

    for flag in QUARANTINE_FLAGS:
        value = metadata.get(flag)
        if type(value) is not bool or value is not False:
            errors.append(f"projection quarantine flag {flag!r} must be boolean false")

    if metadata.get("rust_source") != registration.rust_source:
        errors.append(
            "rust_source does not match the registered model binding; expected "
            f"{registration.rust_source!r}"
        )

    if not _exact_string_list(metadata.get("platform_order"), PLATFORM_ORDER):
        errors.append(
            "platform_order must be exactly Linux desktop -> "
            "GrapheneOS/no-Google -> Android -> Apple"
        )

    if not _exact_string_list(metadata.get("moratoria"), MORATORIA):
        errors.append(
            "moratoria must contain exactly crypto-economic and workload-safety"
        )


def _validate_references_and_numbers(
    schema: dict[str, object], errors: list[str]
) -> None:
    definitions = schema.get("$defs")
    definition_names = set(definitions) if isinstance(definitions, dict) else set()

    try:
        nodes = _walk_json(schema)
        for path, value in nodes:
            if not isinstance(value, dict):
                continue

            for keyword, keyword_value in value.items():
                keyword_path = f"{path}/{keyword}"

                if keyword == "$ref":
                    if type(keyword_value) is not str:
                        errors.append(f"{keyword_path}: $ref must be a string")
                        continue
                    if not LOCAL_REF_RE.fullmatch(keyword_value):
                        errors.append(
                            f"{keyword_path}: only simple local #/$defs/name "
                            "references are allowed"
                        )
                        continue
                    target = keyword_value.removeprefix("#/$defs/")
                    if target not in definition_names:
                        errors.append(
                            f"{keyword_path}: unresolved local $ref {keyword_value!r}"
                        )

                if keyword in {"$dynamicRef", "$recursiveRef"}:
                    errors.append(
                        f"{keyword_path}: scope-changing reference keyword is forbidden"
                    )

                if keyword == "$id" and path != "$":
                    errors.append(
                        f"{keyword_path}: nested $id may not change local "
                        "reference scope"
                    )

                if keyword in {"$anchor", "$dynamicAnchor"}:
                    errors.append(
                        f"{keyword_path}: anchors are outside the local "
                        "reference profile"
                    )

                if keyword == "$defs" and path != "$":
                    errors.append(f"{keyword_path}: nested $defs is not allowed")

                if keyword == "$schema" and path != "$":
                    errors.append(f"{keyword_path}: nested $schema is not allowed")

                if keyword in NUMERIC_SCHEMA_KEYWORDS:
                    if type(keyword_value) is not int:
                        errors.append(
                            f"{keyword_path}: numeric schema keyword must use "
                            "an integer, never a boolean"
                        )
                    elif keyword_value < 0 and keyword not in {
                        "minimum",
                        "maximum",
                        "exclusiveMinimum",
                        "exclusiveMaximum",
                    }:
                        errors.append(
                            f"{keyword_path}: size/count constraint cannot be negative"
                        )

                if keyword in BOOLEAN_SCHEMA_KEYWORDS:
                    if type(keyword_value) is not bool:
                        errors.append(
                            f"{keyword_path}: boolean schema keyword must use "
                            "a JSON boolean, never an integer"
                        )
    except ValueError as error:
        errors.append(str(error))


def _validate_schema(
    schema: object, registration: ProjectionRegistration
) -> list[str]:
    errors: list[str] = []
    if not isinstance(schema, dict):
        return ["schema document must be a JSON object"]

    expected_top_keys = set(COMMON_TOP_LEVEL_KEYS)
    if registration.has_all_of:
        expected_top_keys.add("allOf")
    actual_top_keys = set(schema)
    if actual_top_keys != expected_top_keys:
        errors.append(
            "top-level schema keys do not match the registered projection; "
            f"missing={sorted(expected_top_keys - actual_top_keys)}, "
            f"extra={sorted(actual_top_keys - expected_top_keys)}"
        )

    if schema.get("$schema") != JSON_SCHEMA_DIALECT:
        errors.append(f"$schema must be exactly {JSON_SCHEMA_DIALECT!r}")
    if schema.get("$id") != registration.schema_id:
        errors.append(
            f"$id does not match registered {registration.model} binding; "
            f"expected {registration.schema_id!r}"
        )
    if schema.get("title") != registration.title:
        errors.append(
            f"title does not match registered model {registration.model!r}; "
            f"expected {registration.title!r}"
        )

    description = schema.get("description")
    if type(description) is not str or not description.strip():
        errors.append("description must be a non-empty string")

    comment = schema.get("$comment")
    if type(comment) is not str:
        errors.append("$comment must be a quarantine string")
    else:
        missing_markers = [
            marker for marker in QUARANTINE_COMMENT_MARKERS if marker not in comment
        ]
        if missing_markers:
            errors.append(
                "$comment is missing quarantine markers: "
                + ", ".join(missing_markers)
            )

    _validate_metadata(schema, registration, errors)

    if type(schema.get("type")) is not str or schema.get("type") != "object":
        errors.append("top-level instance type must be exactly 'object'")
    additional = schema.get("additionalProperties")
    if type(additional) is not bool or additional is not False:
        errors.append("top-level additionalProperties must be boolean false")

    properties = schema.get("properties")
    if not isinstance(properties, dict):
        errors.append("top-level properties must be an object")
    elif set(properties) != set(registration.properties):
        errors.append(
            "top-level properties do not match the registered Rust model; "
            f"expected={list(registration.properties)!r}, "
            f"actual={sorted(properties)!r}"
        )

    required = schema.get("required")
    if not isinstance(required, list) or not all(
        type(item) is str for item in required
    ):
        errors.append("top-level required must be an array of strings")
    elif len(required) != len(set(required)):
        errors.append("top-level required must not contain duplicates")
    elif set(required) != set(registration.properties):
        errors.append(
            "every registered top-level property must be required; "
            f"expected={list(registration.properties)!r}, actual={required!r}"
        )

    definitions = schema.get("$defs")
    if not isinstance(definitions, dict):
        errors.append("$defs must be an object")
    elif set(definitions) != set(registration.definitions):
        errors.append(
            "$defs do not match the registered projection; "
            f"expected={list(registration.definitions)!r}, "
            f"actual={sorted(definitions)!r}"
        )

    if registration.model == "WorkUnitManifest" and isinstance(properties, dict):
        max_copies = properties.get("max_copies")
        max_copies_const = (
            max_copies.get("const") if isinstance(max_copies, dict) else None
        )
        if type(max_copies_const) is not int or max_copies_const != 1:
            errors.append(
                "WorkUnitManifest max_copies const must be the integer 1, "
                "never boolean true"
            )

    _validate_references_and_numbers(schema, errors)
    return errors


def validate_experimental_projection_bundle(repository_root: Path = ROOT) -> list[str]:
    """Return shape-and-integrity errors for the local projection bundle."""

    errors: list[str] = []
    bundle = repository_root / BUNDLE_RELATIVE_PATH
    display_bundle = BUNDLE_RELATIVE_PATH.as_posix()

    if bundle.is_symlink():
        return [f"{display_bundle}: bundle directory may not be a symbolic link"]
    if not bundle.is_dir():
        return [f"{display_bundle}: missing projection bundle directory"]

    try:
        entries = tuple(bundle.iterdir())
    except OSError as error:
        return [f"{display_bundle}: cannot enumerate bundle: {error}"]

    actual_names = {entry.name for entry in entries}
    missing = sorted(EXPECTED_BUNDLE_FILENAMES - actual_names)
    extra = sorted(actual_names - EXPECTED_BUNDLE_FILENAMES)
    if missing:
        errors.append(
            f"{display_bundle}: missing registered bundle files: {', '.join(missing)}"
        )
    if extra:
        errors.append(
            f"{display_bundle}: unknown bundle files are forbidden: {', '.join(extra)}"
        )

    json_names = {name for name in actual_names if name.endswith(".json")}
    expected_json_names = set(REGISTRATIONS)
    if json_names != expected_json_names:
        errors.append(
            f"{display_bundle}: expected exactly six registered JSON filenames; "
            f"missing={sorted(expected_json_names - json_names)}, "
            f"extra={sorted(json_names - expected_json_names)}"
        )

    total_bytes = 0
    for entry in entries:
        if entry.is_symlink():
            continue
        try:
            if entry.is_file():
                total_bytes += entry.stat().st_size
        except OSError as error:
            errors.append(f"{display_bundle}/{entry.name}: cannot stat file: {error}")
    if total_bytes > MAX_BUNDLE_BYTES:
        errors.append(
            f"{display_bundle}: bundle has {total_bytes} bytes; "
            f"limit is {MAX_BUNDLE_BYTES}"
        )

    readme_path = bundle / README_FILENAME
    if readme_path.exists() or readme_path.is_symlink():
        try:
            read_bounded_utf8(readme_path, MAX_README_BYTES)
        except (OSError, UnicodeError, ValueError) as error:
            errors.append(f"{display_bundle}/{README_FILENAME}: {error}")

    for filename, registration in REGISTRATIONS.items():
        path = bundle / filename
        if not path.exists() and not path.is_symlink():
            continue
        display_path = f"{display_bundle}/{filename}"
        try:
            source = read_bounded_utf8(path, MAX_SCHEMA_BYTES)
            schema = strict_json_loads(source)
        except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as error:
            errors.append(f"{display_path}: {error}")
            continue
        for error in _validate_schema(schema, registration):
            errors.append(f"{display_path}: {error}")

    return errors


def main() -> int:
    errors = validate_experimental_projection_bundle(ROOT)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            "Experimental M0 projection shape-and-integrity check failed; "
            "this check does not establish JSON Schema Draft conformance.",
            file=sys.stderr,
        )
        return 1
    print(
        "Experimental M0 projection bundle shape-and-integrity check passed "
        "(not JSON Schema Draft conformance)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
