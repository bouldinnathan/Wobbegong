#!/usr/bin/env python3
"""Strict validation for the repository's deliberately small YAML inventory.

This is not a general YAML parser. It accepts only the documented, indentation-
stable subset used by ``schemas/integration-capabilities.v1.yaml`` so the
offline documentation gate does not gain a package dependency or YAML features
such as aliases, tags, merge keys, implicit booleans, or duplicate mappings.
"""

from __future__ import annotations

import json
import re
from datetime import date


EXPECTED_INTEGRATION_IDS = (
    "ip",
    "tcp",
    "udp",
    "irc",
    "i2p",
    "tor",
    "discord",
    "teamspeak",
    "facebook_messenger",
    "x_twitter",
    "instagram",
    "owncloud",
)

EXPECTED_INTEGRATION_NAMES = (
    "IP",
    "TCP",
    "UDP",
    "IRC",
    "I2P",
    "Tor",
    "Discord",
    "TeamSpeak",
    "Facebook/Messenger",
    "X/Twitter",
    "Instagram",
    "ownCloud",
)

REQUIRED_RECORD_FIELDS = (
    "id",
    "name",
    "layer",
    "runtime_supported",
    "carrier_status",
    "import_status",
    "supported_lanes",
    "trust_class",
    "requirements",
    "limitations",
    "reviewed_at",
)

EXPECTED_ENUMS = {
    "layer": (
        "network_substrate",
        "transport_substrate",
        "open_protocol_carrier",
        "anonymity_overlay",
        "closed_platform",
        "object_store_protocol",
    ),
    "carrier_status": (
        "not_a_carrier",
        "design_only",
        "conditional_design",
        "experimental_design",
        "disabled_by_default_design",
    ),
    "import_status": ("not_applicable", "design_only"),
    "supported_lane": ("CONTROL", "EVENT", "BULK", "AUDIO", "VIDEO"),
    "carrier_trust_class": (
        "untrusted_network_substrate",
        "untrusted_transport_substrate",
        "untrusted_ciphertext_carrier",
        "untrusted_anonymity_overlay",
        "untrusted_policy_relay",
        "untrusted_ciphertext_store",
    ),
    "importer_trust_class": ("none", "local_plaintext_importer"),
}

EXPECTED_TOP_LEVEL_FIELDS = {
    "schema_id",
    "schema_version",
    "document_version",
    "document_status",
    "runtime_support_claim",
    "source",
    "record_schema",
    "integrations",
}

EXPECTED_RECORD_SCHEMA_FIELDS = {
    "required_fields",
    "expected_integration_ids",
    "expected_integration_names",
    "enums",
    "field_semantics",
}

EXPECTED_FIELD_SEMANTICS = (
    "runtime_supported",
    "carrier_status",
    "import_status",
    "supported_lanes",
    "trust_class",
    "reviewed_at",
)


def _json_string(raw: str, label: str, errors: list[str]) -> str | None:
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as error:
        errors.append(f"{label} must be one valid JSON-quoted string: {error}")
        return None
    if type(value) is not str or not value:
        errors.append(f"{label} must be one nonempty JSON-quoted string")
        return None
    return value


def _canonical_date(raw: str, label: str, errors: list[str]) -> str | None:
    value = _json_string(raw, label, errors)
    if value is None:
        return None
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        errors.append(f"{label} must be a real ISO YYYY-MM-DD date")
        return None
    if parsed.isoformat() != value:
        errors.append(f"{label} must use canonical ISO YYYY-MM-DD form")
        return None
    if parsed > date.today():
        errors.append(f"{label} cannot be in the future")
        return None
    return value


def _unique_index(lines: list[str], marker: str, errors: list[str]) -> int | None:
    indices = [index for index, line in enumerate(lines) if line == marker]
    if len(indices) != 1:
        errors.append(f"expected exactly one {marker!r} marker, found {len(indices)}")
        return None
    return indices[0]


def _declared_list(
    lines: list[str],
    marker: str,
    item_indent: int,
    errors: list[str],
) -> list[str]:
    start = _unique_index(lines, marker, errors)
    if start is None:
        return []
    prefix = " " * item_indent + "- "
    values: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith(prefix):
            value = line[len(prefix) :]
            if not value:
                errors.append(f"{marker!r} contains an empty list item")
            values.append(value)
            continue
        break
    if not values:
        errors.append(f"{marker!r} must contain a nonempty list")
    return values


def _mapping_keys(
    lines: list[str],
    start_marker: str,
    end_marker: str,
    indent: int,
    errors: list[str],
) -> tuple[dict[str, str], int | None, int | None]:
    start = _unique_index(lines, start_marker, errors)
    end = _unique_index(lines, end_marker, errors)
    result: dict[str, str] = {}
    if start is None or end is None or end <= start:
        if start is not None and end is not None:
            errors.append(f"{end_marker!r} must follow {start_marker!r}")
        return result, start, end
    pattern = re.compile(r"^" + (" " * indent) + r"([a-z_]+):(?: (.*))?$")
    for line in lines[start + 1 : end]:
        match = pattern.fullmatch(line)
        if not match:
            continue
        key = match.group(1)
        if key in result:
            errors.append(f"{start_marker!r} contains duplicate key {key!r}")
        result[key] = match.group(2) or ""
    return result, start, end


def _finish_record(record: dict[str, object], errors: list[str]) -> None:
    fields = record["fields"]
    assert isinstance(fields, dict)
    record_number = record["number"]
    label = f"integration record {record_number}"

    actual_fields = set(fields)
    expected_fields = set(REQUIRED_RECORD_FIELDS)
    if actual_fields != expected_fields:
        errors.append(
            f"{label} fields differ from the contract "
            f"(missing={sorted(expected_fields - actual_fields)}, "
            f"extra={sorted(actual_fields - expected_fields)})"
        )

    index = int(record_number) - 1
    raw_id = fields.get("id")
    if not isinstance(raw_id, str) or not re.fullmatch(r"[a-z0-9_]+", raw_id):
        errors.append(f"{label}.id must be one unquoted lowercase identifier")
        integration_id = None
    else:
        integration_id = raw_id
        if index >= len(EXPECTED_INTEGRATION_IDS) or (
            integration_id != EXPECTED_INTEGRATION_IDS[index]
        ):
            expected = (
                EXPECTED_INTEGRATION_IDS[index]
                if index < len(EXPECTED_INTEGRATION_IDS)
                else None
            )
            errors.append(f"{label}.id must be {expected!r}, got {integration_id!r}")

    raw_name = fields.get("name")
    name = (
        _json_string(raw_name, f"{label}.name", errors)
        if isinstance(raw_name, str)
        else None
    )
    if not isinstance(raw_name, str):
        errors.append(f"{label}.name is missing")
    if name is not None:
        expected_name = (
            EXPECTED_INTEGRATION_NAMES[index]
            if index < len(EXPECTED_INTEGRATION_NAMES)
            else None
        )
        if name != expected_name:
            errors.append(f"{label}.name must be {expected_name!r}, got {name!r}")

    scalar_enums = {
        "layer": "layer",
        "carrier_status": "carrier_status",
        "import_status": "import_status",
    }
    for field, enum_name in scalar_enums.items():
        value = fields.get(field)
        if value not in EXPECTED_ENUMS[enum_name]:
            errors.append(f"{label}.{field} has invalid value {value!r}")

    if fields.get("runtime_supported") != "false":
        errors.append(
            f"{label}.runtime_supported must be the exact YAML boolean false"
        )

    raw_lanes = fields.get("supported_lanes")
    lanes: list[str] = []
    if raw_lanes == "[]":
        pass
    elif isinstance(raw_lanes, str) and re.fullmatch(
        r"\[[A-Z]+(?:, [A-Z]+)*\]", raw_lanes
    ):
        lanes = raw_lanes[1:-1].split(", ")
    else:
        errors.append(
            f"{label}.supported_lanes must use the canonical inline-list form"
        )
    if len(lanes) != len(set(lanes)):
        errors.append(f"{label}.supported_lanes contains a duplicate")
    unknown_lanes = sorted(set(lanes) - set(EXPECTED_ENUMS["supported_lane"]))
    if unknown_lanes:
        errors.append(f"{label}.supported_lanes has unknown values {unknown_lanes}")

    trust = record["trust"]
    assert isinstance(trust, dict)
    if set(trust) != {"carrier", "importer"}:
        errors.append(
            f"{label}.trust_class must contain exactly carrier and importer"
        )
    if trust.get("carrier") not in EXPECTED_ENUMS["carrier_trust_class"]:
        errors.append(
            f"{label}.trust_class.carrier has invalid value "
            f"{trust.get('carrier')!r}"
        )
    if trust.get("importer") not in EXPECTED_ENUMS["importer_trust_class"]:
        errors.append(
            f"{label}.trust_class.importer has invalid value "
            f"{trust.get('importer')!r}"
        )

    for field in ("requirements", "limitations"):
        values = record[field]
        assert isinstance(values, list)
        if not values:
            errors.append(f"{label}.{field} must contain at least one statement")

    raw_reviewed_at = fields.get("reviewed_at")
    reviewed_at = (
        _canonical_date(raw_reviewed_at, f"{label}.reviewed_at", errors)
        if isinstance(raw_reviewed_at, str)
        else None
    )
    if not isinstance(raw_reviewed_at, str):
        errors.append(f"{label}.reviewed_at is missing")
    record["reviewed_at"] = reviewed_at
    record["parsed_id"] = integration_id


def _validate_canonical_prelude(
    lines: list[str], integrations_index: int, errors: list[str]
) -> None:
    """Require each v1 prelude line in its exact section and order."""

    cursor = 0

    def expect_literal(expected: str) -> None:
        nonlocal cursor
        actual = lines[cursor] if cursor < len(lines) else None
        if actual != expected:
            errors.append(
                f"line {cursor + 1}: expected {expected!r}, got {actual!r}"
            )
        cursor += 1

    def expect_pattern(pattern: str, description: str) -> None:
        nonlocal cursor
        actual = lines[cursor] if cursor < len(lines) else None
        if not isinstance(actual, str) or re.fullmatch(pattern, actual) is None:
            errors.append(
                f"line {cursor + 1}: expected {description}, got {actual!r}"
            )
        cursor += 1

    expect_literal('schema_id: "org.wobbegong.integration-capabilities"')
    expect_literal("schema_version: 1")
    expect_literal('document_version: "1.0.0"')
    expect_literal('document_status: "design_inventory"')
    expect_literal("runtime_support_claim: false")
    expect_literal("source:")
    expect_literal('  path: "TRANSPORT_AND_IMPORT_MATRIX.md"')
    expect_pattern(
        r'  snapshot_reviewed_at: ".+"',
        "one quoted source snapshot date",
    )
    expect_pattern(
        r'  reviewed_at_semantics: ".+"',
        "one quoted review-date explanation",
    )
    expect_literal("")
    expect_literal("record_schema:")

    expect_literal("  required_fields:")
    for field in REQUIRED_RECORD_FIELDS:
        expect_literal(f"    - {field}")

    expect_literal("  expected_integration_ids:")
    for integration_id in EXPECTED_INTEGRATION_IDS:
        expect_literal(f"    - {integration_id}")

    expect_literal("  expected_integration_names:")
    for name in EXPECTED_INTEGRATION_NAMES:
        expect_literal(f"    - {json.dumps(name, ensure_ascii=False)}")

    expect_literal("  enums:")
    for enum_name, enum_values in EXPECTED_ENUMS.items():
        expect_literal(f"    {enum_name}:")
        for value in enum_values:
            expect_literal(f"      - {value}")

    expect_literal("  field_semantics:")
    for field in EXPECTED_FIELD_SEMANTICS:
        expect_pattern(
            rf'    {re.escape(field)}: ".+"',
            f"one quoted field_semantics.{field} description",
        )
    expect_literal("")
    expect_literal("integrations:")

    if cursor != integrations_index + 1:
        errors.append(
            "the canonical prelude has extra, missing, or out-of-order lines "
            f"before integrations (parsed through line {cursor}, marker is line "
            f"{integrations_index + 1})"
        )


def validate_integration_capabilities(text: str) -> list[str]:
    """Return human-readable contract violations for the v1 YAML inventory."""

    errors: list[str] = []
    lines = text.splitlines()
    if any("\t" in line for line in lines):
        errors.append("tabs are forbidden")
    if any(line.rstrip() != line for line in lines):
        errors.append("trailing whitespace is forbidden")

    integration_markers = [
        index for index, line in enumerate(lines) if line == "integrations:"
    ]
    if len(integration_markers) == 1:
        _validate_canonical_prelude(lines, integration_markers[0], errors)

    top_values: dict[str, str] = {}
    for line in lines:
        match = re.fullmatch(r"([a-z_]+):(?: (.*))?", line)
        if not match:
            continue
        key = match.group(1)
        if key in top_values:
            errors.append(f"duplicate top-level key {key!r}")
        top_values[key] = match.group(2) or ""
    if set(top_values) != EXPECTED_TOP_LEVEL_FIELDS:
        errors.append(
            "top-level fields differ from the v1 contract "
            f"(missing={sorted(EXPECTED_TOP_LEVEL_FIELDS - set(top_values))}, "
            f"extra={sorted(set(top_values) - EXPECTED_TOP_LEVEL_FIELDS)})"
        )

    exact_top_values = {
        "schema_id": '"org.wobbegong.integration-capabilities"',
        "schema_version": "1",
        "document_version": '"1.0.0"',
        "document_status": '"design_inventory"',
        "runtime_support_claim": "false",
        "source": "",
        "record_schema": "",
        "integrations": "",
    }
    for key, expected in exact_top_values.items():
        if top_values.get(key) != expected:
            errors.append(f"top-level {key} must be exactly {expected!r}")

    source, _, _ = _mapping_keys(
        lines, "source:", "record_schema:", 2, errors
    )
    if set(source) != {"path", "snapshot_reviewed_at", "reviewed_at_semantics"}:
        errors.append("source must contain exactly path and dated-review metadata")
    if source.get("path") != '"TRANSPORT_AND_IMPORT_MATRIX.md"':
        errors.append("source.path must name TRANSPORT_AND_IMPORT_MATRIX.md")
    snapshot_reviewed_at = (
        _canonical_date(
            source["snapshot_reviewed_at"],
            "source.snapshot_reviewed_at",
            errors,
        )
        if "snapshot_reviewed_at" in source
        else None
    )
    if "reviewed_at_semantics" in source:
        _json_string(
            source["reviewed_at_semantics"], "source.reviewed_at_semantics", errors
        )

    record_schema, _, integrations_start = _mapping_keys(
        lines, "record_schema:", "integrations:", 2, errors
    )
    if set(record_schema) != EXPECTED_RECORD_SCHEMA_FIELDS:
        errors.append(
            "record_schema fields differ from the v1 contract "
            f"(missing={sorted(EXPECTED_RECORD_SCHEMA_FIELDS - set(record_schema))}, "
            f"extra={sorted(set(record_schema) - EXPECTED_RECORD_SCHEMA_FIELDS)})"
        )

    required_fields = tuple(
        _declared_list(lines, "  required_fields:", 4, errors)
    )
    if required_fields != REQUIRED_RECORD_FIELDS:
        errors.append(
            "record_schema.required_fields must match the canonical fields exactly"
        )

    declared_ids = tuple(
        _declared_list(lines, "  expected_integration_ids:", 4, errors)
    )
    if declared_ids != EXPECTED_INTEGRATION_IDS:
        errors.append(
            "record_schema.expected_integration_ids must match the canonical twelve"
        )

    raw_names = _declared_list(
        lines, "  expected_integration_names:", 4, errors
    )
    declared_names: list[str] = []
    for index, raw_name in enumerate(raw_names):
        parsed_name = _json_string(
            raw_name, f"record_schema.expected_integration_names[{index}]", errors
        )
        if parsed_name is not None:
            declared_names.append(parsed_name)
    if tuple(declared_names) != EXPECTED_INTEGRATION_NAMES:
        errors.append(
            "record_schema.expected_integration_names must match the canonical names"
        )

    enum_keys, _, semantics_start = _mapping_keys(
        lines, "  enums:", "  field_semantics:", 4, errors
    )
    if set(enum_keys) != set(EXPECTED_ENUMS):
        errors.append("record_schema.enums must contain exactly the canonical enums")
    for enum_name, expected_values in EXPECTED_ENUMS.items():
        declared_values = tuple(
            _declared_list(lines, f"    {enum_name}:", 6, errors)
        )
        if declared_values != expected_values:
            errors.append(f"record_schema.enums.{enum_name} differs from the contract")

    if semantics_start is not None and integrations_start is not None:
        semantics: dict[str, str] = {}
        for line in lines[semantics_start + 1 : integrations_start]:
            match = re.fullmatch(r"    ([a-z_]+): (.+)", line)
            if not match:
                if line:
                    errors.append(f"unsupported field_semantics syntax: {line!r}")
                continue
            key, raw_value = match.groups()
            if key in semantics:
                errors.append(f"field_semantics contains duplicate key {key!r}")
            semantics[key] = raw_value
            _json_string(raw_value, f"field_semantics.{key}", errors)
        if set(semantics) != set(EXPECTED_FIELD_SEMANTICS):
            errors.append(
                "field_semantics must contain exactly the canonical field names"
            )

    records: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    active_container: str | None = None
    if integrations_start is not None:
        for line_number, line in enumerate(
            lines[integrations_start + 1 :], start=integrations_start + 2
        ):
            if not line:
                continue
            record_start_match = re.fullmatch(r"  - id: ([a-z0-9_]+)", line)
            if record_start_match:
                if current is not None:
                    _finish_record(current, errors)
                    records.append(current)
                current = {
                    "number": len(records) + 1,
                    "fields": {"id": record_start_match.group(1)},
                    "trust": {},
                    "requirements": [],
                    "limitations": [],
                }
                active_container = None
                continue
            if current is None:
                errors.append(
                    f"line {line_number}: content before the first integration record"
                )
                continue

            fields = current["fields"]
            assert isinstance(fields, dict)
            field_match = re.fullmatch(r"    ([a-z_]+):(?: (.*))?", line)
            if field_match:
                key, raw_value = field_match.groups()
                if key in fields:
                    errors.append(
                        f"integration record {current['number']} has duplicate "
                        f"field {key!r}"
                    )
                fields[key] = raw_value or ""
                if key in {"trust_class", "requirements", "limitations"}:
                    active_container = key
                    if raw_value:
                        errors.append(
                            f"line {line_number}: {key} must use a nested block"
                        )
                else:
                    active_container = None
                continue

            trust_match = re.fullmatch(r"      ([a-z_]+): ([a-z0-9_]+)", line)
            if trust_match and active_container == "trust_class":
                key, value = trust_match.groups()
                trust = current["trust"]
                assert isinstance(trust, dict)
                if key in trust:
                    errors.append(
                        f"integration record {current['number']} has duplicate "
                        f"trust_class key {key!r}"
                    )
                trust[key] = value
                continue

            list_match = re.fullmatch(r"      - (.+)", line)
            if list_match and active_container in {"requirements", "limitations"}:
                value = _json_string(
                    list_match.group(1),
                    f"integration record {current['number']}.{active_container}",
                    errors,
                )
                if value is not None:
                    values = current[active_container]
                    assert isinstance(values, list)
                    values.append(value)
                continue

            errors.append(f"line {line_number}: unsupported inventory syntax {line!r}")

    if current is not None:
        _finish_record(current, errors)
        records.append(current)

    if len(records) != len(EXPECTED_INTEGRATION_IDS):
        errors.append(
            f"integrations must contain exactly {len(EXPECTED_INTEGRATION_IDS)} "
            f"records, found {len(records)}"
        )

    record_ids = [record.get("parsed_id") for record in records]
    if tuple(record_ids) != EXPECTED_INTEGRATION_IDS:
        errors.append("integration record IDs must match the canonical order")
    for record in records:
        if record.get("reviewed_at") != snapshot_reviewed_at:
            errors.append(
                f"integration record {record['number']}.reviewed_at must equal "
                "source.snapshot_reviewed_at"
            )

    return errors
