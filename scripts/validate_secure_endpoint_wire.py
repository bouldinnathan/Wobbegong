#!/usr/bin/env python3
"""Independent structural oracle for endpoint schemas 10, 11, 12, 23, and 24.

This checks only canonical CBOR shape, bounds, and fixed public fields.  It
does not verify Ed25519/Curve25519 signatures, HPKE, or native Olm bytes.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.validate_secure_identity_wire import DecodeError
    from scripts.validate_secure_recovery_wire import _expand_vector_segments
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.validate_secure_identity_wire import DecodeError
    from scripts.validate_secure_recovery_wire import _expand_vector_segments

SCHEMAS = {
    10: ("dm-text-event-v1", 8704, 1, 19),
    11: ("device-ack-event-v1", 1024, 1, 17),
    12: ("delete-owned-event-v1", 1024, 1, 19),
    23: ("path-hpke-frame-v1", 65478, 1, 5),
    24: ("olm-message-frame-v1", 65423, 1, 9),
}
SCHEMA_BY_NAME = {value[0]: key for key, value in SCHEMAS.items()}
EXPECTED_CDDL = {
    "schema-dm-text-event": "schema-dm-text-event = 10",
    "dm-text-event-v1": "dm-text-event-v1 = { 0: schema-dm-text-event, 1: endpoint-profile, 2: b32, 3: b32, 4: b32, 5: b32, 6: nonzero-generation, 7: tstr .size (1..8192), 8: b64 }",
    "schema-device-ack-event": "schema-device-ack-event = 11",
    "schema-delete-owned-event": "schema-delete-owned-event = 12",
    "schema-path-hpke-frame": "schema-path-hpke-frame = 23",
    "schema-olm-message-frame": "schema-olm-message-frame = 24",
    "path-hpke-frame-v1": "path-hpke-frame-v1 = { 0: schema-path-hpke-frame, 1: bstr .size (49..65471) }",
    "olm-message-frame-v1": "olm-message-frame-v1 = { 0: schema-olm-message-frame, 1: 2, 2: 0..1, 3: bstr .size (1..65411) }",
    "device-ack-event-v1": "device-ack-event-v1 = { 0: schema-device-ack-event, 1: endpoint-profile, 2: b32, 3: b32, 4: b32, 5: b32, 6: nonzero-generation, 7: b64 }",
    "delete-owned-event-v1": "delete-owned-event-v1 = { 0: schema-delete-owned-event, 1: endpoint-profile, 2: b32, 3: b32, 4: b32, 5: b32, 6: nonzero-generation, 7: b32, 8: b64 }",
}


def _error(code: str) -> list[str]:
    return [code]


def _bytes(node: Any, minimum: int, maximum: int, nonzero: bool = False) -> bool:
    return node is not None and node.kind == "bytes" and minimum <= len(node.value) <= maximum and (not nonzero or any(node.value))


def _map(root: Any, keys: list[int]) -> bool:
    return root.kind == "map" and sorted(root.value) == keys


@dataclass(frozen=True)
class FlatNode:
    kind: str
    value: Any


class FlatReader:
    """Nonrecursive flat-map oracle; byte strings borrow the bounded input."""

    def __init__(self, data: bytes) -> None:
        self.data = memoryview(data)
        self.position = 0

    def take(self, count: int) -> memoryview:
        if count > len(self.data) - self.position:
            raise DecodeError("E_TRUNCATED")
        value = self.data[self.position:self.position + count]
        self.position += count
        return value

    def head(self, expected: int) -> int:
        first = self.take(1)[0]
        if first >> 5 != expected:
            raise DecodeError("E_INVALID_MAP" if expected == 5 else "E_FIELD_TYPE")
        additional = first & 31
        if additional < 24:
            return additional
        widths = {24: (1, 24), 25: (2, 256), 26: (4, 65536), 27: (8, 4294967296)}
        if additional not in widths:
            raise DecodeError("E_NONCANONICAL")
        width, minimum = widths[additional]
        value = int.from_bytes(self.take(width), "big")
        if value < minimum:
            raise DecodeError("E_NONCANONICAL")
        return value

    def decode(self, schema_id: int | None) -> FlatNode:
        count = self.head(5)
        if count not in (2, 4, 8, 9):
            raise DecodeError("E_UNKNOWN_KEY")
        if self.head(0) != 0:
            raise DecodeError("E_UNKNOWN_KEY")
        actual = self.head(0)
        if schema_id is not None and actual != schema_id:
            raise DecodeError("E_SCHEMA_MISMATCH")
        if actual not in SCHEMAS:
            raise DecodeError("E_SCHEMA_UNSUPPORTED")
        if len(self.data) > SCHEMAS[actual][1]:
            raise DecodeError("E_OBJECT_LIMIT")
        expected_count = {10: 9, 11: 8, 12: 9, 23: 2, 24: 4}[actual]
        if count != expected_count:
            raise DecodeError("E_UNKNOWN_KEY")
        byte_limits = {10: {2: 32, 3: 32, 4: 32, 5: 32, 8: 64},
                       11: {2: 32, 3: 32, 4: 32, 5: 32, 7: 64},
                       12: {2: 32, 3: 32, 4: 32, 5: 32, 7: 32, 8: 64},
                       23: {1: 65471}, 24: {3: 65411}}[actual]
        fields = {0: FlatNode("uint", actual)}
        for key in range(1, count):
            if self.head(0) != key:
                raise DecodeError("E_UNKNOWN_KEY")
            if actual == 10 and key == 7:
                length = self.head(3)
                if not 1 <= length <= 8192:
                    raise DecodeError("E_TEXT_LENGTH")
                raw = self.take(length)
                try:
                    text = bytes(raw).decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    raise DecodeError("E_UTF8") from None
                fields[key] = FlatNode("text", text)
            elif key in byte_limits:
                length = self.head(2)
                if length > byte_limits[key]:
                    raise DecodeError("E_FIELD_LENGTH")
                fields[key] = FlatNode("bytes", self.take(length))
            else:
                fields[key] = FlatNode("uint", self.head(0))
        if self.position != len(self.data):
            raise DecodeError("E_TRAILING_BYTES")
        return FlatNode("map", fields)


def validate_bytes(data: bytes, schema_id: int | None = None) -> list[str]:
    """Return bounded structural errors for one complete endpoint object."""
    if schema_id is not None and schema_id not in SCHEMAS:
        return _error("E_SCHEMA_UNSUPPORTED")
    maximum = SCHEMAS[schema_id][1] if schema_id is not None else 65478
    if len(data) > maximum:
        return _error("E_OBJECT_LIMIT")
    try:
        root = FlatReader(data).decode(schema_id)
    except DecodeError as error:
        return _error(error.code)
    if root.kind != "map":
        return _error("E_INVALID_MAP")
    first = root.value.get(0)
    actual = first.value if first is not None and first.kind == "uint" else None
    if schema_id is not None and actual != schema_id:
        return _error("E_SCHEMA_MISMATCH")
    if actual not in SCHEMAS:
        return _error("E_SCHEMA_UNSUPPORTED")
    if len(data) > SCHEMAS[actual][1]:
        return _error("E_OBJECT_LIMIT")
    errors: list[str] = []
    if actual == 10:
        if root.value[1].value != 2:
            errors.append("E_PROFILE")
        for key in (2, 3, 4, 5):
            if not _bytes(root.value[key], 32, 32):
                errors.append("E_FIELD_LENGTH")
        if root.value[6].value == 0:
            errors.append("E_GENERATION")
        if not _bytes(root.value[8], 64, 64, nonzero=True):
            errors.append("E_SIGNATURE")
    elif actual == 11:
        if not _map(root, list(range(8))):
            return _error("E_UNKNOWN_KEY")
        if root.value[1].kind != "uint" or root.value[1].value != 2:
            errors.append("E_PROFILE")
        for key in (2, 3, 4, 5):
            if not _bytes(root.value[key], 32, 32):
                errors.append("E_FIELD_LENGTH")
        if root.value[6].kind != "uint" or root.value[6].value == 0:
            errors.append("E_GENERATION")
        if not _bytes(root.value[7], 64, 64, nonzero=True):
            errors.append("E_SIGNATURE")
    elif actual == 12:
        if not _map(root, list(range(9))):
            return _error("E_UNKNOWN_KEY")
        if root.value[1].kind != "uint" or root.value[1].value != 2:
            errors.append("E_PROFILE")
        for key in (2, 3, 4, 5):
            if not _bytes(root.value[key], 32, 32):
                errors.append("E_FIELD_LENGTH")
        if root.value[6].kind != "uint" or root.value[6].value == 0:
            errors.append("E_GENERATION")
        if not _bytes(root.value[7], 32, 32, nonzero=True):
            errors.append("E_COMMITMENT")
        if not _bytes(root.value[8], 64, 64, nonzero=True):
            errors.append("E_SIGNATURE")
    elif actual == 23:
        if not _map(root, [0, 1]):
            return _error("E_UNKNOWN_KEY")
        if not _bytes(root.value[1], 49, 65471):
            errors.append("E_FRAME_LENGTH")
    else:
        if not _map(root, [0, 1, 2, 3]):
            return _error("E_UNKNOWN_KEY")
        if root.value[1].kind != "uint" or root.value[1].value != 2:
            errors.append("E_PROFILE")
        if root.value[2].kind != "uint" or root.value[2].value not in (0, 1):
            errors.append("E_MESSAGE_TYPE")
        if not _bytes(root.value[3], 1, 65411):
            errors.append("E_NATIVE_LENGTH")
    return errors


def _load(path: Path, errors: list[str]) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        errors.append("E_INVALID_REGISTRY")
        return None
    if not isinstance(value, dict):
        errors.append("E_INVALID_REGISTRY")
        return None
    return value


def _definitions(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    current: str | None = None
    lines: list[str] = []
    def finish() -> None:
        if current is not None:
            result[current] = " ".join(" ".join(lines).split())
    for raw in text.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*=", line)
        if match:
            finish()
            current, lines = match.group(1), [line]
        elif current is not None:
            lines.append(line)
    finish()
    return result


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    registry = _load(root / "docs/schemas/secure-v1/registry.v1.json", errors)
    if registry is not None:
        if registry.get("package_version") != "1.8.0-foundation":
            errors.append("E_PACKAGE_VERSION")
        raw_entries = registry.get("schemas")
        entries = {}
        if not isinstance(raw_entries, list):
            errors.append("E_INVALID_REGISTRY")
            raw_entries = []
        for item in raw_entries:
            if not isinstance(item, dict) or type(item.get("id")) is not int:
                errors.append("E_INVALID_REGISTRY")
                continue
            if item["id"] in entries:
                errors.append("E_DUPLICATE_SCHEMA")
            entries[item["id"]] = item
        expected = {
            10: {"name": "dm-text-event-v1", "cddl_rule": "dm-text-event-v1", "max_bytes": 8704, "visibility": "endpoint-plaintext-before-encryption"},
            11: {"name": "device-ack-event-v1", "cddl_rule": "device-ack-event-v1", "max_bytes": 1024, "max_depth": 1, "max_decoded_items": 17, "visibility": "endpoint-plaintext-before-encryption", "lifecycle": "foundation", "implementation": "wobbegong-secure-endpoint"},
            12: {"name": "delete-owned-event-v1", "cddl_rule": "delete-owned-event-v1", "max_bytes": 1024, "max_depth": 1, "max_decoded_items": 19, "visibility": "endpoint-plaintext-before-encryption", "lifecycle": "foundation", "implementation": "wobbegong-secure-endpoint"},
            23: {"name": "path-hpke-frame-v1", "cddl_rule": "path-hpke-frame-v1", "max_bytes": 65478, "max_depth": 1, "max_decoded_items": 5, "implicit_wire_profile": 1, "visibility": "carrier-visible", "lifecycle": "foundation", "implementation": "wobbegong-secure-endpoint"},
            24: {"name": "olm-message-frame-v1", "cddl_rule": "olm-message-frame-v1", "max_bytes": 65423, "max_depth": 1, "max_decoded_items": 9, "visibility": "path-encrypted", "lifecycle": "foundation", "implementation": "wobbegong-secure-endpoint"},
        }
        for number, fields in expected.items():
            entry = entries.get(number)
            if not isinstance(entry, dict) or any(type(entry.get(k)) is not type(v) or entry.get(k) != v for k, v in fields.items()):
                errors.append(f"E_SCHEMA_REGISTRY_{number}")
        for flag in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
            if registry.get(flag) is not False:
                errors.append(f"E_CLOSURE_{flag}")
    cddl = root / "docs/schemas/secure-v1/secure-text-v1.cddl"
    try:
        definitions = _definitions(cddl.read_text(encoding="utf-8"))
    except OSError:
        errors.append("E_CDDL_MISSING")
    else:
        for name, expected in EXPECTED_CDDL.items():
            if definitions.get(name) != expected:
                errors.append(f"E_CDDL_{name}")
    # Reuse the published bounded segment notation, but inspect only endpoint
    # records so unrelated schema families remain owned by their validators.
    known: dict[str, bytes] = {}
    vector_counts = {"positive-v1.txt": set(), "negative-v1.txt": set()}
    vectors = root / "docs/schemas/secure-v1/vectors"
    for filename in ("positive-v1.txt", "negative-v1.txt"):
        path = vectors / filename
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        record: dict[str, str] = {}
        for line in lines + [""]:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                if key == "vector" and record:
                    _check_vector(record, filename, known, errors, vector_counts)
                    record = {}
                record[key] = value
            elif record:
                _check_vector(record, filename, known, errors, vector_counts)
                record = {}
    for filename in vector_counts:
        for schema in SCHEMAS:
            if schema not in vector_counts[filename]:
                errors.append("E_VECTOR_MISSING")
    return errors


def _check_vector(record: dict[str, str], filename: str, known: dict[str, bytes], errors: list[str], vector_counts: dict[str, set[int]]) -> None:
    schema = SCHEMA_BY_NAME.get(record.get("schema", ""))
    segments = record.get("segments")
    if schema is None or segments is None:
        return
    vector_counts[filename].add(schema)
    vector_id = record.get("vector", "unknown")
    try:
        data = _expand_vector_segments(segments, known)
    except ValueError:
        errors.append("E_VECTOR_ENCODING")
        return
    known[vector_id] = data
    actual = validate_bytes(data, schema)
    if filename == "positive-v1.txt" and actual:
        errors.append("E_VECTOR_ACCEPT")
    if filename == "negative-v1.txt" and not actual:
        errors.append("E_VECTOR_REJECT")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    errors = validate(args.root.resolve())
    if errors:
        for error in errors:
            print(f"secure-endpoint-wire error: {error}", file=sys.stderr)
        return 1
    print("Secure endpoint wire structural contract passed (cryptography is not verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
