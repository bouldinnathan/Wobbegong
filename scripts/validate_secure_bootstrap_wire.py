#!/usr/bin/env python3
"""Independent bounded structural oracle for bootstrap schemas 6 and 29.

No curve, signature, contact-trust or clock verification. Dedicated vector files
support bounded HEX only, not references/expansion. Errors never quote input.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

MAX_INPUT = 512
MAX_SOURCE = 1024 * 1024
MAX_U64 = (1 << 64) - 1
SCHEMAS = {6: ("contact-invite-v1", 15), 29: ("olm-one-time-prekey-v1", 21)}
FIELDS = {
    6: (("uint", 6, 6), ("uint", 4, 4), ("bytes", 32, False),
        ("bytes", 32, True), ("uint", 1, MAX_U64), ("uint", 0, 1),
        ("bytes", 64, True)),
    29: (("uint", 29, 29), ("uint", 2, 2), ("bytes", 32, False),
         ("bytes", 32, True), ("uint", 1, MAX_U64), ("bytes", 32, True),
         ("bytes", 32, True), ("bytes", 32, True), ("uint", 1, MAX_U64),
         ("bytes", 64, True)),
}


class Invalid(ValueError):
    """Only fixed, redacted diagnostic labels."""


class FlatReader:
    def __init__(self, data: bytes):
        self.data = memoryview(data)
        self.offset = 0

    def take(self, size: int) -> memoryview:
        if size > len(self.data) - self.offset:
            raise Invalid("E_TRUNCATED")
        start = self.offset
        self.offset += size
        return self.data[start:self.offset]

    def head(self, expected_major: int) -> int:
        major, additional = divmod(self.take(1)[0], 32)
        if major != expected_major:
            raise Invalid("E_TYPE")
        if additional < 24:
            return additional
        width = {24: 1, 25: 2, 26: 4, 27: 8}.get(additional)
        if width is None:
            raise Invalid("E_NONCANONICAL")
        value = int.from_bytes(self.take(width), "big")
        if value < {1: 24, 2: 256, 4: 65536, 8: 4294967296}[width]:
            raise Invalid("E_NONCANONICAL")
        return value

    def field(self, specification: tuple) -> None:
        kind, first, second = specification
        if kind == "uint":
            if not first <= self.head(0) <= second:
                raise Invalid("E_RANGE")
        else:
            # Refuse declared lengths before reading or copying payloads.
            if self.head(2) != first:
                raise Invalid("E_LENGTH")
            if not any(self.take(first)) and second:
                raise Invalid("E_ZERO")


def validate_bytes(data: bytes, schema_id: int | None = None) -> list[str]:
    if type(data) is not bytes:
        return ["E_INPUT_TYPE"]
    if len(data) > MAX_INPUT:
        return ["E_BUFFER_LIMIT"]
    if schema_id is not None and (type(schema_id) is not int or schema_id not in SCHEMAS):
        return ["E_SCHEMA_UNKNOWN"]
    try:
        reader = FlatReader(data)
        count = reader.head(5)
        if count not in (7, 10):
            raise Invalid("E_MAP_LENGTH")
        if reader.head(0) != 0:
            raise Invalid("E_KEY")
        actual_schema = reader.head(0)
        if actual_schema not in FIELDS or (schema_id is not None and actual_schema != schema_id):
            raise Invalid("E_SCHEMA_UNKNOWN")
        fields = FIELDS[actual_schema]
        if count != len(fields):
            raise Invalid("E_MAP_LENGTH")
        # No generic item recursion or attacker-directed loop/allocation.
        for key, specification in enumerate(fields[1:], 1):
            if reader.head(0) != key:
                raise Invalid("E_KEY")
            reader.field(specification)
        if reader.offset != len(data):
            raise Invalid("E_TRAILING_BYTES")
    except Invalid as error:
        return [str(error)]
    return []


def _read(path: Path) -> str:
    try:
        with path.open("rb") as stream:
            raw = stream.read(MAX_SOURCE + 1)
        if not raw or len(raw) > MAX_SOURCE:
            raise Invalid("E_SOURCE_SIZE")
        return raw.decode("utf-8")
    except (OSError, UnicodeError):
        raise Invalid("E_SOURCE_READ") from None


def _unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("E_REGISTRY_DUPLICATE")
        result[key] = value
    return result


def _registry(source: str) -> None:
    try:
        registry = json.loads(source, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        raise Invalid("E_REGISTRY_JSON") from None
    if not isinstance(registry, dict) or registry.get("package_version") != "1.8.0-foundation":
        raise Invalid("E_REGISTRY_VERSION")
    for gate in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
        if registry.get(gate) is not False:
            raise Invalid("E_REGISTRY_GATE")
    entries = registry.get("schemas")
    if not isinstance(entries, list):
        raise Invalid("E_REGISTRY_SCHEMAS")
    by_id = {}
    names = set()
    for entry in entries:
        if not isinstance(entry, dict) or type(entry.get("id")) is not int:
            raise Invalid("E_REGISTRY_SCHEMA")
        sid, name = entry["id"], entry.get("name")
        if sid <= 0 or not isinstance(name, str) or not name or sid in by_id or name in names:
            raise Invalid("E_REGISTRY_SCHEMA")
        by_id[sid] = entry
        names.add(name)
    for sid, (name, items) in SCHEMAS.items():
        expected = {
            "id": sid, "name": name, "cddl_rule": name, "max_bytes": MAX_INPUT,
            "max_depth": 1, "max_decoded_items": items, "lifecycle": "foundation",
            "implementation": "wobbegong-secure-endpoint",
            "visibility": "verification-ceremony" if sid == 6 else "endpoint-encrypted",
        }
        actual = by_id.get(sid, {})
        if any(type(actual.get(key)) is not type(value) or actual.get(key) != value
               for key, value in expected.items()):
            raise Invalid("E_REGISTRY_METADATA")


def _cddl(source: str) -> None:
    clean = re.sub(r";[^\n]*", "", source)
    declarations = list(re.finditer(r"(?m)^([a-z][a-z0-9_-]*)\s*=", clean))
    rules = {}
    for index, match in enumerate(declarations):
        name = match[1]
        if name in rules:
            raise Invalid("E_CDDL_DUPLICATE")
        end = declarations[index + 1].start() if index + 1 < len(declarations) else len(clean)
        rules[name] = re.sub(r"\s+", "", clean[match.end():end])
    expected = {
        "schema-contact-invite": "6", "schema-olm-one-time-prekey": "29",
        "profile-ed25519-v1": "4", "profile-olm-vodozemac-0_10": "2",
        "b32": "bstr.size32", "b64": "bstr.size64", "nonzero-b32": "bstr.size32",
        "nonzero-generation": "1..18446744073709551615",
        "expiry-bucket": "1..18446744073709551615",
        "contact-invite-v1": "{0:schema-contact-invite,1:profile-ed25519-v1,2:b32,3:b32,4:expiry-bucket,5:0..1,6:b64}",
        "olm-one-time-prekey-v1": "{0:schema-olm-one-time-prekey,1:profile-olm-vodozemac-0_10,2:b32,3:nonzero-b32,4:nonzero-generation,5:nonzero-b32,6:nonzero-b32,7:nonzero-b32,8:expiry-bucket,9:b64}",
    }
    if any(rules.get(name) != value for name, value in expected.items()):
        raise Invalid("E_CDDL_SHAPE")


def _hex(expression: str) -> bytes:
    # Check encoded length before matching or allocating decoded bytes.
    if len(expression) > MAX_INPUT * 2 + 5 or not re.fullmatch(r"HEX\((?:[0-9a-fA-F]{2})*\)", expression):
        raise Invalid("E_VECTOR_ENCODING")
    return bytes.fromhex(expression[4:-1])


def _vectors(source: str, expected: str, seen_ids: set[str]) -> None:
    header = {}
    records = []
    current = None
    allowed = {"vector", "schema", "expect", "segments", "signature_preimage", "authorization_public_key", "verification"}
    for raw in source.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise Invalid("E_VECTOR_RECORD")
        key, value = line.split("=", 1)
        if key == "vector":
            if current is not None:
                records.append(current)
            if len(records) >= 256 or not re.fullmatch(r"[A-Z0-9_-]{1,96}", value) or value in seen_ids:
                raise Invalid("E_VECTOR_ID")
            seen_ids.add(value)
            current = {key: value}
        elif current is None:
            if key not in {"format", "all_values"} or key in header or not value:
                raise Invalid("E_VECTOR_HEADER")
            header[key] = value
        else:
            if key not in allowed or key in current or not value:
                raise Invalid("E_VECTOR_FIELD")
            current[key] = value
    if current is not None:
        records.append(current)
    if header.get("format") != "wobbegong-bootstrap-vectors-v1" or not header.get("all_values"):
        raise Invalid("E_VECTOR_HEADER")
    covered = set()
    names = {name: sid for sid, (name, _) in SCHEMAS.items()}
    for record in records:
        if not {"schema", "expect", "segments"} <= record.keys():
            raise Invalid("E_VECTOR_FIELD")
        sid = names.get(record["schema"])
        if sid is None:
            raise Invalid("E_VECTOR_SCHEMA")
        if record["expect"] != expected:
            raise Invalid("E_VECTOR_EXPECTATION")
        data = _hex(record["segments"])
        if (not validate_bytes(data, sid)) != (expected == "accept"):
            raise Invalid("E_VECTOR_EXPECTATION")
        for metadata in ("signature_preimage", "authorization_public_key"):
            if metadata in record:
                _hex(record[metadata])
        covered.add(sid)
    if covered != set(SCHEMAS):
        raise Invalid("E_VECTOR_COVERAGE")


def validate(root: Path) -> list[str]:
    base = Path(root) / "docs/schemas/secure-v1"
    errors = []
    seen_ids: set[str] = set()
    checks = (
        (base / "registry.v1.json", _registry),
        (base / "secure-text-v1.cddl", _cddl),
        (base / "vectors/bootstrap-positive-v1.txt", lambda source: _vectors(source, "accept", seen_ids)),
        (base / "vectors/bootstrap-negative-v1.txt", lambda source: _vectors(source, "reject", seen_ids)),
    )
    for path, check in checks:
        try:
            check(_read(path))
        except Invalid as error:
            errors.append(str(error))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    errors = validate(parser.parse_args(argv).root)
    if errors:
        for error in sorted(set(errors)):
            print("secure-bootstrap-wire error: " + error, file=sys.stderr)
        return 1
    print("Secure bootstrap wire structural oracle passed (signatures/points are not verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
