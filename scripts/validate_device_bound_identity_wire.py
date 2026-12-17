#!/usr/bin/env python3
"""Separate structural oracle for schema 25/26 device-bound identity fixtures.

Checks canonical CBOR, fixed fields, profiles and generation relationships.
It does not verify signatures, manifest hashes, device authority, freshness or
migration consent. Legacy schema-17/18 decoding and limits remain unchanged.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path

try:
    from scripts import validate_secure_identity_wire as legacy
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts import validate_secure_identity_wire as legacy


MAX_DEPTH = 5
MAX_ITEMS = 16384
MAX_BUFFER = 147456
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_VECTOR_RECORDS = 512
PROFILE = 6
SCHEMAS = {
    25: ("device-transition-v3", 552, 3, 43),
    26: ("identity-history-v2", MAX_BUFFER, MAX_DEPTH, MAX_ITEMS),
}
SCHEMA_BY_NAME = {values[0]: number for number, values in SCHEMAS.items()}
SCHEMA_DECLARATIONS = {
    25: "schema-device-transition-v3",
    26: "schema-identity-history-v2",
}
PROFILE_NAME = "ed25519-device-and-recovery-v1"
EXPECTED_CDDL = """schema-device-transition-v3 = 25
schema-identity-history-v2 = 26
profile-ed25519-device-and-recovery-v1 = 6
device-transition-v3 = {
  0: schema-device-transition-v3,
  1: profile-ed25519-device-and-recovery-v1,
  2: b32,
  3: nonzero-generation,
  4: nonzero-b32,
  5: nonzero-generation,
  6: nonzero-b32,
  7: device-transition-v2-action,
  8: b64,
  9: b64
}
identity-history-v2 = {
  0: schema-identity-history-v2,
  1: profile-ed25519-device-and-recovery-v1,
  2: identity-genesis-v1,
  3: [*255 device-transition-v3],
  4: nonzero-generation,
  5: nonzero-b32
}"""

Node = legacy.Node
DecodeError = legacy.DecodeError


class _Decoder(legacy._Decoder):
    def __init__(self, data: bytes, *, max_items: int = MAX_ITEMS,
                 max_bytes: int = MAX_BUFFER) -> None:
        # Do not call the legacy initializer: its independent 128-KiB ceiling
        # is correct for old histories, but not the new 144-KiB representation.
        if type(data) is not bytes:
            raise DecodeError("E_UNEXPECTED_TYPE")
        if type(max_items) is not int or max_items < 0:
            raise DecodeError("E_ITEM_LIMIT")
        if type(max_bytes) is not int or max_bytes < 0:
            raise DecodeError("E_BUFFER_LIMIT")
        self.max_bytes = min(max_bytes, MAX_BUFFER)
        self.max_items = min(max_items, MAX_ITEMS)
        if len(data) > self.max_bytes:
            raise DecodeError("E_BUFFER_LIMIT")
        self.data = data
        self.pos = 0
        self.items = 0


def decode_canonical(data: bytes, *, max_items: int = MAX_ITEMS,
                     max_bytes: int = MAX_BUFFER) -> Node:
    """Decode one canonical item; this is structure, not authentication."""
    return _Decoder(data, max_items=max_items, max_bytes=max_bytes).decode()


def _header(node: Node, schema: int, count: int, profile: int,
            errors: list[str]) -> bool:
    if not legacy._map(node, list(range(count)), "object", errors):
        return False
    if node.value[0].kind != "uint" or node.value[0].value != schema:
        errors.append("E_SCHEMA_MISMATCH")
        return False
    if node.value[1].kind != "uint" or node.value[1].value != profile:
        errors.append("E_PROFILE")
        return False
    return True


def _credential(node: Node, errors: list[str]) -> None:
    if _header(node, 15, 9, 4, errors):
        legacy._validate_15(node, errors)


def _genesis(node: Node, errors: list[str]) -> None:
    if _header(node, 16, 7, 4, errors):
        _credential(node.value[5], errors)
        legacy._validate_16(node, errors)


def _action(node: Node, errors: list[str]) -> None:
    legacy._validate_action(node, errors, "action")
    if (node.kind == "map" and 0 in node.value and
            node.value[0].kind == "uint" and node.value[0].value == 1 and
            1 in node.value):
        _credential(node.value[1], errors)


def _transition(node: Node, errors: list[str]) -> tuple[bytes | None, int | None, int | None]:
    if not _header(node, 25, 10, PROFILE, errors):
        return None, None, None
    root = legacy._bytes(node.value[2], 32, "root", errors, nonzero=True)
    predecessor = legacy._uint(node.value[3], None, "predecessor", errors)
    successor = legacy._uint(node.value[5], None, "successor", errors)
    if predecessor == 0:
        errors.append("E_ZERO")
    if predecessor is not None and successor != predecessor + 1:
        errors.append("E_GENERATION_GAP")
    legacy._bytes(node.value[4], 32, "predecessor_hash", errors, nonzero=True)
    legacy._bytes(node.value[6], 32, "author", errors, nonzero=True)
    _action(node.value[7], errors)
    for index in (8, 9):
        legacy._bytes(node.value[index], 64, "signature", errors, nonzero=True)
    if node.end - node.start > SCHEMAS[25][1]:
        errors.append("E_SCHEMA_LIMIT")
    return root, predecessor, successor


def _history(node: Node, errors: list[str]) -> None:
    if not _header(node, 26, 6, PROFILE, errors):
        return
    genesis = node.value[2]
    _genesis(genesis, errors)
    root = genesis.value.get(2) if genesis.kind == "map" else None
    root_bytes = root.value if root is not None and root.kind == "bytes" else None
    transitions = node.value[3]
    if transitions.kind != "array" or len(transitions.value) > 255:
        errors.append("E_ITEM_LIMIT")
        items = ()
    else:
        items = transitions.value
    generation = 1
    for transition in items:
        transition_root, predecessor, successor = _transition(transition, errors)
        if transition_root is not None and root_bytes is not None and transition_root != root_bytes:
            errors.append("E_CHAIN_ROOT")
        if predecessor is not None and predecessor != generation:
            errors.append("E_GENERATION_GAP")
        if successor is not None:
            generation = successor
    if legacy._uint(node.value[4], None, "generation", errors) != generation:
        errors.append("E_GENERATION_GAP")
    legacy._bytes(node.value[5], 32, "manifest_hash", errors, nonzero=True)


def validate_bytes(data: bytes, expected_schema: int | None = None, *,
                   max_items: int = MAX_ITEMS, max_bytes: int = MAX_BUFFER) -> list[str]:
    """Return fixed structural codes; no bytes or caller values are echoed."""
    try:
        node = decode_canonical(data, max_items=max_items, max_bytes=max_bytes)
    except DecodeError as error:
        return [error.code]
    if node.kind != "map":
        return ["E_INVALID_MAP"]
    schema = node.value.get(0)
    number = schema.value if schema is not None and schema.kind == "uint" else None
    if expected_schema is not None and (type(expected_schema) is not int or number != expected_schema):
        return ["E_SCHEMA_MISMATCH"]
    errors: list[str] = []
    if number == 25:
        _transition(node, errors)
    elif number == 26:
        _history(node, errors)
    else:
        return ["E_SCHEMA_UNSUPPORTED"]
    # Legacy field helpers include bounded descriptions. Do not propagate
    # those descriptions or encoded map keys through this oracle's output.
    return list(dict.fromkeys(
        (match.group(0) if (match := re.search(r"\bE_[A-Z0-9_]+\b", error)) else "E_STRUCTURE")
        for error in errors
    ))


def _read_text(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValueError("E_ARTIFACT_READ")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            data = stream.read(MAX_ARTIFACT_BYTES + 1)
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError("E_ARTIFACT_LIMIT")
        return data.decode("utf-8", "strict")
    finally:
        os.close(descriptor)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("E_REGISTRY")
        result[key] = value
    return result


def _registry(text: str) -> bool:
    value = json.loads(text, object_pairs_hook=_unique_object)
    if not isinstance(value, dict):
        return False
    for flag in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
        if value.get(flag) is not False:
            return False
    for category in ("schemas", "wire_profiles"):
        entries = value.get(category)
        if not isinstance(entries, list) or len(entries) > MAX_VECTOR_RECORDS:
            return False
        if any(not isinstance(entry, dict) or type(entry.get("id")) is not int for entry in entries):
            return False
        indexed = {entry["id"]: entry for entry in entries}
        if len(indexed) != len(entries):
            return False
        if category == "wire_profiles":
            if indexed.get(PROFILE) != {"id": PROFILE, "name": PROFILE_NAME, "status": "foundation"}:
                return False
            continue
        for number, (name, maximum, depth, items) in SCHEMAS.items():
            entry = indexed.get(number, {})
            required = {
                "name": name, "cddl_rule": name, "max_bytes": maximum,
                "max_depth": depth, "max_decoded_items": items,
                "lifecycle": "foundation", "implementation": "wobbegong-secure-identity-wire",
                "visibility": "verified-contact",
            }
            if any(type(entry.get(key)) is not type(expected) or entry.get(key) != expected
                   for key, expected in required.items()):
                return False
    # Package-version policy remains with the primary registry governance.
    return True


def _cddl(text: str) -> bool:
    actual = legacy._cddl_definitions(text)
    expected = legacy._cddl_definitions(EXPECTED_CDDL)
    for source in (legacy.ACTIVE_CDDL_RULES[15], legacy.ACTIVE_CDDL_RULES[16]):
        expected.update(legacy._cddl_definitions(source))
    shared_names = {"profile-ed25519-v1", "b32", "b64", "nonzero-b32", "nonzero-generation"}
    expected.update({name: definition for name, definition in
                     legacy._cddl_definitions(legacy.SHARED_CDDL_RULES).items()
                     if name in shared_names})
    expected.update({name: definition for name, definition in
                     legacy._cddl_definitions(legacy.ACTIVE_CDDL_RULES[17]).items()
                     if name != "device-transition-v2"})
    return all(actual.get(name) == definitions for name, definitions in expected.items())


def _records(text: str) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("E_VECTOR_RECORD")
        key, value = (piece.strip() for piece in line.split("=", 1))
        if key == "vector":
            if len(records) >= MAX_VECTOR_RECORDS:
                raise ValueError("E_VECTOR_LIMIT")
            current = {}
            records.append(current)
        if current is not None:
            if key in current or len(current) >= 32:
                raise ValueError("E_VECTOR_RECORD")
            current[key] = value
    return records


def _vectors(text: str, positive: bool, known: dict[str, bytes]) -> list[str]:
    coverage: set[int] = set()
    errors: list[str] = []
    for record in _records(text):
        name = record.get("vector", "")
        schema = SCHEMA_BY_NAME.get(record.get("schema", ""))
        expectation = record.get("expect", "")
        if (not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name) or name in known or schema is None):
            errors.append("E_VECTOR_RECORD")
            continue
        data = legacy.expand_vector(record, known)
        known[name] = data
        actual = validate_bytes(data, schema)
        if positive:
            matched = expectation == "accept" and not actual
        else:
            match = re.fullmatch(r"reject:(E_[A-Z0-9_]+)", expectation)
            matched = match is not None and match.group(1) in actual
        if matched:
            coverage.add(schema)
        else:
            errors.append("E_VECTOR_RESULT")
    if coverage != set(SCHEMAS):
        errors.append("E_VECTOR_COVERAGE")
    return errors


def validate(root: Path) -> list[str]:
    """Require registry, CDDL and concrete positive/negative coverage of both IDs."""
    schema_root = Path(root) / "docs/schemas/secure-v1"
    errors: list[str] = []
    known: dict[str, bytes] = {}
    artifacts = (
        ("registry.v1.json", lambda text: [] if _registry(text) else ["E_REGISTRY"]),
        ("secure-text-v1.cddl", lambda text: [] if _cddl(text) else ["E_CDDL"]),
        ("vectors/device-bound-positive-v1.txt", lambda text: _vectors(text, True, known)),
        ("vectors/device-bound-negative-v1.txt", lambda text: _vectors(text, False, known)),
    )
    for relative, check in artifacts:
        try:
            errors.extend(check(_read_text(schema_root / relative)))
        except FileNotFoundError:
            errors.append("E_ARTIFACT_MISSING")
        except (OSError, UnicodeError):
            errors.append("E_ARTIFACT_READ")
        except (ValueError, RecursionError):
            errors.append("E_ARTIFACT_INVALID")
    return list(dict.fromkeys(errors))


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError("E_ARGUMENT")


def main(argv: list[str] | None = None) -> int:
    parser = _ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    try:
        arguments = parser.parse_args(argv)
    except ValueError:
        print("device-bound-identity-wire: E_ARGUMENT", file=sys.stderr)
        return 2
    errors = validate(arguments.root)
    if errors:
        for error in errors:
            print(f"device-bound-identity-wire: {error}", file=sys.stderr)
        return 1
    print("Device-bound identity wire structure passed; signatures, hashes and authorization are not verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
