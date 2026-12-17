#!/usr/bin/env python3
"""Independent, dependency-free structural oracle for secure identity wire.

This module intentionally implements only CBOR structure and lifecycle
invariants.  It does not verify Ed25519 signatures or cryptographic hashes.
The decoder is kept separate from the Rust implementation so that the vectors
can provide useful independent-codec evidence.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


MAX_DEPTH = 5
MAX_ITEMS = 16384
MAX_BUFFER = 131072
MAX_VECTOR_BYTES = 131072
WITHDRAWN_SCHEMA_IDS = {4, 5}
WITHDRAWN_MARKER = "withdrawn-preproduction"
WITHDRAWN_SCHEMAS = {
    4: ("device-credential-v1", "device-credential-v1", 1024),
    5: ("device-transition-v1", "device-transition-v1", 1024),
}
SCHEMAS = {
    15: ("device-role-credential-v1", 282),
    16: ("identity-genesis-v1", 427),
    17: ("device-transition-v2", 484),
    18: ("identity-history-v1", 131072),
}
SCHEMA_BY_NAME = {name: number for number, (name, _) in SCHEMAS.items()}
SCHEMA_DECLARATIONS = {
    15: "schema-device-role-credential",
    16: "schema-identity-genesis",
    17: "schema-device-transition-v2",
    18: "schema-identity-history",
}
LEGACY_SCHEMA_BY_NAME = {
    name: number for number, (name, _, _) in WITHDRAWN_SCHEMAS.items()
}
KNOWN_SCHEMA_NAMES = {
    "carrier-envelope-v1",
    "identity-root-v1",
    "recovery-authority-v1",
    "contact-invite-v1",
    "olm-prekey-bundle-v1",
    "mls-key-package-binding-v1",
    "encrypted-route-bundle-v1",
    "dm-text-event-v1",
    "device-ack-event-v1",
    "delete-owned-event-v1",
    "path-fragment-v1",
    "physical-file-bundle-v1",
    "encrypted-file-package-v1",
    "file-package-payload-v1",
    "recovery-offer-v1",
    "recovery-selection-v1",
    "recovery-transfer-chunk-v1",
    "recovery-payload-v1",
    "path-hpke-frame-v1",
    "olm-message-frame-v1",
    "device-transition-v3",
    "identity-history-v2",
    "recovery-payload-v2",
    "recovery-transfer-chunk-v2",
    *SCHEMA_BY_NAME,
    *LEGACY_SCHEMA_BY_NAME,
}
WITHDRAWN_CDDL_RULES = {
    4: """device-credential-v1 = {
  0: schema-device-credential,
  1: profile-ed25519-v1,
  2: b32, ; identity-root identifier
  3: b32, ; random device identifier
  4: b32, ; device authorization Ed25519 public key
  5: b32, ; Olm identity-key commitment
  6: b32, ; MLS key-package-binding commitment
  7: b32, ; X25519 route-prekey public key
  8: nonzero-generation,
  9: expiry-bucket,
  10: 0..1, ; recovery-capable bit
  11: b64 ; recovery-authority signature
}""",
    5: """device-transition-v1 = {
  0: schema-device-transition,
  1: profile-ed25519-v1,
  2: b32, ; identity-root identifier
  3: nonzero-generation, ; predecessor generation
  4: b32, ; predecessor canonical digest
  5: nonzero-generation, ; successor generation
  6: 0..3, ; enroll / revoke / recovery-grant / recovery-revoke
  7: b32, ; affected device identifier
  8: b32, ; credential or revocation statement digest
  9: b64  ; recovery-authority signature
}""",
}
ACTIVE_CDDL_RULES = {
    15: """device-role-credential-v1 = {
  0: schema-device-role-credential,
  1: profile-ed25519-v1,
  2: nonzero-b32, ; random nonzero device identifier
  3: b32, ; device authorization Ed25519 public key
  4: b32, ; Olm Curve25519 identity public key
  5: b32, ; Olm Ed25519 fingerprint public key
  6: b32, ; MLS Ed25519 leaf-signature public key
  7: b32, ; X25519 route-prekey public key
  8: b64  ; device-authorization proof of possession
}""",
    16: """identity-genesis-v1 = {
  0: schema-identity-genesis,
  1: profile-ed25519-v1,
  2: b32, ; Ed25519 identity-root public key
  3: b32, ; Ed25519 recovery-authority public key
  4: 1, ; fixed genesis generation
  5: device-role-credential-v1,
  6: b64  ; identity-root signature
}""",
    17: """device-transition-v2-enroll = {
  0: 1,
  1: device-role-credential-v1
}

device-transition-v2-revoke = {
  0: 2,
  1: nonzero-b32 ; affected device identifier
}

device-transition-v2-set-recovery = {
  0: 3,
  1: nonzero-b32, ; affected device identifier
  2: 0..1 ; recovery-capable bit
}

device-transition-v2-action = device-transition-v2-enroll /
                              device-transition-v2-revoke /
                              device-transition-v2-set-recovery

device-transition-v2 = {
  0: schema-device-transition-v2,
  1: profile-ed25519-v1,
  2: b32, ; identity-root public key
  3: nonzero-generation, ; predecessor generation
  4: nonzero-b32, ; predecessor manifest hash
  5: nonzero-generation, ; successor generation; exactly predecessor + 1
  6: nonzero-b32, ; authorizing recovery-capable device identifier
  7: device-transition-v2-action,
  8: b64  ; recovery-authority signature
}""",
    18: """identity-history-v1 = {
  0: schema-identity-history,
  1: profile-ed25519-v1,
  2: identity-genesis-v1,
  3: [*255 device-transition-v2], ; exact generation order
  4: nonzero-generation, ; derived current generation
  5: nonzero-b32 ; derived current manifest hash
}""",
}
SHARED_CDDL_RULES = """profile-path-hpke-base-x25519-hkdf-sha256-aes128gcm = 1
profile-olm-vodozemac-0_10 = 2
profile-openmls-0_9-suite-1 = 3
profile-ed25519-v1 = 4
endpoint-profile = profile-olm-vodozemac-0_10 /
                   profile-openmls-0_9-suite-1
b16 = bstr .size 16
b32 = bstr .size 32
b64 = bstr .size 64
nonzero-b32 = bstr .size 32
nonzero-generation = 1..18446744073709551615
expiry-bucket = 1..18446744073709551615"""


class DecodeError(Exception):
    """A bounded, categorized canonical-CBOR failure."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}{(': ' + detail) if detail else ''}")


@dataclass(frozen=True)
class Node:
    kind: str
    value: Any
    start: int = 0
    end: int = 0


class _Decoder:
    def __init__(self, data: bytes, *, max_items: int = MAX_ITEMS, max_bytes: int = MAX_BUFFER) -> None:
        self.max_bytes = min(max_bytes, MAX_BUFFER)
        if self.max_bytes < 0 or len(data) > self.max_bytes:
            raise DecodeError("E_BUFFER_LIMIT")
        self.data = data
        self.pos = 0
        self.max_items = min(max_items, MAX_ITEMS)
        self.items = 0

    def _read(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise DecodeError("E_TRUNCATED")
        result = self.data[self.pos : self.pos + count]
        self.pos += count
        return result

    def _head(self) -> tuple[int, int, int]:
        initial = self._read(1)[0]
        return initial >> 5, initial & 0x1F, initial

    def _argument(self, additional: int) -> int:
        if additional < 24:
            return additional
        width = {24: 1, 25: 2, 26: 4, 27: 8}.get(additional)
        if width is None:
            if additional == 31:
                raise DecodeError("E_NONCANONICAL", "indefinite length")
            raise DecodeError("E_UNEXPECTED_TYPE", "reserved additional information")
        raw = self._read(width)
        value = int.from_bytes(raw, "big")
        minimum = {1: 24, 2: 256, 4: 65536, 8: 4294967296}[width]
        if value < minimum:
            raise DecodeError("E_NONCANONICAL", "non-minimal integer or length")
        return value

    def item(self, depth: int = 1) -> Node:
        self.items += 1
        if self.items > self.max_items:
            raise DecodeError("E_ITEM_LIMIT")
        start = self.pos
        major, additional, _ = self._head()
        if major == 0:
            value = self._argument(additional)
            return Node("uint", value, start, self.pos)
        if major == 1:
            raise DecodeError("E_UNEXPECTED_TYPE", "negative integer")
        if major in (2, 3):
            length = self._argument(additional)
            if length > self.max_bytes:
                raise DecodeError("E_BUFFER_LIMIT")
            raw = self._read(length)
            if major == 3:
                try:
                    value = raw.decode("utf-8", "strict")
                except UnicodeDecodeError as error:
                    raise DecodeError("E_UNEXPECTED_TYPE", "invalid UTF-8") from error
                return Node("text", value, start, self.pos)
            return Node("bytes", raw, start, self.pos)
        if major in (4, 5):
            if depth > MAX_DEPTH:
                raise DecodeError("E_DEPTH_LIMIT")
            count = self._argument(additional)
            if count > self.max_items:
                raise DecodeError("E_ITEM_LIMIT")
            if major == 4:
                values = tuple(self.item(depth + 1) for _ in range(count))
                return Node("array", values, start, self.pos)
            entries: list[tuple[int, Node]] = []
            previous: int | None = None
            for _ in range(count):
                key = self.item(depth + 1)
                if key.kind != "uint":
                    raise DecodeError("E_UNEXPECTED_TYPE", "map key is not unsigned integer")
                if previous is not None and key.value <= previous:
                    raise DecodeError("E_UNEXPECTED_KEY", "duplicate or reordered key")
                previous = key.value
                entries.append((key.value, self.item(depth + 1)))
            return Node("map", dict(entries), start, self.pos)
        # major 6 is tags; major 7 includes simple values, bool, null, and floats.
        raise DecodeError("E_UNEXPECTED_TYPE", "tag, float, or simple value")

    def decode(self) -> Node:
        result = self.item()
        if self.pos != len(self.data):
            raise DecodeError("E_TRAILING_BYTES")
        return result


def decode_canonical(data: bytes, *, max_items: int = MAX_ITEMS, max_bytes: int = MAX_BUFFER) -> Node:
    """Decode exactly one canonical CBOR item under the hard bounds."""

    return _Decoder(data, max_items=max_items, max_bytes=max_bytes).decode()


def _map(node: Node, keys: list[int], label: str, errors: list[str]) -> bool:
    if node.kind != "map":
        errors.append(f"{label}: E_INVALID_MAP")
        return False
    actual = sorted(node.value)
    if actual != keys:
        errors.append(f"{label}: E_UNEXPECTED_KEY (expected {keys}, got {actual})")
        return False
    return True


def _uint(node: Node, expected: int | None, label: str, errors: list[str]) -> int | None:
    if node.kind != "uint":
        errors.append(f"{label}: E_UNEXPECTED_TYPE")
        return None
    if expected is not None and node.value != expected:
        errors.append(f"{label}: E_VALUE (expected {expected})")
    return node.value


def _bytes(node: Node, size: int, label: str, errors: list[str], *, nonzero: bool = False) -> bytes | None:
    if node.kind != "bytes" or len(node.value) != size:
        errors.append(f"{label}: E_BYTES_LENGTH")
        return None
    if nonzero and not any(node.value):
        errors.append(f"{label}: E_ZERO")
    return node.value


def _schema(node: Node, expected: int, errors: list[str], label: str) -> bool:
    keys = list(range(0, {15: 8, 16: 6, 17: 8, 18: 5}[expected] + 1))
    return _map(node, keys, label, errors) and _uint(node.value[0], expected, f"{label}.schema", errors) is not None


def _validate_15(node: Node, errors: list[str], label: str = "schema15") -> bool:
    ok = _schema(node, 15, errors, label)
    if not ok:
        return False
    _uint(node.value[1], 4, f"{label}.profile", errors)
    _bytes(node.value[2], 32, f"{label}.device_id", errors, nonzero=True)
    roles = [_bytes(node.value[index], 32, f"{label}.role_{index - 2}", errors, nonzero=True) for index in range(3, 8)]
    if None not in roles and len(set(roles)) != 5:
        errors.append(f"{label}.roles: E_ROLE_REUSE")
    _bytes(node.value[8], 64, f"{label}.proof_of_possession", errors, nonzero=True)
    if node.end - node.start > SCHEMAS[15][1]:
        errors.append(f"{label}: E_SCHEMA_LIMIT")
    return not errors


def _validate_16(node: Node, errors: list[str], label: str = "schema16") -> bool:
    ok = _schema(node, 16, errors, label)
    if not ok:
        return False
    root = _bytes(node.value[2], 32, f"{label}.identity_root", errors, nonzero=True)
    recovery = _bytes(node.value[3], 32, f"{label}.recovery_authority", errors, nonzero=True)
    _uint(node.value[4], 1, f"{label}.generation", errors)
    credential = node.value[5]
    _validate_15(credential, errors, f"{label}.device_credential")
    if root is not None and recovery is not None and root == recovery:
        errors.append(f"{label}.identity_root: E_ROLE_REUSE")
    if credential.kind == "map":
        role_keys = [credential.value.get(index) for index in range(3, 8)]
        for authority_name, authority in (
            ("identity_root", root),
            ("recovery_authority", recovery),
        ):
            if authority is not None and any(
                item is not None
                and item.kind == "bytes"
                and item.value == authority
                for item in role_keys
            ):
                errors.append(f"{label}.{authority_name}: E_ROLE_REUSE")
    _bytes(node.value[6], 64, f"{label}.root_signature", errors, nonzero=True)
    if node.end - node.start > SCHEMAS[16][1]:
        errors.append(f"{label}: E_SCHEMA_LIMIT")
    return root is not None and not errors


def _validate_action(node: Node, errors: list[str], label: str) -> None:
    if node.kind != "map":
        errors.append(f"{label}: E_INVALID_MAP")
        return
    action = node.value.get(0)
    if action is None or action.kind != "uint":
        errors.append(f"{label}.kind: E_UNEXPECTED_TYPE")
        return
    if action.value == 1:
        if not _map(node, [0, 1], label, errors):
            return
        _validate_15(node.value[1], errors, f"{label}.enroll")
    elif action.value == 2:
        if not _map(node, [0, 1], label, errors):
            return
        _bytes(node.value[1], 32, f"{label}.revoke_device", errors, nonzero=True)
    elif action.value == 3:
        if not _map(node, [0, 1, 2], label, errors):
            return
        _bytes(node.value[1], 32, f"{label}.recovery_device", errors, nonzero=True)
        value = node.value[2]
        if value.kind != "uint" or value.value not in (0, 1):
            errors.append(f"{label}.recovery_capable: E_VALUE")
    else:
        errors.append(f"{label}.kind: E_VALUE")


def _transition_values(node: Node, errors: list[str], label: str = "schema17") -> tuple[bytes | None, int | None, int | None]:
    if not _schema(node, 17, errors, label):
        return None, None, None
    root = _bytes(node.value[2], 32, f"{label}.identity_root", errors, nonzero=True)
    predecessor = _uint(node.value[3], None, f"{label}.predecessor_generation", errors)
    if predecessor == 0:
        errors.append(f"{label}.predecessor_generation: E_ZERO")
    _bytes(node.value[4], 32, f"{label}.predecessor_hash", errors, nonzero=True)
    successor = _uint(node.value[5], None, f"{label}.successor_generation", errors)
    if predecessor is not None and successor != predecessor + 1:
        errors.append(f"{label}.generations: E_GENERATION_GAP")
    _bytes(node.value[6], 32, f"{label}.authorizer", errors, nonzero=True)
    _validate_action(node.value[7], errors, f"{label}.action")
    _bytes(node.value[8], 64, f"{label}.signature", errors, nonzero=True)
    if node.end - node.start > SCHEMAS[17][1]:
        errors.append(f"{label}: E_SCHEMA_LIMIT")
    return root, predecessor, successor


def _validate_17(node: Node, errors: list[str], label: str = "schema17") -> bool:
    _transition_values(node, errors, label)
    return not errors


def _validate_18(node: Node, errors: list[str], label: str = "schema18") -> bool:
    if not _schema(node, 18, errors, label):
        return False
    genesis = node.value[2]
    _validate_16(genesis, errors, f"{label}.genesis")
    genesis_root = genesis.value.get(2, Node("bad", None)).value if genesis.kind == "map" else None
    transitions = node.value[3]
    if transitions.kind != "array" or len(transitions.value) > 255:
        errors.append(f"{label}.transitions: E_ITEM_LIMIT")
        transition_items: tuple[Node, ...] = ()
    else:
        transition_items = transitions.value
    expected_generation = 1
    for index, transition in enumerate(transition_items):
        root, predecessor, successor = _transition_values(transition, errors, f"{label}.transition[{index}]")
        if root is not None and genesis_root is not None and root != genesis_root:
            errors.append(f"{label}.transition[{index}].identity_root: E_CHAIN_ROOT")
        if predecessor is not None and predecessor != expected_generation:
            errors.append(f"{label}.transition[{index}].predecessor_generation: E_GENERATION_GAP")
        if successor is not None:
            expected_generation = successor
    current = _uint(node.value[4], None, f"{label}.current_generation", errors)
    if current != expected_generation:
        errors.append(f"{label}.current_generation: E_GENERATION_GAP")
    _bytes(node.value[5], 32, f"{label}.current_manifest_hash", errors, nonzero=True)
    if node.end - node.start > SCHEMAS[18][1]:
        errors.append(f"{label}: E_SCHEMA_LIMIT")
    return not errors


def validate_bytes(
    data: bytes,
    expected_schema: int | None = None,
    *,
    max_items: int = MAX_ITEMS,
    max_bytes: int = MAX_BUFFER,
) -> list[str]:
    """Return structural errors for one complete identity object."""

    errors: list[str] = []
    try:
        root = decode_canonical(data, max_items=max_items, max_bytes=max_bytes)
    except DecodeError as error:
        return [error.code + (f": {error.detail}" if error.detail else "")]
    if root.kind != "map":
        return ["E_INVALID_MAP"]
    schema_node = root.value.get(0)
    schema_id = schema_node.value if schema_node and schema_node.kind == "uint" else None
    if schema_id in WITHDRAWN_SCHEMA_IDS:
        return [f"E_SCHEMA_WITHDRAWN:{schema_id}"]
    if expected_schema is not None and schema_id != expected_schema:
        errors.append(f"E_SCHEMA_MISMATCH: expected {expected_schema}, got {schema_id}")
        return errors
    if schema_id == 15:
        _validate_15(root, errors)
    elif schema_id == 16:
        _validate_16(root, errors)
    elif schema_id == 17:
        _validate_17(root, errors)
    elif schema_id == 18:
        _validate_18(root, errors)
    else:
        errors.append(f"E_SCHEMA_UNSUPPORTED:{schema_id}")
    return errors


def _load_json(path: Path, errors: list[str]) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        errors.append(f"{path}: invalid JSON: {error}")
        return None
    if not isinstance(value, dict):
        errors.append(f"{path}: root must be an object")
        return None
    return value


def _parse_vectors(path: Path, errors: list[str]) -> list[dict[str, str]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        errors.append(f"{path}: cannot read: {error}")
        return []
    records: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for line_number, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            if current is not None:
                records.append(current)
                current = None
            continue
        if "=" not in line:
            errors.append(f"{path}:{line_number}: expected key=value")
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key == "vector":
            if current is not None:
                records.append(current)
            current = {key: value}
        elif current is not None:
            if key in current:
                errors.append(f"{path}:{line_number}: duplicate vector field {key}")
            current[key] = value
    if current is not None:
        records.append(current)
    return records


def _segments(value: str) -> list[str]:
    result: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(value):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            result.append(value[start:index].strip())
            start = index + 1
    result.append(value[start:].strip())
    return [item for item in result if item]


def expand_vector(record: dict[str, str], known: dict[str, bytes]) -> bytes:
    """Expand HEX/REPEAT/REF notation with bounded, earlier-only references."""

    raw_segments = record.get("segments")
    if raw_segments is None:
        raise ValueError("missing segments")
    output = bytearray()
    for segment in _segments(raw_segments):
        match = re.fullmatch(r"HEX\(([0-9a-f]*)\)", segment)
        if match:
            value = bytes.fromhex(match.group(1))
        else:
            match = re.fullmatch(r"REPEAT\(([0-9a-f]{2}),(0|[1-9][0-9]*)\)", segment)
            if match:
                count = int(match.group(2), 10)
                if count > MAX_VECTOR_BYTES:
                    raise ValueError("repeat exceeds vector bound")
                value = bytes.fromhex(match.group(1)) * count
            else:
                match = re.fullmatch(r"REF\(([A-Za-z0-9_.-]+)\)", segment)
                if not match or match.group(1) not in known:
                    raise ValueError("unknown or malformed vector reference")
                value = known[match.group(1)]
        if len(output) + len(value) > MAX_VECTOR_BYTES:
            raise ValueError("expanded vector exceeds bound")
        output.extend(value)
    return bytes(output)


def _validate_registry(path: Path, errors: list[str]) -> None:
    registry = _load_json(path, errors)
    if registry is None:
        return
    schemas = registry.get("schemas")
    if not isinstance(schemas, list):
        errors.append(f"{path}: schemas must be a list")
        return
    by_id: dict[int, dict[str, Any]] = {}
    for entry in schemas:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), int) or isinstance(entry.get("id"), bool):
            errors.append(f"{path}: every schema entry needs an integer id")
            continue
        schema_id = entry["id"]
        if schema_id in by_id:
            errors.append(f"{path}: duplicate schema id {schema_id}")
        by_id[schema_id] = entry
    for schema_id, (name, maximum) in SCHEMAS.items():
        entry = by_id.get(schema_id)
        if entry is None:
            errors.append(f"{path}: missing schema id {schema_id}")
            continue
        for field, expected in (("name", name), ("cddl_rule", name), ("max_bytes", maximum)):
            if entry.get(field) != expected:
                errors.append(f"{path}: schema {schema_id} {field} must be {expected!r}")
        if schema_id == 18:
            for field, expected in (("max_depth", 5), ("max_decoded_items", 16384)):
                if entry.get(field) != expected:
                    errors.append(f"{path}: schema 18 {field} must be {expected!r}")
        if schema_id in SCHEMAS and entry.get("lifecycle") != "foundation":
            errors.append(f"{path}: schema {schema_id} lifecycle must be 'foundation'")
    for schema_id, expected_values in WITHDRAWN_SCHEMAS.items():
        entry = by_id.get(schema_id)
        if entry is None:
            errors.append(f"{path}: missing withdrawn schema id {schema_id}")
            continue
        for field, expected in zip(
            ("name", "cddl_rule", "max_bytes"), expected_values, strict=True
        ):
            if entry.get(field) != expected:
                errors.append(
                    f"{path}: withdrawn schema {schema_id} {field} must remain {expected!r}"
                )
        if entry.get("lifecycle") != WITHDRAWN_MARKER:
            errors.append(f"{path}: schema {schema_id} lacks immutable withdrawn marker")
    for field in (
        "production_enabled",
        "independent_codec_verified",
        "independent_security_review_complete",
    ):
        if registry.get(field) is not False:
            errors.append(f"{path}: {field} must remain false")


def _cddl_definitions(text: str) -> dict[str, list[str]]:
    """Return comment-free, whitespace-normalized top-level definitions."""

    definitions: dict[str, list[str]] = {}
    current_name: str | None = None
    current_lines: list[str] = []

    def finish() -> None:
        nonlocal current_name, current_lines
        if current_name is not None:
            normalized = " ".join(" ".join(current_lines).split())
            definitions.setdefault(current_name, []).append(normalized)
        current_name = None
        current_lines = []

    for raw_line in text.splitlines():
        active = raw_line.split(";", 1)[0].strip()
        if not active:
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*=", active)
        if match:
            finish()
            current_name = match.group(1)
        if current_name is not None:
            current_lines.append(active)
    finish()
    return definitions


def _require_cddl_definitions(
    actual: dict[str, list[str]],
    expected_source: str,
    path: Path,
    errors: list[str],
) -> None:
    expected = _cddl_definitions(expected_source)
    for name, expected_values in expected.items():
        expected_value = expected_values[0]
        actual_values = actual.get(name, [])
        if len(actual_values) != 1:
            errors.append(
                f"{path}: CDDL definition {name!r} must appear exactly once"
            )
        elif actual_values[0] != expected_value:
            errors.append(f"{path}: CDDL definition {name!r} changed")


def _validate_cddl(path: Path, errors: list[str]) -> None:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{path}: cannot read: {error}")
        return
    definitions = _cddl_definitions(text)
    _require_cddl_definitions(definitions, SHARED_CDDL_RULES, path, errors)
    for schema_id, (name, _) in SCHEMAS.items():
        declaration = SCHEMA_DECLARATIONS[schema_id]
        _require_cddl_definitions(
            definitions,
            f"{declaration} = {schema_id}",
            path,
            errors,
        )
        _require_cddl_definitions(
            definitions,
            ACTIVE_CDDL_RULES[schema_id],
            path,
            errors,
        )
    for schema_id, (old_name, _, _) in WITHDRAWN_SCHEMAS.items():
        declaration_name = f"schema-{old_name.removesuffix('-v1')}"
        declarations = re.findall(
            rf"(?m)^{re.escape(declaration_name)}\s*=\s*{schema_id}\b[^\n]*$",
            text,
        )
        if len(declarations) != 1:
            errors.append(f"{path}: missing withdrawn schema declaration {schema_id}/{old_name}")
        elif WITHDRAWN_MARKER not in declarations[0]:
            errors.append(f"{path}: schema {schema_id} declaration lacks withdrawal marker")
        _require_cddl_definitions(
            definitions,
            f"{declaration_name} = {schema_id}",
            path,
            errors,
        )
        _require_cddl_definitions(
            definitions,
            WITHDRAWN_CDDL_RULES[schema_id],
            path,
            errors,
        )


def _validate_vector_file(path: Path, errors: list[str], known: dict[str, bytes]) -> None:
    records = _parse_vectors(path, errors)
    seen: set[str] = set()
    for record in records:
        vector_id = record.get("vector")
        if not vector_id:
            continue
        expectation = record.get("expect", "")
        if not expectation:
            errors.append(f"{path}:{vector_id}: missing expect marker")
        if vector_id in seen:
            errors.append(f"{path}: duplicate vector {vector_id}")
        seen.add(vector_id)
        schema_name = record.get("schema")
        expected = SCHEMA_BY_NAME.get(schema_name or "")
        legacy_expected = LEGACY_SCHEMA_BY_NAME.get(schema_name or "")
        if path.name != "negative-v1.txt":
            if expectation.startswith("accept"):
                if expectation != "accept":
                    errors.append(
                        f"{path}:{vector_id}: accepted vector must use exact expect=accept"
                    )
                if schema_name not in KNOWN_SCHEMA_NAMES:
                    errors.append(
                        f"{path}:{vector_id}: accepted vector has unknown schema {schema_name!r}"
                    )
            elif not expectation.startswith("reject"):
                errors.append(f"{path}:{vector_id}: unknown expectation {expectation!r}")
        if "segments" in record:
            try:
                data = expand_vector(record, known)
            except ValueError as error:
                errors.append(f"{path}:{vector_id}: {error}")
                continue
            known[vector_id] = data
            if path.name != "negative-v1.txt" and expectation == "accept" and expected is not None:
                vector_errors = validate_bytes(data, expected)
                errors.extend(f"{path}:{vector_id}: {item}" for item in vector_errors)
        elif expectation.startswith("accept") and expected is not None:
            errors.append(f"{path}:{vector_id}: accepted vector lacks segments")
        if legacy_expected in WITHDRAWN_SCHEMA_IDS and expectation.startswith("accept"):
            errors.append(f"{path}:{vector_id}: withdrawn schema cannot have accepted vector")
        if path.name == "negative-v1.txt":
            if expectation.startswith("accept") or not expectation.startswith("reject"):
                errors.append(f"{path}:{vector_id}: negative vector must have reject expectation")
            if not any(key in record for key in ("mutation", "base", "decoder_limit")):
                errors.append(f"{path}:{vector_id}: negative vector lacks mutation or decoder limit")
            if "segments" in record and (expected is not None or legacy_expected is not None):
                expected_code = expectation.removeprefix("reject:")
                actual_codes = {
                    item.split(":", 1)[0] for item in validate_bytes(data)
                }
                if expected_code not in actual_codes:
                    errors.append(
                        f"{path}:{vector_id}: expected {expected_code}, got {sorted(actual_codes)!r}"
                    )
            base = record.get("base", "")
            reference = re.fullmatch(r"REF\(([A-Za-z0-9_.-]+)\)", base)
            if reference and reference.group(1) not in known:
                errors.append(f"{path}:{vector_id}: unknown negative base reference")


def validate(root: Path) -> list[str]:
    """Validate available registry, CDDL, and identity vector artifacts."""

    root = Path(root)
    errors: list[str] = []
    schema_root = root / "docs/schemas/secure-v1"
    registry = schema_root / "registry.v1.json"
    cddl = schema_root / "secure-text-v1.cddl"
    vectors_root = schema_root / "vectors"
    if registry.exists():
        _validate_registry(registry, errors)
    if cddl.exists():
        _validate_cddl(cddl, errors)
    known: dict[str, bytes] = {}
    accepted: set[int] = set()
    for filename in ("carrier-envelope-v1.txt", "positive-v1.txt"):
        path = vectors_root / filename
        if path.exists():
            before = len(errors)
            _validate_vector_file(path, errors, known)
            # Re-scan accepted records solely to enforce one vector per new ID.
            for record in _parse_vectors(path, []):
                schema_id = SCHEMA_BY_NAME.get(record.get("schema", ""))
                if schema_id is not None and record.get("expect") == "accept":
                    accepted.add(schema_id)
            _ = before
    negative = vectors_root / "negative-v1.txt"
    if negative.exists():
        _validate_vector_file(negative, errors, known)
    # Missing positive vectors are reported only when the positive artifact is
    # present: minimal callers can use validate_bytes without a documentation tree.
    positive = vectors_root / "positive-v1.txt"
    if positive.exists():
        for schema_id in SCHEMAS:
            if schema_id not in accepted:
                errors.append(f"{positive}: missing accepted vector for schema {schema_id}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    arguments = parser.parse_args(argv)
    errors = validate(arguments.root.resolve())
    if errors:
        for error in errors:
            print(f"secure-identity-wire error: {error}", file=sys.stderr)
        return 1
    print("Secure identity wire structural oracle passed (signatures and hashes are not verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
