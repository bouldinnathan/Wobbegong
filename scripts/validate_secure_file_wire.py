#!/usr/bin/env python3
"""Independent bounded structural oracle for secure physical-file schemas.

This module checks canonical CBOR shape and registered public bounds only.  It
does not authenticate a manifest, derive a key, decrypt a package, or authorize
an imported envelope.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path


MAX_FILE_BYTES = 16_777_216
MAX_PAYLOAD_BYTES = 16_777_125
MAX_ENVELOPES = 256
ENVELOPE_CLASSES = (1_024, 4_096, 16_384, 65_536)
SCHEMAS = {
    14: ("physical-file-bundle-v1", MAX_FILE_BYTES),
    30: ("encrypted-file-package-v1", MAX_FILE_BYTES),
    31: ("file-package-payload-v1", MAX_PAYLOAD_BYTES),
}
SCHEMA_BY_NAME = {name: number for number, (name, _) in SCHEMAS.items()}

EXPECTED_CDDL = {
    "schema-physical-file-bundle": "schema-physical-file-bundle = 14",
    "schema-encrypted-file-package": "schema-encrypted-file-package = 30",
    "schema-file-package-payload": "schema-file-package-payload = 31",
    "profile-path-hpke-base-x25519-hkdf-sha256-aes128gcm": (
        "profile-path-hpke-base-x25519-hkdf-sha256-aes128gcm = 1"
    ),
    "profile-file-hpke-base-x25519-hkdf-sha256-aes128gcm": (
        "profile-file-hpke-base-x25519-hkdf-sha256-aes128gcm = 8"
    ),
    "b16": "b16 = bstr .size 16",
    "b32": "b32 = bstr .size 32",
    "nonzero-b16": "nonzero-b16 = bstr .size 16",
    "nonzero-b32": "nonzero-b32 = bstr .size 32",
    "expiry-bucket": "expiry-bucket = 1..18446744073709551615",
    "carrier-envelope-v1": (
        "carrier-envelope-v1 = { 0: schema-carrier-envelope, "
        "1: profile-path-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: 0, "
        "3: expiry-bucket, 4: b32, 5: bstr .size (1..65536), 6: bstr }"
    ),
    "carrier-envelope-bytes": (
        "carrier-envelope-bytes = bstr .size 1024 / bstr .size 4096 / "
        "bstr .size 16384 / bstr .size 65536"
    ),
    "physical-file-bundle-v1": (
        "physical-file-bundle-v1 = { 0: schema-physical-file-bundle, "
        "1: profile-path-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: b16, "
        "3: expiry-bucket, 4: [1*256 carrier-envelope-bytes], 5: b32, 6: b32 }"
    ),
    "encrypted-file-package-v1": (
        "encrypted-file-package-v1 = { 0: schema-encrypted-file-package, "
        "1: profile-file-hpke-base-x25519-hkdf-sha256-aes128gcm, "
        "2: nonzero-b16, 3: expiry-bucket, 4: nonzero-b32, "
        "5: bstr .size (17..16777141) }"
    ),
    "file-package-payload-v1": (
        "file-package-payload-v1 = { 0: schema-file-package-payload, "
        "1: profile-file-hpke-base-x25519-hkdf-sha256-aes128gcm, "
        "2: bstr .cbor physical-file-bundle-v1, 3: [1*256 nonzero-b32] }"
    ),
}


class DecodeError(ValueError):
    """A closed structural failure category."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class PhysicalFileBundle:
    schema: int
    profile: int
    bundle_handle: memoryview
    expiry: int
    envelopes: tuple[memoryview, ...]
    manifest_digest: memoryview
    manifest_authenticator: memoryview


@dataclass(frozen=True)
class EncryptedFilePackage:
    schema: int
    profile: int
    package_handle: memoryview
    expiry: int
    encapsulated_key: memoryview
    ciphertext: memoryview


@dataclass(frozen=True)
class FilePackagePayload:
    schema: int
    profile: int
    bundle: PhysicalFileBundle
    operation_ids: tuple[memoryview, ...]


class FlatReader:
    """Forward-only reader; declared lengths are checked before slicing."""

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self.data = memoryview(data).cast("B")
        self.position = 0

    def take(self, count: int) -> memoryview:
        if count < 0 or count > len(self.data) - self.position:
            raise DecodeError("E_TRUNCATED")
        result = self.data[self.position:self.position + count]
        self.position += count
        return result

    def head(self, major: int) -> int:
        first = self.take(1)[0]
        if first >> 5 != major:
            raise DecodeError("E_TYPE")
        additional = first & 31
        if additional < 24:
            return additional
        widths = {24: (1, 24), 25: (2, 256), 26: (4, 65_536),
                  27: (8, 4_294_967_296)}
        if additional not in widths:
            raise DecodeError("E_NONCANONICAL")
        width, minimum = widths[additional]
        value = int.from_bytes(self.take(width), "big")
        if value < minimum:
            raise DecodeError("E_NONCANONICAL")
        return value

    def uint(self) -> int:
        return self.head(0)

    def key(self, expected: int) -> None:
        if self.uint() != expected:
            raise DecodeError("E_KEY")

    def bstr(self, minimum: int, maximum: int, *, nonzero: bool = False) -> memoryview:
        length = self.head(2)
        if length < minimum or length > maximum:
            raise DecodeError("E_LENGTH")
        result = self.take(length)
        if nonzero and not any(result):
            raise DecodeError("E_ZERO")
        return result

    def finish(self) -> None:
        if self.position != len(self.data):
            raise DecodeError("E_TRAILING")


def _padding_layout(prefix_bytes: int) -> tuple[int, int] | None:
    for target in ENVELOPE_CLASSES:
        remaining = target - prefix_bytes
        if remaining < 0:
            continue
        for header in (1, 2, 3, 5, 9):
            padding = remaining - header
            if padding >= 0 and _head_length(padding) == header:
                return target, padding
    return None


def _head_length(value: int) -> int:
    if value < 24:
        return 1
    if value <= 0xFF:
        return 2
    if value <= 0xFFFF:
        return 3
    if value <= 0xFFFFFFFF:
        return 5
    return 9


def _carrier_envelope(data: memoryview) -> None:
    if len(data) not in ENVELOPE_CLASSES:
        raise DecodeError("E_ENVELOPE_LENGTH")
    reader = FlatReader(data)
    if reader.head(5) != 7:
        raise DecodeError("E_ENVELOPE_MAP")
    reader.key(0)
    if reader.uint() != 1:
        raise DecodeError("E_ENVELOPE_SCHEMA")
    reader.key(1)
    if reader.uint() != 1:
        raise DecodeError("E_ENVELOPE_PROFILE")
    reader.key(2)
    if reader.uint() != 0:
        raise DecodeError("E_ENVELOPE_LANE")
    reader.key(3)
    if reader.uint() == 0:
        raise DecodeError("E_EXPIRY")
    reader.key(4)
    reader.bstr(32, 32, nonzero=True)
    reader.key(5)
    reader.bstr(1, 65_536)
    reader.key(6)
    prefix = reader.position
    padding = reader.bstr(0, 65_536)
    if any(padding):
        raise DecodeError("E_ENVELOPE_PADDING")
    reader.finish()
    layout = _padding_layout(prefix)
    if layout is None or layout != (len(data), len(padding)):
        raise DecodeError("E_ENVELOPE_PADDING")


def _map(reader: FlatReader, count: int) -> None:
    if reader.head(5) != count:
        raise DecodeError("E_MAP")


def _schema14(reader: FlatReader, max_envelopes: int) -> PhysicalFileBundle:
    _map(reader, 7)
    reader.key(0)
    if reader.uint() != 14:
        raise DecodeError("E_SCHEMA")
    reader.key(1)
    if reader.uint() != 1:
        raise DecodeError("E_PROFILE")
    reader.key(2)
    handle = reader.bstr(16, 16)
    reader.key(3)
    expiry = reader.uint()
    if expiry == 0:
        raise DecodeError("E_EXPIRY")
    reader.key(4)
    count = reader.head(4)
    if count == 0 or count > max_envelopes:
        raise DecodeError("E_ENVELOPE_COUNT")
    envelopes: list[memoryview] = []
    for _ in range(count):
        envelope = reader.bstr(1_024, 65_536)
        _carrier_envelope(envelope)
        envelopes.append(envelope)
    reader.key(5)
    digest = reader.bstr(32, 32)
    reader.key(6)
    authenticator = reader.bstr(32, 32)
    return PhysicalFileBundle(14, 1, handle, expiry, tuple(envelopes), digest, authenticator)


def _schema30(reader: FlatReader) -> EncryptedFilePackage:
    _map(reader, 6)
    reader.key(0)
    if reader.uint() != 30:
        raise DecodeError("E_SCHEMA")
    reader.key(1)
    if reader.uint() != 8:
        raise DecodeError("E_PROFILE")
    reader.key(2)
    handle = reader.bstr(16, 16, nonzero=True)
    reader.key(3)
    expiry = reader.uint()
    if expiry == 0:
        raise DecodeError("E_EXPIRY")
    reader.key(4)
    encapsulated_key = reader.bstr(32, 32, nonzero=True)
    reader.key(5)
    ciphertext = reader.bstr(17, 16_777_141)
    return EncryptedFilePackage(30, 8, handle, expiry, encapsulated_key, ciphertext)


def _schema31(reader: FlatReader, max_envelopes: int) -> FilePackagePayload:
    _map(reader, 4)
    reader.key(0)
    if reader.uint() != 31:
        raise DecodeError("E_SCHEMA")
    reader.key(1)
    if reader.uint() != 8:
        raise DecodeError("E_PROFILE")
    reader.key(2)
    encoded_bundle = reader.bstr(1, MAX_FILE_BYTES)
    bundle_reader = FlatReader(encoded_bundle)
    bundle = _schema14(bundle_reader, max_envelopes)
    bundle_reader.finish()
    reader.key(3)
    count = reader.head(4)
    if count == 0 or count > max_envelopes:
        raise DecodeError("E_OPERATION_COUNT")
    operation_ids: list[memoryview] = []
    previous: bytes | None = None
    for _ in range(count):
        operation_id = reader.bstr(32, 32, nonzero=True)
        comparable = bytes(operation_id)
        if previous is not None and comparable <= previous:
            raise DecodeError("E_OPERATION_ORDER")
        previous = comparable
        operation_ids.append(operation_id)
    if count != len(bundle.envelopes):
        raise DecodeError("E_COUNT_MISMATCH")
    return FilePackagePayload(31, 8, bundle, tuple(operation_ids))


def decode(
    data: bytes | bytearray | memoryview,
    max_bytes: int | None = None,
    max_envelopes: int = MAX_ENVELOPES,
) -> PhysicalFileBundle | EncryptedFilePackage | FilePackagePayload:
    """Decode one complete file object without cryptographic verification."""
    if (max_bytes is not None and (type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FILE_BYTES)) or \
            type(max_envelopes) is not int or not 1 <= max_envelopes <= MAX_ENVELOPES:
        raise DecodeError("E_LIMIT")
    view = memoryview(data).cast("B")
    caller_limit = MAX_FILE_BYTES if max_bytes is None else max_bytes
    if len(view) > caller_limit:
        raise DecodeError("E_OBJECT_LIMIT")
    reader = FlatReader(view)
    # Peek only the fixed root-map head and first key/schema, then restart the
    # forward reader. No generic tree or attacker-sized container is allocated.
    if reader.head(5) not in (4, 6, 7):
        raise DecodeError("E_MAP")
    reader.key(0)
    schema = reader.uint()
    if schema not in SCHEMAS:
        raise DecodeError("E_SCHEMA_UNSUPPORTED")
    if max_bytes is not None and max_bytes > SCHEMAS[schema][1]:
        raise DecodeError("E_LIMIT")
    if len(view) > SCHEMAS[schema][1]:
        raise DecodeError("E_OBJECT_LIMIT")
    bounded_envelopes = max_envelopes
    reader = FlatReader(view)
    if schema == 14:
        result = _schema14(reader, bounded_envelopes)
    elif schema == 30:
        result = _schema30(reader)
    else:
        result = _schema31(reader, bounded_envelopes)
    reader.finish()
    return result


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


def _segments(source: str, known: dict[str, bytes]) -> bytes:
    output = bytearray()
    for token in re.split(r",(?=[A-Z]+\()", source):
        token = token.strip()
        match = re.fullmatch(r"HEX\(([0-9a-f]*)\)", token)
        if match:
            value = bytes.fromhex(match.group(1))
        else:
            match = re.fullmatch(r"REPEAT\(([0-9a-f]{2}),(\d+)\)", token)
            if match:
                count = int(match.group(2))
                if count > MAX_FILE_BYTES:
                    raise ValueError
                value = bytes.fromhex(match.group(1)) * count
            else:
                match = re.fullmatch(r"REF\(([A-Za-z0-9_.-]+)\)", token)
                if match is None or match.group(1) not in known:
                    raise ValueError
                value = known[match.group(1)]
        if len(value) > MAX_FILE_BYTES - len(output):
            raise ValueError
        output.extend(value)
    return bytes(output)


def _vectors(path: Path, known: dict[str, bytes], errors: list[str]) -> set[int]:
    seen: set[int] = set()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return seen
    record: dict[str, str] = {}

    def check() -> None:
        if not record:
            return
        schema = SCHEMA_BY_NAME.get(record.get("schema", ""))
        if schema is None:
            return
        vector = record.get("vector")
        segments = record.get("segments")
        expectation = record.get("expect", "")
        if not vector or not segments or expectation not in ("accept",) and not expectation.startswith("reject:"):
            errors.append("E_VECTOR_SHAPE")
            return
        try:
            data = _segments(segments, known)
        except ValueError:
            errors.append("E_VECTOR_ENCODING")
            return
        known[vector] = data
        seen.add(schema)
        try:
            decode(data)
            actual = "accept"
        except DecodeError as error:
            actual = "reject:" + error.code
        if actual != expectation:
            errors.append("E_VECTOR_EXPECTATION")

    for line in lines + [""]:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            if key == "vector" and record:
                check()
                record = {}
            record[key] = value
        elif record:
            check()
            record = {}
    return seen


def validate(root: Path) -> list[str]:
    """Validate fixed registry/CDDL entries and required dedicated vectors."""
    errors: list[str] = []
    schema_root = root / "docs/schemas/secure-v1"
    try:
        registry = json.loads((schema_root / "registry.v1.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        errors.append("E_REGISTRY")
    else:
        if not isinstance(registry, dict) or registry.get("package_version") != "1.8.0-foundation":
            errors.append("E_PACKAGE_VERSION")
        if isinstance(registry, dict):
            for flag in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
                if registry.get(flag) is not False:
                    errors.append("E_GATE")
            profiles = registry.get("wire_profiles")
            file_profiles = [p for p in profiles if isinstance(p, dict) and p.get("id") == 8] if isinstance(profiles, list) else []
            if file_profiles != [{"id": 8, "name": "file-hpke-base-x25519-hkdf-sha256-aes128gcm", "status": "foundation"}]:
                errors.append("E_FILE_PROFILE")
        raw = registry.get("schemas") if isinstance(registry, dict) else None
        entries: dict[int, dict[str, object]] = {}
        if not isinstance(raw, list):
            errors.append("E_REGISTRY")
        else:
            for item in raw:
                if not isinstance(item, dict) or type(item.get("id")) is not int:
                    errors.append("E_REGISTRY")
                    continue
                number = item["id"]
                if number in entries:
                    errors.append("E_REGISTRY_DUPLICATE")
                entries[number] = item
            for number, (name, maximum) in SCHEMAS.items():
                entry = entries.get(number)
                depth, items = {14: (2, 271), 30: (1, 13), 31: (2, 265)}[number]
                if not isinstance(entry, dict) or entry.get("name") != name or \
                        entry.get("cddl_rule") != name or entry.get("max_bytes") != maximum or \
                        entry.get("max_depth") != depth or entry.get("max_decoded_items") != items:
                    errors.append(f"E_REGISTRY_SCHEMA_{number}")
    try:
        definitions = _definitions((schema_root / "secure-text-v1.cddl").read_text(encoding="utf-8"))
    except OSError:
        errors.append("E_CDDL")
    else:
        for name, expected in EXPECTED_CDDL.items():
            if definitions.get(name) != expected:
                errors.append("E_CDDL_" + name)
    known: dict[str, bytes] = {}
    vector_root = schema_root / "vectors"
    positive = vector_root / "file-positive-v1.txt"
    negative = vector_root / "file-negative-v1.txt"
    positive_seen = _vectors(positive, known, errors)
    negative_seen = _vectors(negative, known, errors)
    if positive_seen != set(SCHEMAS) or negative_seen != set(SCHEMAS):
        errors.append("E_VECTOR_MISSING")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    errors = validate(parser.parse_args(argv).root.resolve())
    if errors:
        for error in errors:
            print("secure-file-wire error: " + error, file=sys.stderr)
        return 1
    print("Secure file wire structural contract passed (cryptography is not verified).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
