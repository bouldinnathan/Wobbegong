from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts import validate_secure_file_wire as wire


def registry_fields(schemas: list[dict]) -> dict:
    return {
        "package_version": "1.8.0-foundation", "schemas": schemas,
        "production_enabled": False, "independent_codec_verified": False,
        "independent_security_review_complete": False,
        "wire_profiles": [{"id": 8, "name": "file-hpke-base-x25519-hkdf-sha256-aes128gcm", "status": "foundation"}],
    }


def head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xFF:
        return bytes([(major << 5) | 24, value])
    if value <= 0xFFFF:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    if value <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + value.to_bytes(8, "big")


def cbor(value: object) -> bytes:
    if type(value) is int:
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(
            cbor(key) + cbor(item) for key, item in sorted(value.items())
        )
    raise TypeError(type(value))


def envelope(ciphertext: bytes = b"abc", target: int = 1_024) -> bytes:
    prefix = b"".join((
        head(5, 7), cbor(0), cbor(1), cbor(1), cbor(1), cbor(2), cbor(0),
        cbor(3), cbor(42), cbor(4), cbor(b"r" * 32), cbor(5), cbor(ciphertext),
        cbor(6),
    ))
    for header_bytes in (1, 2, 3, 5, 9):
        padding = target - len(prefix) - header_bytes
        if padding >= 0 and len(head(2, padding)) == header_bytes:
            return prefix + head(2, padding) + bytes(padding)
    raise AssertionError("no padding layout")


def bundle(envelopes: list[bytes] | None = None) -> bytes:
    values = [envelope()] if envelopes is None else envelopes
    return cbor({
        0: 14,
        1: 1,
        2: bytes(16),
        3: 42,
        4: values,
        5: bytes(32),
        6: bytes(32),
    })


def encrypted(ciphertext: bytes = b"c" * 17) -> bytes:
    return cbor({0: 30, 1: 8, 2: b"h" * 16, 3: 42, 4: b"k" * 32, 5: ciphertext})


def payload(envelopes: list[bytes] | None = None, ids: list[bytes] | None = None) -> bytes:
    values = [envelope()] if envelopes is None else envelopes
    operations = [b"o" * 32] if ids is None else ids
    return cbor({0: 31, 1: 8, 2: bundle(values), 3: operations})


class SecureFileWireTests(unittest.TestCase):
    def assert_code(self, code: str, data: bytes, **kwargs: object) -> None:
        with self.assertRaises(wire.DecodeError) as raised:
            wire.decode(data, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def test_all_three_fixed_schemas_accept_and_borrow_fields(self) -> None:
        physical = wire.decode(bundle())
        self.assertIsInstance(physical, wire.PhysicalFileBundle)
        self.assertEqual(bytes(physical.bundle_handle), bytes(16))
        self.assertEqual(len(physical.envelopes), 1)
        package = wire.decode(encrypted())
        self.assertIsInstance(package, wire.EncryptedFilePackage)
        self.assertEqual(bytes(package.encapsulated_key), b"k" * 32)
        decoded_payload = wire.decode(payload())
        self.assertIsInstance(decoded_payload, wire.FilePackagePayload)
        self.assertEqual(len(decoded_payload.bundle.envelopes), 1)
        self.assertEqual(bytes(decoded_payload.operation_ids[0]), b"o" * 32)

    def test_every_registered_envelope_class_is_validated(self) -> None:
        values = [envelope(bytes([index + 1]) * ciphertext, target=size)
                  for index, (ciphertext, size) in enumerate(zip(
                      (3, 1_100, 4_100, 16_400), wire.ENVELOPE_CLASSES, strict=True))]
        decoded = wire.decode(bundle(values))
        self.assertEqual(tuple(map(len, decoded.envelopes)), wire.ENVELOPE_CLASSES)

    def test_schema14_enforces_expiry_count_and_complete_envelopes(self) -> None:
        self.assert_code("E_EXPIRY", cbor({0: 14, 1: 1, 2: bytes(16), 3: 0,
                                           4: [envelope()], 5: bytes(32), 6: bytes(32)}))
        self.assert_code("E_ENVELOPE_COUNT", bundle([]))
        self.assert_code("E_ENVELOPE_COUNT", bundle([envelope(), envelope()]), max_envelopes=1)
        over_count = b"\xa7\x00\x0e\x01\x01\x02\x50" + bytes(16) + b"\x03\x01\x04\x99\x01\x01"
        self.assert_code("E_ENVELOPE_COUNT", over_count)
        self.assert_code("E_ENVELOPE_LENGTH", bundle([b"x" * 1_025]))
        bad = bytearray(envelope())
        bad[-1] = 1
        self.assert_code("E_ENVELOPE_PADDING", bundle([bytes(bad)]))

    def test_schema30_enforces_nonzero_fields_and_ciphertext_bounds(self) -> None:
        self.assert_code("E_ZERO", cbor({0: 30, 1: 8, 2: bytes(16), 3: 42,
                                         4: b"k" * 32, 5: b"c" * 17}))
        self.assert_code("E_EXPIRY", cbor({0: 30, 1: 8, 2: b"h" * 16, 3: 0,
                                           4: b"k" * 32, 5: b"c" * 17}))
        self.assert_code("E_ZERO", cbor({0: 30, 1: 8, 2: b"h" * 16, 3: 42,
                                         4: bytes(32), 5: b"c" * 17}))
        for value in (b"c" * 16,):
            with self.subTest(length=len(value)):
                self.assert_code("E_LENGTH", encrypted(value))
        over_declared = b"\xa6\x00\x18\x1e\x01\x08\x02\x50" + b"h" * 16 \
            + b"\x03\x01\x04\x58\x20" + b"k" * 32 + b"\x05\x5a\x00\xff\xff\xb6"
        self.assert_code("E_LENGTH", over_declared)

    def test_schema31_binds_count_nonzero_and_strict_operation_order(self) -> None:
        two = [envelope(), envelope(b"def")]
        accepted = wire.decode(payload(two, [b"a" * 32, b"b" * 32]))
        self.assertEqual(len(accepted.operation_ids), 2)
        self.assert_code("E_COUNT_MISMATCH", payload(two, [b"a" * 32]))
        self.assert_code("E_OPERATION_COUNT", payload(two, []))
        self.assert_code("E_ZERO", payload([envelope()], [bytes(32)]))
        self.assert_code("E_OPERATION_ORDER", payload(two, [b"b" * 32, b"a" * 32]))
        self.assert_code("E_OPERATION_ORDER", payload(two, [b"a" * 32, b"a" * 32]))

    def test_schema_profile_key_type_and_canonical_fail_closed(self) -> None:
        self.assert_code("E_SCHEMA_UNSUPPORTED", cbor({
            0: 99, 1: 8, 2: b"h" * 16, 3: 42, 4: b"k" * 32, 5: b"c" * 17,
        }))
        self.assert_code("E_PROFILE", cbor({0: 30, 1: 7, 2: b"h" * 16, 3: 42,
                                            4: b"k" * 32, 5: b"c" * 17}))
        reordered = bytearray(bundle())
        reordered[3] = 0
        self.assert_code("E_KEY", bytes(reordered))
        self.assert_code("E_NONCANONICAL", b"\xb8\x07" + bundle()[1:])
        self.assert_code("E_NONCANONICAL", b"\xbf" + bundle()[1:])
        self.assert_code("E_TYPE", b"\xc0" + bundle())
        self.assert_code("E_TRAILING", bundle() + b"\x00")
        wrong_type = cbor({0: 30, 1: 8, 2: [1], 3: 42, 4: b"k" * 32, 5: b"c" * 17})
        self.assert_code("E_TYPE", wrong_type)

    def test_caller_limits_only_narrow_hard_bounds(self) -> None:
        value = bundle()
        self.assert_code("E_OBJECT_LIMIT", value, max_bytes=len(value) - 1)
        self.assert_code("E_LIMIT", value, max_bytes=wire.MAX_FILE_BYTES + 1)
        for kwargs in ({"max_bytes": True}, {"max_bytes": -1},
                       {"max_bytes": 0}, {"max_envelopes": 0},
                       {"max_envelopes": 257}, {"max_envelopes": True}, {"max_envelopes": -1}):
            with self.subTest(kwargs=kwargs):
                self.assert_code("E_LIMIT", value, **kwargs)

    def test_registry_and_cddl_fixed_contracts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema_root = root / "docs/schemas/secure-v1"
            schema_root.mkdir(parents=True)
            schemas = []
            for number, (name, maximum) in wire.SCHEMAS.items():
                depth, items = {14: (2, 271), 30: (1, 13), 31: (2, 265)}[number]
                schemas.append({"id": number, "name": name, "cddl_rule": name,
                                "max_bytes": maximum, "max_depth": depth,
                                "max_decoded_items": items})
            (schema_root / "registry.v1.json").write_text(json.dumps(registry_fields(schemas)), encoding="utf-8")
            (schema_root / "secure-text-v1.cddl").write_text(
                "\n".join(wire.EXPECTED_CDDL.values()), encoding="utf-8")
            self.assertEqual(wire.validate(root), ["E_VECTOR_MISSING"])
            registry = json.loads((schema_root / "registry.v1.json").read_text())
            registry["package_version"] = "1.6.0-foundation"
            (schema_root / "registry.v1.json").write_text(json.dumps(registry))
            self.assertIn("E_PACKAGE_VERSION", wire.validate(root))
            registry["production_enabled"] = True
            registry["wire_profiles"][0]["name"] = "changed"
            (schema_root / "registry.v1.json").write_text(json.dumps(registry))
            self.assertIn("E_GATE", wire.validate(root))
            self.assertIn("E_FILE_PROFILE", wire.validate(root))

    def test_required_dedicated_vectors_are_decoded_with_exact_results(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema_root = root / "docs/schemas/secure-v1"
            vectors = schema_root / "vectors"
            vectors.mkdir(parents=True)
            schemas = []
            for number, (name, maximum) in wire.SCHEMAS.items():
                depth, items = {14: (2, 271), 30: (1, 13), 31: (2, 265)}[number]
                schemas.append({"id": number, "name": name, "cddl_rule": name,
                                "max_bytes": maximum, "max_depth": depth,
                                "max_decoded_items": items})
            (schema_root / "registry.v1.json").write_text(json.dumps(registry_fields(schemas)))
            (schema_root / "secure-text-v1.cddl").write_text(
                "\n".join(wire.EXPECTED_CDDL.values()))
            positives = ((14, bundle()), (30, encrypted()), (31, payload()))
            positive_lines = []
            negative_lines = []
            for number, encoded in positives:
                name = wire.SCHEMAS[number][0]
                positive_lines.extend((f"vector=POS-{number}", f"schema={name}",
                                       "expect=accept", f"segments=HEX({encoded.hex()})", ""))
                changed = bytearray(encoded)
                profile_offset = 4 if number == 14 else 5
                changed[profile_offset] ^= 1
                negative_lines.extend((f"vector=NEG-{number}", f"schema={name}",
                                       "expect=reject:E_PROFILE",
                                       f"segments=HEX({changed.hex()})", ""))
            (vectors / "file-positive-v1.txt").write_text("\n".join(positive_lines))
            (vectors / "file-negative-v1.txt").write_text("\n".join(negative_lines))
            self.assertEqual(wire.validate(root), [])
            negative = vectors / "file-negative-v1.txt"
            negative.write_text(negative.read_text().replace(
                "expect=reject:E_PROFILE", "expect=reject:E_ZERO", 1))
            self.assertIn("E_VECTOR_EXPECTATION", wire.validate(root))

    def test_repo_vectors_and_repeat_reference_expansion(self) -> None:
        self.assertEqual(wire.validate(Path(__file__).resolve().parents[1]), [])
        self.assertEqual(wire._segments("HEX(aa),REPEAT(00,2),REF(earlier)", {"earlier": b"b"}), b"\xaa\x00\x00b")
        for source in ("REPEAT(00,16777217)", "REPEAT(00,2),", "REF(absent)"):
            with self.assertRaises(ValueError):
                wire._segments(source, {})
        self.assert_code("E_LIMIT", payload(), max_bytes=wire.MAX_PAYLOAD_BYTES + 1)


if __name__ == "__main__":
    unittest.main()
