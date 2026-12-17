from __future__ import annotations

import unittest
import json
import shutil
import tempfile
from pathlib import Path

from scripts.validate_secure_endpoint_wire import FlatReader, validate, validate_bytes


def head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([(major << 5) | length])
    if length <= 255:
        return bytes([(major << 5) | 24, length])
    if length <= 65535:
        return bytes([(major << 5) | 25]) + length.to_bytes(2, "big")
    if length <= 4294967295:
        return bytes([(major << 5) | 26]) + length.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + length.to_bytes(8, "big")


def cbor(value: object) -> bytes:
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in sorted(value.items()))
    raise TypeError(value)


class EndpointWireTests(unittest.TestCase):
    def objects(self) -> dict[int, dict[int, object]]:
        return {
            10: {0:10,1:2,2:b"a"*32,3:b"b"*32,4:b"c"*32,5:b"d"*32,6:1,7:"hi",8:b"e"*64},
            11: {0:11,1:2,2:b"a"*32,3:b"b"*32,4:b"c"*32,5:b"d"*32,6:1,7:b"e"*64},
            12: {0:12,1:2,2:b"\0"*32,3:b"\0"*32,4:b"\0"*32,5:b"\0"*32,6:1,7:b"c"*32,8:b"s"*64},
            23: {0:23,1:b"a"*32+b"b"*17},
            24: {0:24,1:2,2:0,3:b"x"},
        }

    def test_dm_utf8_byte_bounds_without_normalization(self) -> None:
        value = self.objects()[10]
        for body in ["a", "é" * 4096, "a" * 8192, "e\u0301", "é", "\0"]:
            value[7] = body
            encoded = cbor(value)
            self.assertEqual(validate_bytes(encoded, 10), [])
            decoded = FlatReader(encoded).decode(10)
            self.assertEqual(decoded.value[7].value, body)
        for body in ["", "é" * 4097, "a" * 8193]:
            value[7] = body
            self.assertEqual(validate_bytes(cbor(value), 10), ["E_TEXT_LENGTH"])
        value[7] = "x"
        encoded = cbor(value)
        for malformed in [b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"]:
            self.assertEqual(validate_bytes(encoded.replace(b"\x07\x61x", b"\x07" + head(3,len(malformed)) + malformed),10), ["E_UTF8"])
        # Reject the declared bound before attempting to read or allocate text.
        prefix = encoded.split(b"\x07\x61x")[0] + b"\x07"
        self.assertEqual(validate_bytes(prefix + b"\x7b" + b"\xff"*8,10), ["E_TEXT_LENGTH"])

    def test_dm_profile_generation_signature_and_fixed_widths(self) -> None:
        value = self.objects()[10]
        for key, replacement, error in [(1,3,"E_PROFILE"),(6,0,"E_GENERATION"),(8,b"\0"*64,"E_SIGNATURE"),(2,b"a"*31,"E_FIELD_LENGTH")]:
            changed = dict(value); changed[key] = replacement
            self.assertIn(error, validate_bytes(cbor(changed),10))
        for generation in [1,23,24,255,256,65535,65536,2**32,2**64-1]:
            value[6] = generation
            self.assertEqual(validate_bytes(cbor(value),10), [])
        for key in (2,3,4,5):
            value[key] = b"\0"*32
        # The independent oracle checks shape, not identity-point authenticity.
        self.assertEqual(validate_bytes(cbor(value),10), [])

    def test_dm_accepted_bit_mutations_reencode_exactly(self) -> None:
        encoded = cbor(self.objects()[10])
        accepted = 0
        for offset in range(len(encoded)):
            changed = bytearray(encoded); changed[offset] ^= 1
            data = bytes(changed)
            if not validate_bytes(data,10):
                fields = FlatReader(data).decode(10).value
                reconstructed = {key: bytes(node.value) if node.kind == "bytes" else node.value for key,node in fields.items()}
                self.assertEqual(cbor(reconstructed),data)
                accepted += 1
        self.assertGreater(accepted, 100)

    def test_every_truncation_and_trailing_bytes(self) -> None:
        for schema, value in self.objects().items():
            encoded = cbor(value)
            for end in range(len(encoded)):
                self.assertTrue(validate_bytes(encoded[:end], schema))
            self.assertEqual(validate_bytes(encoded + b"\0", schema), ["E_TRAILING_BYTES"])

    def test_flat_limits_and_nonminimal_headers(self) -> None:
        for schema, value in self.objects().items():
            encoded = cbor(value)
            self.assertEqual(validate_bytes(b"\xb8" + bytes([len(value)]) + encoded[1:], schema), ["E_NONCANONICAL"])
            self.assertTrue(validate_bytes(encoded[:1] + b"\x18\x00" + encoded[2:], schema))
            self.assertTrue(validate_bytes(b"\xbf" + encoded[1:] + b"\xff", schema))
        self.assertEqual(validate_bytes(b"\xa2\x00\x17\x01\x9f\xff",23), ["E_FIELD_TYPE"])
        self.assertEqual(validate_bytes(b"\xa2\x00\x17\x01\x5b"+b"\xff"*8,23), ["E_FIELD_LENGTH"])
        self.assertEqual(validate_bytes(b"\0"*65479), ["E_OBJECT_LIMIT"])
        self.assertEqual(validate_bytes(b"\0"*1025,11), ["E_OBJECT_LIMIT"])

    def test_unsigned_generation_boundaries_and_signature(self) -> None:
        value = self.objects()[11]
        for generation in [1,23,24,255,256,65535,65536,4294967295,4294967296,2**64-1]:
            value[6] = generation
            self.assertEqual(validate_bytes(cbor(value),11), [])
        value[7] = b"\0"*64
        self.assertEqual(validate_bytes(cbor(value),11), ["E_SIGNATURE"])

    def test_delete_owned_generation_and_nonzero_bounds(self) -> None:
        value = self.objects()[12]
        for generation in [1, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, 2**64-1]:
            value[6] = generation
            self.assertEqual(validate_bytes(cbor(value), 12), [])
        value[6] = 0
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_GENERATION"])
        value[6] = 1
        value[7] = b"\0" * 32
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_COMMITMENT"])
        value[7] = b"c" * 32
        value[8] = b"\0" * 64
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_SIGNATURE"])

    def test_delete_owned_bounds_profile_nesting_and_key_order(self) -> None:
        value = self.objects()[12]
        value[1] = 3
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_PROFILE"])
        value[1] = {0: 2}
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_FIELD_TYPE"])
        value[1] = 2
        value[7] = b"c" * 31
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_COMMITMENT"])
        value[7] = b"c" * 32
        value[8] = b"s" * 65
        self.assertEqual(validate_bytes(cbor(value), 12), ["E_FIELD_LENGTH"])
        # A map with all fields but noncanonical key order must be rejected by
        # the streaming reader before any nested structure can be accepted.
        fields = [(0, 12), (1, 2), (3, b"\0" * 32), (2, b"\0" * 32),
                  (4, b"\0" * 32), (5, b"\0" * 32), (6, 1), (7, b"c" * 32), (8, b"s" * 64)]
        noncanonical = head(5, 9) + b"".join(cbor(k) + cbor(v) for k, v in fields)
        self.assertEqual(validate_bytes(noncanonical, 12), ["E_UNKNOWN_KEY"])

    def test_delete_owned_cross_schema_and_object_limit(self) -> None:
        value = self.objects()[12]
        self.assertEqual(validate_bytes(cbor(value), 11), ["E_SCHEMA_MISMATCH"])
        self.assertEqual(validate_bytes(cbor({0: 11, 1: 2, 2: b"a" * 32, 3: b"b" * 32,
                                              4: b"c" * 32, 5: b"d" * 32, 6: 1, 7: b"e" * 64}), 12),
                         ["E_SCHEMA_MISMATCH"])
        self.assertEqual(validate_bytes(b"\0" * 1025, 12), ["E_OBJECT_LIMIT"])

    def test_exact_maximum_frames_and_cross_schema_rejection(self) -> None:
        path = cbor({0:23,1:b"\0"*65471})
        olm = cbor({0:24,1:2,2:1,3:b"\0"*65411})
        self.assertEqual(len(path),65478)
        self.assertEqual(len(olm),65423)
        self.assertEqual(validate_bytes(path,23),[])
        self.assertEqual(validate_bytes(olm,24),[])
        self.assertEqual(validate_bytes(cbor(self.objects()[24]),23),["E_SCHEMA_MISMATCH"])
        self.assertTrue(validate_bytes(b"\x01\x00\x20"+b"\0"*32,23))
    def test_ack_accepts(self) -> None:
        value = {0: 11, 1: 2, 2: b"a" * 32, 3: b"b" * 32, 4: b"c" * 32, 5: b"d" * 32, 6: 1, 7: b"e" * 64}
        self.assertEqual(validate_bytes(cbor(value), 11), [])
        value[2] = b"\0" * 32
        value[4] = b"\0" * 32
        self.assertEqual(validate_bytes(cbor(value), 11), [])

    def test_path_and_olm_accept(self) -> None:
        self.assertEqual(validate_bytes(cbor({0: 23, 1: b"a" * 32 + b"b" * 17}), 23), [])
        self.assertEqual(validate_bytes(cbor({0: 24, 1: 2, 2: 1, 3: b"x"}), 24), [])

    def test_bounds_and_profiles(self) -> None:
        self.assertIn("E_OBJECT_LIMIT", validate_bytes(cbor({0: 23, 1: b"x" * 65472}), 23))
        self.assertIn("E_OBJECT_LIMIT", validate_bytes(cbor({0: 24, 1: 2, 2: 0, 3: b"x" * 65412}), 24))
        self.assertIn("E_PROFILE", validate_bytes(cbor({0: 24, 1: 3, 2: 0, 3: b"x"}), 24))

    def test_malformed_and_unknown(self) -> None:
        self.assertEqual(validate_bytes(b"\x01", 11), ["E_INVALID_MAP"])
        self.assertIn("E_UNKNOWN_KEY", validate_bytes(cbor({0: 24, 1: 2, 2: 0, 3: b"x", 4: b"y"}), 24))
        self.assertIn("E_GENERATION", validate_bytes(cbor({0: 11, 1: 2, 2: b"a" * 32, 3: b"b" * 32, 4: b"c" * 32, 5: b"d" * 32, 6: 0, 7: b"e" * 64}), 11))


class EndpointRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="wobbegong-endpoint-wire-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.schemas = self.root / "docs/schemas/secure-v1"
        shutil.copytree(Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1", self.schemas)
        self.registry = self.schemas / "registry.v1.json"

    def change_registry(self, action) -> None:
        value = json.loads(self.registry.read_text())
        action(value)
        self.registry.write_text(json.dumps(value))

    def test_current_contract(self) -> None:
        self.assertEqual(validate(self.root), [])

    def test_closed_flag_and_nonobject_registry(self) -> None:
        self.change_registry(lambda value: value.update(production_enabled=True))
        self.assertIn("E_CLOSURE_production_enabled",validate(self.root))
        self.registry.write_text("[]")
        self.assertIn("E_INVALID_REGISTRY",validate(self.root))

    def test_changed_limits_and_duplicate_ids(self) -> None:
        self.change_registry(lambda value: next(entry for entry in value["schemas"] if entry["id"] == 23).update(max_bytes=65479))
        self.assertIn("E_SCHEMA_REGISTRY_23",validate(self.root))
        self.change_registry(lambda value: value["schemas"].append(value["schemas"][-1]))
        self.assertIn("E_DUPLICATE_SCHEMA",validate(self.root))

    def test_changed_implicit_profile(self) -> None:
        self.change_registry(lambda value: next(entry for entry in value["schemas"] if entry["id"] == 23).update(implicit_wire_profile=True))
        self.assertIn("E_SCHEMA_REGISTRY_23",validate(self.root))

    def test_missing_vectors_and_changed_cddl(self) -> None:
        (self.schemas / "vectors/positive-v1.txt").unlink()
        self.assertIn("E_VECTOR_MISSING",validate(self.root))
        cddl = self.schemas / "secure-text-v1.cddl"
        cddl.write_text(cddl.read_text().replace("schema-path-hpke-frame = 23","schema-path-hpke-frame = 25"))
        self.assertIn("E_CDDL_schema-path-hpke-frame",validate(self.root))

    def test_negative_vector_cannot_become_positive(self) -> None:
        negative = self.schemas / "vectors/negative-v1.txt"
        negative.write_text(negative.read_text().replace("a400181801030200034155", "a400181801020200034155"))
        self.assertIn("E_VECTOR_REJECT",validate(self.root))


if __name__ == "__main__":
    unittest.main()
