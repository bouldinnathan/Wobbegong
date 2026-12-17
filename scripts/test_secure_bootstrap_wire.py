import json
import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.validate_secure_bootstrap_wire import MAX_SOURCE, main, validate, validate_bytes


def uint(value):
    if value < 24: return bytes((value,))
    if value < 256: return b"\x18" + bytes((value,))
    if value < 65536: return b"\x19" + value.to_bytes(2, "big")
    if value < 2**32: return b"\x1a" + value.to_bytes(4, "big")
    return b"\x1b" + value.to_bytes(8, "big")


def blob(value):
    if len(value) < 24: return bytes((0x40 + len(value),)) + value
    if len(value) < 256: return b"\x58" + bytes((len(value),)) + value
    return b"\x59" + len(value).to_bytes(2, "big") + value


def mapping(fields):
    return bytes((0xa0 + len(fields),)) + b"".join(uint(k) + v for k, v in fields)


def schema6(material=b"m" * 32, expiry=2**64 - 1, direction=1, signature=b"s" * 64):
    return mapping([(0, uint(6)), (1, uint(4)), (2, blob(b"r" * 32)),
                    (3, blob(material)), (4, uint(expiry)), (5, uint(direction)), (6, blob(signature))])


def schema29(device=b"d" * 32, generation=3, manifest=b"h" * 32,
             olm=b"o" * 32, otk=b"k" * 32, expiry=2**64 - 1, signature=b"s" * 64):
    return mapping([(0, uint(29)), (1, uint(2)), (2, blob(b"r" * 32)),
                    (3, blob(device)), (4, uint(generation)), (5, blob(manifest)),
                    (6, blob(olm)), (7, blob(otk)), (8, uint(expiry)), (9, blob(signature))])


class BootstrapOracleTests(unittest.TestCase):
    def test_independent_valid_shapes_and_caller_schema(self):
        for value, schema in ((schema6(expiry=900, direction=0), 6),
                              (schema6(expiry=2**64 - 1, direction=1), 6),
                              (schema29(generation=2**64 - 1, expiry=900), 29)):
            self.assertEqual(validate_bytes(value), [])
            self.assertEqual(validate_bytes(value, schema), [])
        self.assertTrue(validate_bytes(schema6(), 29))
        self.assertTrue(validate_bytes(schema29(), 6))
        for caller in (True, False, "6", [], 6.0):
            self.assertTrue(validate_bytes(schema6(), caller))
        for data in (bytearray(schema6()), memoryview(schema6()), "bytes"):
            self.assertTrue(validate_bytes(data))

    def test_every_truncation_and_trailing_byte_refuse(self):
        for value, schema in ((schema6(), 6), (schema29(), 29)):
            for length in range(len(value)):
                self.assertTrue(validate_bytes(value[:length], schema))
            self.assertTrue(validate_bytes(value + b"\0", schema))

    def test_keys_order_duplicates_types_and_nested_values_refuse(self):
        fields = [(0, uint(6)), (1, uint(4)), (2, blob(b"r" * 32)), (3, blob(b"m" * 32)),
                  (4, uint(9)), (5, uint(0)), (6, blob(b"s" * 64))]
        full_reordered = mapping([fields[0], fields[2], fields[1], *fields[3:]])
        full_duplicate = mapping([fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], (5, uint(0))])
        full_nested = mapping([fields[0], fields[1], (2, mapping([(0, uint(1))])), *fields[3:]])
        cases = [full_reordered, full_duplicate, full_nested, mapping([(1, uint(4)), (0, uint(6))]),
                 mapping([(0, uint(6)), (0, uint(6))]), mapping([(0, b"\x81\x01"), (1, uint(4))]),
                 b"\x9f\x01\xff", b"\xc1\x00", b"\xbf\x00\x06\xff"]
        for value in cases: self.assertTrue(validate_bytes(value))

    def test_nonminimal_integer_and_bytes_lengths_refuse(self):
        value = schema6().replace(b"\x00\x06", b"\x00\x18\x06", 1)
        self.assertTrue(validate_bytes(value, 6))
        for schema, encoded in ((6, schema6()), (29, schema29())):
            # Correct major type with an overlong length, not just a text string.
            for length_head in (b"\x59\x00\x20", b"\x5a\0\0\0\x20", b"\x5b" + (32).to_bytes(8, "big")):
                self.assertIn(b"\x58\x20", encoded)
                self.assertTrue(validate_bytes(encoded.replace(b"\x58\x20", length_head, 1), schema))
            for wrong_head in (b"\x5f", b"\x5b" + (2**64 - 1).to_bytes(8, "big"), b"\x81"):
                self.assertTrue(validate_bytes(encoded.replace(b"\x58\x20", wrong_head, 1), schema))
        value = (b"\xa7\x00\x06\x01\x04\x02\x58\x20" + b"r" * 32 + b"\x03\x78\x20" + b"m" * 32
                 + b"\x04\x02\x05\x00\x06\x58\x40" + b"s" * 64)
        self.assertTrue(validate_bytes(value, 6))

    def test_zero_wrong_direction_and_invalid_fixed_lengths_refuse(self):
        for kwargs in ({"material": b"\0" * 32}, {"expiry": 0}, {"direction": 2},
                       {"signature": b"\0" * 64}, {"material": b"m" * 31}, {"signature": b"s" * 63}):
            self.assertTrue(validate_bytes(schema6(**kwargs), 6))
        for kwargs in ({"device": b"\0" * 32}, {"generation": 0}, {"manifest": b"\0" * 32},
                       {"olm": b"\0" * 32}, {"otk": b"\0" * 32}, {"expiry": 0},
                       {"signature": b"\0" * 64}, {"device": b"d" * 31}):
            self.assertTrue(validate_bytes(schema29(**kwargs), 29))

    def test_oversize_and_unknown_schema_refuse(self):
        self.assertTrue(validate_bytes(b"x" * 513))
        self.assertTrue(validate_bytes(schema6(), 7))
        self.assertTrue(validate_bytes(b"\xa1\x00\x06"))

    def test_normative_registry_is_valid(self):
        self.assertEqual(validate(Path(__file__).resolve().parents[1]), [])

    def test_registry_and_vector_mutations_fail_closed(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as value:
            root = Path(value); schema_root = root / "docs/schemas/secure-v1"
            for relative in ("registry.v1.json", "secure-text-v1.cddl", "vectors/bootstrap-positive-v1.txt", "vectors/bootstrap-negative-v1.txt"):
                destination = schema_root / relative; destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source / "docs/schemas/secure-v1" / relative, destination)
            registry = schema_root / "registry.v1.json"; data = json.loads(registry.read_text())
            entry = next(item for item in data["schemas"] if item["id"] == 6)
            entry["max_decoded_items"] = 16
            registry.write_text(json.dumps(data))
            self.assertTrue(validate(root))
            shutil.copy2(source / "docs/schemas/secure-v1/registry.v1.json", registry)
            positive = schema_root / "vectors/bootstrap-positive-v1.txt"
            positive.write_text(positive.read_text().replace("expect=accept", "expect=reject", 1))
            self.assertTrue(validate(root))

    def test_registry_duplicate_fields_ids_and_metadata_types_fail(self):
        source = Path(__file__).resolve().parents[1]
        for mutation in ("duplicate-field", "duplicate-id", "depth-bool"):
            with tempfile.TemporaryDirectory() as value:
                root = Path(value); base = root / "docs/schemas/secure-v1"
                (base / "vectors").mkdir(parents=True)
                for relative in ("registry.v1.json", "secure-text-v1.cddl", "vectors/bootstrap-positive-v1.txt", "vectors/bootstrap-negative-v1.txt"):
                    destination = base / relative; shutil.copy2(source / "docs/schemas/secure-v1" / relative, destination)
                path = base / "registry.v1.json"; text = path.read_text()
                if mutation == "duplicate-field":
                    text = text.replace('"id": 6,', '"id": 6, "id": 6,', 1)
                elif mutation == "duplicate-id":
                    data = json.loads(text)
                    next(item for item in data["schemas"] if item["id"] == 29)["id"] = 6
                    text = json.dumps(data)
                else:
                    data = json.loads(text)
                    next(item for item in data["schemas"] if item["id"] == 6)["max_depth"] = True
                    text = json.dumps(data)
                self.assertNotEqual(text, path.read_text())
                path.write_text(text)
                self.assertTrue(validate(root))

    def test_each_source_file_individually_missing_or_empty_fails(self):
        source = Path(__file__).resolve().parents[1]
        relatives = ("registry.v1.json", "secure-text-v1.cddl",
                     "vectors/bootstrap-positive-v1.txt", "vectors/bootstrap-negative-v1.txt")
        for missing in relatives:
            with tempfile.TemporaryDirectory() as value:
                root = Path(value); base = root / "docs/schemas/secure-v1"
                for relative in relatives:
                    destination = base / relative; destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source / "docs/schemas/secure-v1" / relative, destination)
                (base / missing).unlink()
                self.assertTrue(validate(root), missing)
            with tempfile.TemporaryDirectory() as value:
                root = Path(value); base = root / "docs/schemas/secure-v1"
                for relative in relatives:
                    destination = base / relative; destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source / "docs/schemas/secure-v1" / relative, destination)
                (base / missing).write_text("")
                self.assertTrue(validate(root), missing)

    def test_cddl_and_vector_structure_mutations_fail(self):
        source = Path(__file__).resolve().parents[1]
        mutations = ("cddl-shape", "cddl-duplicate", "vector-duplicate", "vector-schema",
                     "vector-hex", "vector-expect", "vector-missing")
        for mutation in mutations:
            with tempfile.TemporaryDirectory() as value:
                root = Path(value); base = root / "docs/schemas/secure-v1"
                for relative in ("registry.v1.json", "secure-text-v1.cddl", "vectors/bootstrap-positive-v1.txt", "vectors/bootstrap-negative-v1.txt"):
                    destination = base / relative; destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(source / "docs/schemas/secure-v1" / relative, destination)
                cddl = base / "secure-text-v1.cddl"
                positive = base / "vectors/bootstrap-positive-v1.txt"
                if mutation == "cddl-shape":
                    text = cddl.read_text().replace("expiry-bucket = 1..18446744073709551615", "expiry-bucket = 0..18446744073709551615", 1)
                    cddl.write_text(text)
                elif mutation == "cddl-duplicate":
                    cddl.write_text(cddl.read_text() + "\ncontact-invite-v1 = {}\n")
                elif mutation == "vector-duplicate":
                    text = positive.read_text(); marker = "vector=BOOTSTRAP-INVITE-001\n"
                    positive.write_text(text.replace(marker, marker + marker, 1))
                elif mutation == "vector-schema":
                    positive.write_text(positive.read_text().replace("schema=contact-invite-v1", "schema=unknown-v1", 1))
                elif mutation == "vector-hex":
                    positive.write_text(positive.read_text().replace("segments=HEX(", "segments=HEX(z", 1))
                elif mutation == "vector-expect":
                    positive.write_text(positive.read_text().replace("expect=accept", "expect=reject", 1))
                else:
                    positive.write_text("\n\n".join(block for block in positive.read_text().split("\n\n")
                                         if "BOOTSTRAP-INVITE-001" not in block))
                self.assertTrue(validate(root), mutation)

    def test_missing_registry_cddl_vectors_and_positive_coverage_fail(self):
        with tempfile.TemporaryDirectory() as value:
            root = Path(value); schema_root = root / "docs/schemas/secure-v1"
            (schema_root / "vectors").mkdir(parents=True)
            (schema_root / "registry.v1.json").write_text("{}")
            (schema_root / "secure-text-v1.cddl").write_text("")
            (schema_root / "vectors/bootstrap-positive-v1.txt").write_text("format=x\n")
            (schema_root / "vectors/bootstrap-negative-v1.txt").write_text("format=x\n")
            self.assertTrue(validate(root))

    def test_each_schema_needs_positive_and_negative_coverage(self):
        source = Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1"
        for filename in ("bootstrap-positive-v1.txt", "bootstrap-negative-v1.txt"):
            for schema in ("contact-invite-v1", "olm-one-time-prekey-v1"):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    base = root / "docs/schemas/secure-v1"
                    self.copy_normative(source, base)
                    self.assertEqual(validate(root), [])
                    path = base / "vectors" / filename
                    original = path.read_text()
                    changed = "\n\n".join(block for block in original.split("\n\n")
                                           if f"schema={schema}\n" not in block)
                    self.assertNotEqual(changed, original)
                    path.write_text(changed)
                    self.assertTrue(validate(root))

    @staticmethod
    def copy_normative(source, base):
        for relative in ("registry.v1.json", "secure-text-v1.cddl",
                         "vectors/bootstrap-positive-v1.txt", "vectors/bootstrap-negative-v1.txt"):
            destination = base / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source / relative, destination)

    def test_duplicate_fields_gate_and_exact_map_mutations_refuse(self):
        source = Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1"
        mutations = (
            ("registry.v1.json", '"production_enabled": false', '"production_enabled": true'),
            ("secure-text-v1.cddl", "5: 0..1, ; invite direction", "5: 0..2, ; invite direction"),
            ("secure-text-v1.cddl", "9: b64 ; existing device", "9: b32 ; existing device"),
            ("vectors/bootstrap-positive-v1.txt", "expect=accept", "expect=accept\nexpect=accept"),
            ("vectors/bootstrap-negative-v1.txt", "expect=reject", "expect=reject\nexpect=reject"),
            ("vectors/bootstrap-negative-v1.txt", "expect=reject", "expect=accept"),
        )
        for relative, old, new in mutations:
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                base = root / "docs/schemas/secure-v1"
                self.copy_normative(source, base)
                self.assertEqual(validate(root), [])
                path = base / relative
                original = path.read_text()
                self.assertIn(old, original)
                changed = original.replace(old, new, 1)
                self.assertNotEqual(changed, original)
                path.write_text(changed)
                self.assertTrue(validate(root))

    def test_source_bounds_and_redacted_cli_refusal(self):
        source = Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / "docs/schemas/secure-v1"
            self.copy_normative(source, base)
            path = base / "vectors/bootstrap-positive-v1.txt"
            path.write_text("x" * (MAX_SOURCE + 1))
            self.assertTrue(validate(root))
            output = io.StringIO()
            with contextlib.redirect_stderr(output), contextlib.redirect_stdout(output):
                result = main(["--root", str(root)])
            self.assertEqual(result, 1)
            self.assertNotIn(str(root), output.getvalue())
            self.assertLess(len(output.getvalue()), 256)


if __name__ == "__main__": unittest.main()
