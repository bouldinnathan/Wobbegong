"""Adversarial structural tests; no crypto, child process, or network.

Published Rust-authenticated offer/history/payload vectors are positive controls.
Mutated signatures and contact roots remain structural fixtures, not new crypto
acceptance evidence or permission to enable production.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import validate_device_bound_recovery_wire as oracle


ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs/schemas/secure-v1"
POSITIVE = "device-bound-recovery-positive-v1.txt"
NEGATIVE = "device-bound-recovery-negative-v1.txt"
ARTIFACTS = ("registry.v1.json", "secure-text-v1.cddl", f"vectors/{POSITIVE}",
             f"vectors/{NEGATIVE}")
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024


def head(major: int, value: int) -> bytes:
    """Independent shortest-width encoder for fixed public CBOR fixtures."""
    if not 0 <= value < 1 << 64:
        raise ValueError("fixture integer outside u64")
    if value < 24:
        return bytes([(major << 5) | value])
    for width, marker in ((1, 24), (2, 25), (4, 26), (8, 27)):
        if value < 1 << (width * 8):
            return bytes([(major << 5) | marker]) + value.to_bytes(width, "big")
    raise AssertionError("unreachable fixture width")


def cbor(value) -> bytes:
    if type(value) is int:
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return map_bytes([(key, value[key]) for key in sorted(value)])
    raise TypeError("unsupported fixed fixture value")


def map_bytes(fields: list[tuple[int, object]]) -> bytes:
    """Preserve key order and duplicates for hostile-map tests."""
    return head(5, len(fields)) + b"".join(cbor(key) + cbor(value) for key, value in fields)


def plain(node):
    if node.kind == "map":
        return {key: plain(value) for key, value in node.value.items()}
    if node.kind == "array":
        return [plain(value) for value in node.value]
    if node.kind in ("uint", "bytes", "text"):
        return node.value
    raise AssertionError("unexpected published fixture type")


def decoded(data: bytes):
    return plain(oracle.decode_canonical(data))


def records(text: str) -> list[dict[str, str]]:
    """Strict test-owned reader, independent of the oracle record parser."""
    result = []
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator:
            raise AssertionError("malformed checked-in fixture record")
        if key == "vector":
            if current is not None:
                result.append(current)
            current = {}
        if current is None or key in current:
            raise AssertionError("duplicate or unowned fixture field")
        current[key] = value
    if current is not None:
        result.append(current)
    names = [record["vector"] for record in result]
    if len(names) != len(set(names)):
        raise AssertionError("duplicate checked-in vector identifier")
    return result


def hex_field(record: dict[str, str]) -> bytes:
    match = re.fullmatch(r"HEX\(([0-9a-f]+)\)", record["segments"])
    if match is None:
        raise AssertionError("positive fixture must be explicit hexadecimal")
    return bytes.fromhex(match.group(1))


def record_text(values: list[dict[str, str]]) -> str:
    return "\n\n".join("\n".join(f"{key}={value}" for key, value in record.items())
                       for record in values) + "\n"


def chunk_value(*, length=1, index=0) -> dict:
    count = (length + 65_158) // 65_159
    plaintext = min(65_159, length - index * 65_159)
    return {0: 28, 1: 7, 2: b"c" * 32, 3: index, 4: count, 5: length,
            6: b"d" * 32, 7: b"r" * 32, 8: b"h" * 32, 9: b"t" * 32,
            10: 1, 11: b"e" * 32, 12: b"x" * (plaintext + 16)}


class StructuralTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.published = {record["vector"]: record for record in records(
            (SCHEMAS / "vectors" / POSITIVE).read_text(encoding="utf-8"))}
        cls.payload_bytes = hex_field(cls.published["DBR-PAYLOAD-POSITIVE-001"])
        cls.chunk_bytes = hex_field(cls.published["DBR-CHUNK-POSITIVE-001"])

    def setUp(self):
        self.payload = decoded(self.payload_bytes)
        self.assertEqual(oracle.validate_bytes(self.payload_bytes, 27), [])
        self.assertEqual(oracle.validate_bytes(self.chunk_bytes, 28), [])

    def assert_rejected(self, value, code=None):
        errors = oracle.validate_bytes(cbor(value))
        self.assertIsInstance(errors, list)
        self.assertTrue(errors, "hostile fixture was accepted")
        self.assertTrue(all(isinstance(error, str) and len(error) < 200 for error in errors))
        if code is not None:
            self.assertTrue(any(error == code or error.endswith(": " + code)
                                for error in errors), errors)
        return errors

    def test_published_controls_round_trip_and_reused_schemas_validate(self):
        for name, schema in (("DBR-OFFER-POSITIVE-001", 19),
                             ("DBR-SELECTION-POSITIVE-001", 20),
                             ("DBR-PAYLOAD-POSITIVE-001", 27),
                             ("DBR-CHUNK-POSITIVE-001", 28)):
            with self.subTest(vector=name):
                data = hex_field(self.published[name])
                self.assertEqual(cbor(decoded(data)), data)
                validator = oracle.old.validate_bytes if schema in (19, 20) else oracle.validate_bytes
                self.assertEqual(validator(data, schema), [])

    def test_structural_acceptance_does_not_verify_signatures_or_hpke(self):
        self.payload[8] = bytes(range(64))
        self.assertEqual(oracle.validate_bytes(cbor(self.payload)), [])
        chunk = decoded(self.chunk_bytes)
        chunk[12] = b"\x33" * len(chunk[12])
        self.assertEqual(oracle.validate_bytes(cbor(chunk)), [])

    def test_limit_arguments_reject_bool_none_float_and_nonpositive_types(self):
        for name in ("max_items", "max_bytes", "max_depth"):
            for value in (False, True, None, 1.5, "4", [], {}, 0, -1):
                with self.subTest(limit=name, value=value):
                    self.assertEqual(oracle.validate_bytes(self.chunk_bytes, **{name: value}),
                                     ["E_LIMITS_INVALID"])
        for value in (None, "bytes", bytearray(self.chunk_bytes), memoryview(self.chunk_bytes)):
            self.assertEqual(oracle.validate_bytes(value), ["E_LIMITS_INVALID"])

    def test_object_depth_and_item_limits_have_valid_controls(self):
        self.assertEqual(oracle.validate_bytes(self.payload_bytes, max_bytes=len(self.payload_bytes)), [])
        self.assertEqual(oracle.validate_bytes(self.payload_bytes, max_bytes=len(self.payload_bytes) - 1),
                         ["E_BUFFER_LIMIT"])
        self.assertEqual(oracle.validate_bytes(self.payload_bytes, max_depth=3), [])
        self.assertEqual(oracle.validate_bytes(self.payload_bytes, max_depth=2), ["E_DEPTH_LIMIT"])
        self.assertEqual(oracle.validate_bytes(self.chunk_bytes, max_items=27), [])
        self.assertEqual(oracle.validate_bytes(self.chunk_bytes, max_items=26), ["E_ITEM_LIMIT"])
        self.assertEqual(oracle.validate_bytes(b"x" * 1_000_001), ["E_BUFFER_LIMIT"])
        self.assert_rejected(chunk_value(length=1_000_000) | {12: b"x" * 65_424}, "E_OBJECT_LIMIT")

    def test_all_prefix_truncations_and_trailing_bytes_refuse(self):
        for data in (self.payload_bytes, self.chunk_bytes):
            schema = decoded(data)[0]
            for end in range(len(data)):
                with self.subTest(schema=schema, end=end):
                    self.assertTrue(oracle.validate_bytes(data[:end]))
            self.assertEqual(oracle.validate_bytes(data + b"\x00"), ["E_TRAILING_BYTES"])

    def test_root_type_schema_and_profile_refusals_are_bounded(self):
        for value in ([], 0, b"", "text", {1: 7}):
            self.assertEqual(oracle.validate_bytes(cbor(value)), ["E_INVALID_MAP"])
        for raw in (b"\xf6", b"\xf4", b"\xf5", b"\xfa\x00\x00\x00\x00"):
            self.assertTrue(oracle.validate_bytes(raw))
        for schema in (21, 22, 25, 26, 29):
            self.assertEqual(oracle.validate_bytes(cbor(self.payload | {0: schema})),
                             ["E_SCHEMA_UNSUPPORTED"])
        self.assertEqual(oracle.validate_bytes(self.chunk_bytes, 27), ["E_SCHEMA_MISMATCH"])
        for original in (self.payload, decoded(self.chunk_bytes)):
            for profile in (0, 4, 5, 6, 8, b"7", []):
                self.assert_rejected(original | {1: profile})

    def test_missing_extra_duplicate_reordered_and_nonminimal_map_keys_refuse(self):
        for original in (self.payload, decoded(self.chunk_bytes)):
            for key in original:
                changed = dict(original)
                del changed[key]
                self.assert_rejected(changed)
            self.assert_rejected(original | {99: 1})
            fields = list(original.items())
            for malformed in (fields + [fields[-1]], [fields[1], fields[0], *fields[2:]]):
                self.assertTrue(oracle.validate_bytes(map_bytes(malformed)))
            encoded = cbor(original)
            self.assertEqual(oracle.validate_bytes(encoded[:2] + b"\x19\x00" + encoded[3:]),
                             ["E_NONCANONICAL"])

    def test_fixed_field_lengths_and_zero_values_refuse(self):
        for original, fields in ((self.payload, (2, 5)),
                                 (decoded(self.chunk_bytes), (2, 6, 7, 8, 9, 11))):
            for field in fields:
                for value in (b"", b"x" * 31, b"x" * 33, bytes(32), 1):
                    self.assert_rejected(original | {field: value})
        for signature in (b"", b"s" * 63, b"s" * 65, 1):
            self.assert_rejected(self.payload | {8: signature})

    def test_selection_claim_conversation_and_bucket_constraints(self):
        selected = decoded(self.payload[3])
        for field, value, code in ((2, b"q" * 32, "E_CLAIM_MISMATCH"),
                                   (3, [b"q" * 32], "E_SELECTION_MISMATCH"),
                                   (4, 12, "E_SELECTION_MISMATCH"),
                                   (5, 11, "E_SELECTION_MISMATCH"),
                                   (4, 21, "E_SELECTION_MISMATCH"),
                                   (4, 0, "E_SELECTION_MISMATCH")):
            self.assert_rejected(self.payload | {3: cbor(selected | {field: value})}, code)
        for first, last in ((10, 20), (11, 12)):
            self.assertEqual(oracle.validate_bytes(cbor(self.payload | {
                3: cbor(selected | {4: first, 5: last})})), [])

    def test_malformed_selection_fields_never_escape_as_python_exceptions(self):
        selected = decoded(self.payload[3])
        for field in selected:
            for value in ([], {}, b"bad", "bad"):
                with self.subTest(field=field, value=value):
                    self.assert_rejected(self.payload | {3: cbor(selected | {field: value})})
        for raw in (b"", b"\xff", cbor([]), cbor({})):
            self.assert_rejected(self.payload | {3: raw})

    def test_selection_duplicate_unsorted_or_excess_conversations_refuse(self):
        selected = decoded(self.payload[3])
        conversation = selected[3][0]
        for conversations in ([], [conversation, conversation], [b"z" * 32, conversation], [bytes(32)]):
            self.assert_rejected(self.payload | {3: cbor(selected | {3: conversations})},
                                 "E_SELECTION_MISMATCH")
        self.assert_rejected(self.payload | {3: cbor(selected | {3: [conversation] * 33})},
                             "E_FIELD_LIMIT")

    def test_contacts_order_duplicates_and_self_are_checked(self):
        contact = self.payload[6][0]
        other = plain(oracle.bound.decode_canonical(contact))
        other[2][2] = b"1" * 32
        other_bytes = cbor(other)
        self.assertEqual(oracle.bound.validate_bytes(other_bytes, 26), [])
        # This changed root/signature pair is shape-only, not a verified pin.
        ordered = [other_bytes, contact]
        self.assertEqual(oracle.validate_bytes(cbor(self.payload | {6: ordered})), [])
        self.assert_rejected(self.payload | {6: list(reversed(ordered))}, "E_NONCANONICAL")
        self.assert_rejected(self.payload | {6: [contact, contact]}, "E_NONCANONICAL")
        self.assert_rejected(self.payload | {6: [self.payload[4], contact]}, "E_HISTORY_MISMATCH")

    def test_contacts_cardinality_and_malformed_types_are_bounded(self):
        for contacts in (1, b"", {}, [self.payload[6][0]] * 33):
            with self.subTest(contacts_type=type(contacts).__name__):
                self.assert_rejected(self.payload | {6: contacts}, "E_CONTACT_HISTORY_LIMIT")
        for contact in (1, {}, [], b"", b"\xff", cbor({}), b"x" * 147_457):
            self.assert_rejected(self.payload | {6: [contact]})
        self.assert_rejected(self.payload | {6: []}, "E_HISTORY_MISMATCH")

    def test_item_handles_and_live_tombstone_events_cannot_collide(self):
        first, second = self.payload[7]
        for replacement in (second | {1: first[1]}, second | {4: first[4]},
                            second | {6: first[4]}, second | {6: second[4]}):
            self.assert_rejected(self.payload | {7: [first, replacement]}, "E_DUPLICATE_VALUE")
        self.assert_rejected(self.payload | {7: [first, first]}, "E_DUPLICATE_VALUE")
        self.assert_rejected(self.payload | {7: [second, second]}, "E_DUPLICATE_VALUE")

    def test_item_capability_direction_and_author_history_are_enforced(self):
        first, second = self.payload[7]
        self.assert_rejected(self.payload | {7: [first | {6: b""}, second]}, "E_CAPABILITY_MISMATCH")
        self.assert_rejected(self.payload | {7: [first, second | {8: b"x" * 32}]},
                             "E_CAPABILITY_MISMATCH")
        self.assert_rejected(self.payload | {7: [first, second | {5: b"z" * 32}]},
                             "E_HISTORY_MISMATCH")

    def test_item_shape_and_cardinality_are_bounded(self):
        for items in ([], 1, {}, b"", [self.payload[7][0]] * 97):
            self.assert_rejected(self.payload | {7: items}, "E_PAYLOAD_ITEM_LIMIT")
        for item in (0, [], b"", {}, {0: 99}, self.payload[7][0] | {99: 1}):
            self.assert_rejected(self.payload | {7: [item]})

    def test_exact_96_item_and_32_contact_limits_have_valid_shape_controls(self):
        items = copy.deepcopy(self.payload[7])
        for index in range(94):
            tombstone = dict(self.payload[7][1])
            for field, offset in ((1, 0), (4, 1), (6, 2)):
                tombstone[field] = (1000 + index * 3 + offset).to_bytes(32, "big")
            items.append(tombstone)
        self.assertEqual(len(items), 96)
        self.assertEqual(oracle.validate_bytes(cbor(self.payload | {7: items})), [])
        self.assert_rejected(self.payload | {7: items + [items[-1]]}, "E_PAYLOAD_ITEM_LIMIT")

        # These added roots deliberately retain stale signatures and hashes:
        # they exercise only this oracle's structural cardinality contract.
        original = plain(oracle.bound.decode_canonical(self.payload[6][0]))
        contacts = []
        for index in range(1, 32):
            history = copy.deepcopy(original)
            history[2][2] = bytes([index]) * 32
            contacts.append(cbor(history))
        contacts.append(self.payload[6][0])
        self.assertEqual(len(contacts), 32)
        self.assertEqual(oracle.validate_bytes(cbor(self.payload | {6: contacts})), [])
        self.assert_rejected(self.payload | {6: contacts + [contacts[-1]]}, "E_CONTACT_HISTORY_LIMIT")

    def test_old_and_mixed_nested_histories_are_not_promoted(self):
        for field in (4, 6):
            original = self.payload[4] if field == 4 else self.payload[6][0]
            history = plain(oracle.bound.decode_canonical(original))
            history[0], history[1] = 18, 4
            for transition in history[3]:
                transition[0], transition[1] = 17, 4
                del transition[9]
            legacy_bytes = cbor(history)
            self.assertEqual(oracle.bound.legacy.validate_bytes(legacy_bytes, 18), [])
            replacement = legacy_bytes if field == 4 else [legacy_bytes]
            self.assert_rejected(self.payload | {field: replacement}, "E_IDENTITY_REJECTED")
        mixed = plain(oracle.bound.decode_canonical(self.payload[4]))
        mixed[3][0][0], mixed[3][0][1] = 17, 4
        del mixed[3][0][9]
        self.assert_rejected(self.payload | {4: cbor(mixed)}, "E_IDENTITY_REJECTED")

    def test_invalid_oversize_history_and_wrong_nested_profiles_are_bounded(self):
        for raw in (b"", b"\xff", cbor([]), cbor({}), b"x" * 147_457):
            with self.subTest(history_size=len(raw)):
                self.assert_rejected(self.payload | {4: raw})
        for path in ((), (2,), (2, 5), (3, 0), (3, 0, 7, 1)):
            history = plain(oracle.bound.decode_canonical(self.payload[4]))
            node = history
            for key in path:
                node = node[key]
            node[1] = 99
            self.assert_rejected(self.payload | {4: cbor(history)}, "E_IDENTITY_REJECTED")

    def test_chunk_split_and_ciphertext_lengths_cover_boundaries(self):
        for length in (1, 23, 24, 65_158, 65_159, 65_160, 130_318, 130_319, 1_000_000):
            count = (length + 65_158) // 65_159
            for index in range(count):
                value = chunk_value(length=length, index=index)
                self.assertEqual(oracle.validate_bytes(cbor(value), 28), [])
                self.assert_rejected(value | {4: count + 1}, "E_CHUNK_MISMATCH")
                self.assert_rejected(value | {12: value[12] + b"x"})
                self.assert_rejected(value | {12: value[12][:-1]})

    def test_chunk_ranges_and_nested_collection_refusals(self):
        value = chunk_value()
        for field, replacement in ((3, 1), (3, 16), (4, 0), (4, 17), (5, 0),
                                   (5, 1_000_001), (10, 0), (12, b"x" * 16)):
            self.assert_rejected(value | {field: replacement})
        for field in value:
            self.assert_rejected(value | {field: []})


class ArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contents = {name: (SCHEMAS / name).read_bytes() for name in ARTIFACTS}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="wobbegong-recovery-oracle-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.base = self.root / "docs/schemas/secure-v1"
        (self.base / "vectors").mkdir(parents=True)
        for name, content in self.contents.items():
            (self.base / name).write_bytes(content)
        self.registry_path = self.base / "registry.v1.json"
        self.cddl_path = self.base / "secure-text-v1.cddl"
        self.positive = self.base / "vectors" / POSITIVE
        self.negative = self.base / "vectors" / NEGATIVE
        self.assertEqual(oracle.validate(self.root), [])

    def registry(self):
        return json.loads(self.contents["registry.v1.json"])

    def write_registry(self, value):
        self.registry_path.write_text(json.dumps(value), encoding="utf-8")

    def assert_refused(self, code=None):
        errors = oracle.validate(self.root)
        self.assertIsInstance(errors, list)
        self.assertTrue(errors, "invalid artifact set was accepted")
        self.assertTrue(all(isinstance(error, str) and len(error) < 200 for error in errors))
        if code is not None:
            self.assertIn(code, errors)
        return errors

    def test_complete_artifacts_and_cli_are_explicitly_structural_only(self):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(oracle.main(["--root", str(self.root)]), 0)
        self.assertEqual(errors.getvalue(), "")
        self.assertIn("signatures and HPKE are not verified", output.getvalue())

    def test_registry_package_identity_and_version_are_exact(self):
        for field in ("format", "package", "package_version", "canonical_profile", "wire_major"):
            changed = self.registry()
            changed[field] = "changed"
            self.write_registry(changed)
            with self.subTest(field=field):
                self.assert_refused()

    def test_registry_array_null_and_scalar_roots_are_bounded(self):
        for value in ([], None, True, 1, "registry"):
            with self.subTest(root=value):
                self.write_registry(value)
                self.assert_refused()

    def test_registry_duplicate_json_keys_are_not_last_writer_wins(self):
        original = self.contents["registry.v1.json"].decode()
        self.registry_path.write_text(original.replace("{", '{"package_version":"shadow",', 1),
                                      encoding="utf-8")
        self.assert_refused("E_REGISTRY")
        original = original.replace('"id": 7,', '"id": 7, "id": 7,', 1)
        self.registry_path.write_text(original, encoding="utf-8")
        self.assert_refused("E_REGISTRY")

    def test_registry_bad_collections_unhashable_and_bool_ids_never_raise(self):
        for collection in ("wire_profiles", "schemas"):
            for value in (None, {}, 1, [None], [{"id": []}], [{"id": {}}],
                          [{"id": True}], [{"id": 7.0}], [{"id": "7"}]):
                with self.subTest(collection=collection, value=value):
                    changed = self.registry()
                    changed[collection] = value
                    self.write_registry(changed)
                    self.assert_refused()

    def test_registry_duplicate_ids_and_missing_new_entries_refuse(self):
        for collection, identity in (("wire_profiles", 7), ("schemas", 27), ("schemas", 28)):
            for duplicate in (False, True):
                changed = self.registry()
                entry = next(entry for entry in changed[collection] if entry["id"] == identity)
                if duplicate:
                    changed[collection].append(copy.deepcopy(entry))
                else:
                    changed[collection].remove(entry)
                self.write_registry(changed)
                self.assert_refused()

    def test_profile_name_and_status_cannot_change_or_disappear(self):
        for field in ("name", "status"):
            for remove in (False, True):
                changed = self.registry()
                entry = next(entry for entry in changed["wire_profiles"] if entry["id"] == 7)
                if remove:
                    del entry[field]
                else:
                    entry[field] = "changed"
                self.write_registry(changed)
                self.assert_refused("E_PROFILE_REGISTRY")

    def test_wire_major_does_not_accept_python_bool_integer_equality(self):
        for value in (True, 1.0, None, "1"):
            changed = self.registry()
            changed["wire_major"] = value
            self.write_registry(changed)
            with self.subTest(wire_major=value):
                self.assert_refused()

    def test_registry_new_schema_limits_and_authority_metadata_are_exact(self):
        for identity in (27, 28):
            for field in ("name", "cddl_rule", "max_bytes", "max_depth", "max_decoded_items",
                          "visibility", "lifecycle", "implementation"):
                changed = self.registry()
                next(entry for entry in changed["schemas"] if entry["id"] == identity)[field] = "changed"
                self.write_registry(changed)
                self.assert_refused(f"E_SCHEMA_REGISTRY_{identity}")

    def test_registry_numeric_limits_require_integers_not_equal_floats_or_bools(self):
        for identity in (27, 28):
            for field in ("max_bytes", "max_depth", "max_decoded_items"):
                original = self.registry()
                expected = next(entry for entry in original["schemas"] if entry["id"] == identity)[field]
                for value in (float(expected), True, None, str(expected)):
                    changed = copy.deepcopy(original)
                    next(entry for entry in changed["schemas"] if entry["id"] == identity)[field] = value
                    self.write_registry(changed)
                    with self.subTest(schema=identity, field=field, value=value):
                        self.assert_refused(f"E_SCHEMA_REGISTRY_{identity}")

    def test_registry_closed_flags_are_boolean_false_and_present(self):
        for field in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
            for wrong in (True, 0, None, "false"):
                with self.subTest(field=field, value=wrong):
                    changed = self.registry()
                    changed[field] = wrong
                    self.write_registry(changed)
                    self.assert_refused()
            changed = self.registry()
            del changed[field]
            self.write_registry(changed)
            self.assert_refused()

    def test_each_missing_artifact_and_empty_vectors_refuse(self):
        for name in ARTIFACTS:
            path = self.base / name
            path.unlink()
            self.assert_refused()
            path.write_bytes(self.contents[name])
        for path in (self.positive, self.negative):
            original = path.read_bytes()
            path.write_text("# no records\n", encoding="utf-8")
            self.assert_refused("E_VECTOR_COVERAGE")
            path.write_bytes(original)

    def test_artifact_size_and_invalid_utf8_refusals_do_not_raise(self):
        for name in ARTIFACTS:
            path = self.base / name
            for invalid in (b"x" * (MAX_ARTIFACT_BYTES + 1), b"\xff"):
                with self.subTest(artifact=name, size=len(invalid)):
                    path.write_bytes(invalid)
                    self.assert_refused()
            path.write_bytes(self.contents[name])

    def test_artifact_short_reads_do_not_accept_only_a_valid_prefix(self):
        real_read = oracle.os.read
        with mock.patch.object(oracle.os, "read", side_effect=lambda fd, size: real_read(fd, min(size, 7))):
            self.assertEqual(oracle._read(self.registry_path), self.contents["registry.v1.json"].decode())
        with mock.patch.object(oracle.os, "read", return_value=b""):
            self.assert_refused("E_REGISTRY")

    def test_artifact_growth_during_read_is_refused(self):
        real_read = oracle.os.read
        changed = False

        def grow_after_open(fd, size):
            nonlocal changed
            if not changed:
                changed = True
                with self.registry_path.open("ab") as output:
                    output.write(b" ")
            return real_read(fd, size)

        with mock.patch.object(oracle.os, "read", side_effect=grow_after_open):
            self.assert_refused("E_REGISTRY")

    @unittest.skipUnless(hasattr(oracle.os, "O_NOFOLLOW"), "no-follow opening unavailable")
    def test_symlink_and_directory_artifacts_are_refused(self):
        for name in ARTIFACTS:
            path = self.base / name
            target = path.with_name(path.name + ".fixture-target")
            target.write_bytes(self.contents[name])
            path.unlink()
            path.symlink_to(target)
            self.assert_refused()
            path.unlink()
            path.mkdir()
            self.assert_refused()
            path.rmdir()
            path.write_bytes(self.contents[name])

    def test_exact_new_and_reused_cddl_rules_cannot_change(self):
        original = self.contents["secure-text-v1.cddl"].decode()
        for rule in ("schema-recovery-payload-v2", "schema-recovery-transfer-chunk-v2",
                     "profile-recovery-v2-hpke-base-x25519-hkdf-sha256-aes128gcm",
                     "canonical-identity-history-v2", "recovery-payload-v2", "recovery-transfer-chunk-v2",
                     "schema-recovery-offer", "schema-recovery-selection", "recovery-offer-v1",
                     "profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm",
                     "canonical-device-role-credential-v1",
                     "recovery-selection-v1", "recovery-payload-item-v1",
                     "recovery-live-item-v1", "recovery-tombstone-item-v1",
                     "optional-owned-deletion-capability", "nonzero-b32", "nonzero-u64",
                     "expiry-bucket", "b32", "b64"):
            needle = "\n" + rule + " = "
            self.assertEqual(original.count(needle), 1, rule)
            self.cddl_path.write_text(original.replace(needle, needle + "null / ", 1), encoding="utf-8")
            with self.subTest(rule=rule):
                self.assert_refused("E_CDDL")

    def test_duplicate_new_and_reused_cddl_definitions_refuse(self):
        original = self.contents["secure-text-v1.cddl"].decode()
        for rule in ("schema-recovery-payload-v2", "schema-recovery-transfer-chunk-v2",
                     "recovery-selection-v1", "recovery-payload-item-v1"):
            self.cddl_path.write_text(original + f"\n{rule} = uint\n", encoding="utf-8")
            self.assert_refused("E_CDDL")

    def test_duplicate_vector_ids_across_and_within_files_refuse(self):
        positive = records(self.positive.read_text())
        self.positive.write_text(record_text(positive + [positive[0]]), encoding="utf-8")
        self.assert_refused("E_VECTOR_RECORD")
        self.positive.write_bytes(self.contents[f"vectors/{POSITIVE}"])
        negative = records(self.negative.read_text())
        negative[0]["vector"] = positive[0]["vector"]
        self.negative.write_text(record_text(negative), encoding="utf-8")
        self.assert_refused("E_VECTOR_RECORD")

    def test_required_vector_fields_and_duplicate_fields_refuse(self):
        original = records(self.positive.read_text())
        for field in ("vector", "schema", "expect", "segments"):
            changed = copy.deepcopy(original)
            del changed[0][field]
            self.positive.write_text(record_text(changed), encoding="utf-8")
            self.assert_refused()
        self.positive.write_text(record_text(original).replace("expect=accept", "expect=accept\nexpect=accept", 1),
                                 encoding="utf-8")
        self.assert_refused()

    def test_invalid_vector_ids_schema_encoding_and_forward_refs_refuse(self):
        original = records(self.positive.read_text())
        for field, wrong in (("vector", "bad name"), ("vector", "x" * 129), ("schema", "unknown"),
                             ("segments", "HEX(0)"), ("segments", "HEX(GG)"),
                             ("segments", "REF(unknown)"), ("segments", "REPEAT(ff,1000001)")):
            changed = copy.deepcopy(original)
            changed[0][field] = wrong
            self.positive.write_text(record_text(changed), encoding="utf-8")
            self.assert_refused()

    def test_negative_expectations_require_exact_nonempty_error_codes(self):
        original = records(self.negative.read_text())
        for wrong in ("accept", "reject:", "reject:PROFILE", "reject:E_NOT_A_REAL_CODE", "reject:E_PROFILE:extra"):
            changed = copy.deepcopy(original)
            for record in changed:
                record["expect"] = wrong
            self.negative.write_text(record_text(changed), encoding="utf-8")
            with self.subTest(expectation=wrong):
                self.assert_refused()

    def test_vector_record_count_has_an_exact_512_record_ceiling(self):
        original = records(self.positive.read_text())
        repeated = copy.deepcopy(original)
        while len(repeated) < 512:
            entry = dict(original[-1])
            entry["vector"] = f"BOUNDED-{len(repeated)}"
            entry["segments"] = "REF(DBR-CHUNK-POSITIVE-001)"
            repeated.append(entry)
        self.positive.write_text(record_text(repeated), encoding="utf-8")
        self.assertEqual(oracle.validate(self.root), [])
        entry = dict(repeated[-1])
        entry["vector"] = "ONE-TOO-MANY"
        repeated.append(entry)
        self.positive.write_text(record_text(repeated), encoding="utf-8")
        self.assert_refused()

    def test_expanded_vector_has_an_exact_one_megabyte_ceiling(self):
        original = records(self.negative.read_text())
        # A complete one-megabyte CBOR byte string is structurally a wrong root.
        # Its genuine E_INVALID_MAP result proves expansion did not stop early.
        prefix = head(2, 999_995).hex()
        extra = {"vector": "EXPANSION-BOUNDARY", "schema": "recovery-payload-v2",
                 "expect": "reject:E_INVALID_MAP",
                 "segments": f"HEX({prefix}),REPEAT(00,999995)"}
        self.negative.write_text(record_text(original + [extra]), encoding="utf-8")
        self.assertEqual(oracle.validate(self.root), [])
        extra["segments"] = f"HEX({prefix}),REPEAT(00,999996)"
        self.negative.write_text(record_text(original + [extra]), encoding="utf-8")
        self.assert_refused("E_VECTOR_ENCODING")

    def test_cli_unknown_argument_and_refusal_do_not_echo_fixture_content(self):
        self.registry_path.write_text("[", encoding="utf-8")
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            self.assertEqual(oracle.main(["--root", str(self.root)]), 1)
            self.assertEqual(oracle.main(["--unrecognized=synthetic-private-canary"]), 2)
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn("synthetic-private-canary", errors.getvalue())
        self.assertNotIn(str(self.root), errors.getvalue())


if __name__ == "__main__":
    unittest.main()
