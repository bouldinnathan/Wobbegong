"""Bounded, dependency-free structural-oracle tests; no crypto or child process."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import validate_device_bound_identity_wire as oracle
from scripts import validate_secure_identity_wire as legacy
from scripts.cbor_fixtures import head
from scripts.test_secure_identity_wire import cbor, genesis, role_credential


def transition(predecessor: int = 1, *, enroll: bool = False) -> dict:
    return {
        0: 25, 1: 6, 2: genesis()[2], 3: predecessor, 4: b"p" * 32,
        5: predecessor + 1, 6: b"d" * 32,
        7: {0: 1, 1: role_credential(50)} if enroll else {0: 2, 1: b"t" * 32},
        8: b"r" * 64, 9: b"a" * 64,
    }


def history(count: int = 1, *, enroll: bool = False) -> dict:
    return {
        0: 26, 1: 6, 2: genesis(),
        3: [transition(index + 1, enroll=enroll) for index in range(count)],
        4: count + 1, 5: b"h" * 32,
    }


def registry() -> dict:
    return {
        "package_version": "1.4.0-foundation",
        "wire_profiles": [{"id": 6, "name": "ed25519-device-and-recovery-v1", "status": "foundation"}],
        "schemas": [
            {"id": number, "name": name, "cddl_rule": name, "max_bytes": maximum,
             "max_depth": depth, "max_decoded_items": items, "lifecycle": "foundation",
             "visibility": "verified-contact",
             "implementation": "wobbegong-secure-identity-wire"}
            for number, (name, maximum, depth, items) in oracle.SCHEMAS.items()
        ],
        "production_enabled": False, "independent_codec_verified": False,
        "independent_security_review_complete": False,
    }


def definitions() -> str:
    return "\n".join((oracle.EXPECTED_CDDL, legacy.SHARED_CDDL_RULES,
                      *(legacy.ACTIVE_CDDL_RULES[number] for number in (15, 16, 17))))


def record(name: str, schema: int, data: bytes, expectation: str) -> str:
    return (f"vector={name}\nschema={oracle.SCHEMAS[schema][0]}\n"
            f"expect={expectation}\nsegments=HEX({data.hex()})\n\n")


def vector_files() -> tuple[str, str]:
    positive = record("TRANSITION", 25, cbor(transition()), "accept")
    positive += record("HISTORY", 26, cbor(history()), "accept")
    # The earlier-only reference is an actual exercised trailing-byte refusal.
    negative = ("vector=TRANSITION-TRAILING\nschema=device-transition-v3\n"
                "expect=reject:E_TRAILING_BYTES\nsegments=REF(TRANSITION),HEX(00)\n\n")
    wrong = history()
    wrong[1] = 4
    negative += record("HISTORY-PROFILE", 26, cbor(wrong), "reject:E_PROFILE")
    return positive, negative


class StructuralTests(unittest.TestCase):
    def test_both_new_schemas_and_all_actions_accept_structurally(self):
        for action in ({0: 1, 1: role_credential(50)}, {0: 2, 1: b"t" * 32},
                       {0: 3, 1: b"t" * 32, 2: 0}, {0: 3, 1: b"t" * 32, 2: 1}):
            value = transition()
            value[7] = action
            self.assertEqual(oracle.validate_bytes(cbor(value), 25), [])
        for count in (0, 1, 3):
            self.assertEqual(oracle.validate_bytes(cbor(history(count, enroll=True)), 26), [])

    def test_synthetic_signatures_and_hashes_do_not_claim_crypto_verification(self):
        value = history()
        value[3][0][8] = bytes(range(64))
        value[3][0][9] = bytes(reversed(range(64)))
        value[5] = b"z" * 32
        self.assertEqual(oracle.validate_bytes(cbor(value)), [])

    def test_every_nested_schema_and_profile_is_exact(self):
        paths = [((), 26, 6), ((2,), 16, 4), ((2, 5), 15, 4),
                 ((3, 0), 25, 6), ((3, 0, 7, 1), 15, 4)]
        for path, schema, profile in paths:
            for key, changed, expected in ((0, schema + 100, "E_SCHEMA_MISMATCH"),
                                            (1, profile + 100, "E_PROFILE")):
                with self.subTest(path=path, key=key):
                    value = history(enroll=True)
                    node = value
                    for index in path:
                        node = node[index]
                    node[key] = changed
                    self.assertIn(expected, oracle.validate_bytes(cbor(value), 26))

    def test_legacy_and_mixed_histories_cannot_be_reinterpreted(self):
        old_transition = transition()
        old_transition[0], old_transition[1] = 17, 4
        del old_transition[9]
        old_history = history()
        old_history[0], old_history[1] = 18, 4
        old_history[3] = [old_transition]
        for old in (old_transition, old_history):
            self.assertEqual(legacy.validate_bytes(cbor(old)), [])
            self.assertEqual(oracle.validate_bytes(cbor(old)), ["E_SCHEMA_UNSUPPORTED"])
        mixed = history()
        mixed[3] = [old_transition]
        self.assertIn("E_UNEXPECTED_KEY", oracle.validate_bytes(cbor(mixed)))
        for value, wrong_schema in ((transition(), 26), (history(), 25)):
            self.assertEqual(oracle.validate_bytes(cbor(value), wrong_schema), ["E_SCHEMA_MISMATCH"])

    def test_zero_lengths_role_reuse_and_invalid_action_fields(self):
        for field in (2, 4, 6, 8, 9):
            size = 64 if field in (8, 9) else 32
            for replacement in (bytes(size), b"x" * (size - 1), b"x" * (size + 1), 1):
                value = transition()
                value[field] = replacement
                self.assertTrue(oracle.validate_bytes(cbor(value)))
        actions = [{0: 0}, {0: 4, 1: b"t" * 32}, {0: 2, 1: bytes(32)},
                   {0: 3, 1: b"t" * 32, 2: 2}, {0: 1, 1: role_credential(50), 2: 1}]
        for action in actions:
            value = transition()
            value[7] = action
            self.assertTrue(oracle.validate_bytes(cbor(value)))
        value = history()
        value[2][3] = value[2][2]
        self.assertIn("E_ROLE_REUSE", oracle.validate_bytes(cbor(value)))
        value = history(enroll=True)
        value[3][0][7][1][4] = value[3][0][7][1][3]
        self.assertIn("E_ROLE_REUSE", oracle.validate_bytes(cbor(value)))

    def test_chain_root_generation_gap_and_current_generation_are_checked(self):
        for key, replacement in ((2, b"q" * 32), (3, 3), (5, 4)):
            value = history(2)
            value[3][1][key] = replacement
            self.assertTrue(oracle.validate_bytes(cbor(value)))
        for current in (0, 1, 3):
            value = history()
            value[4] = current
            self.assertIn("E_GENERATION_GAP", oracle.validate_bytes(cbor(value)))
        value = transition()
        value[3] = 0
        value[5] = 1
        self.assertIn("E_ZERO", oracle.validate_bytes(cbor(value)))
        value = transition((1 << 64) - 2)
        self.assertEqual(oracle.validate_bytes(cbor(value)), [])

    def test_missing_extra_duplicate_reordered_keys(self):
        for original in (transition(), history()):
            for key in original:
                value = dict(original)
                del value[key]
                self.assertTrue(oracle.validate_bytes(cbor(value)))
            value = dict(original)
            value[12345] = b"private-body"
            self.assertTrue(oracle.validate_bytes(cbor(value)))
        value = transition()
        duplicate = head(5, 11) + cbor(0) + cbor(25) + cbor(value)[1:]
        reordered = head(5, 10) + b"".join(cbor(key) + cbor(value[key]) for key in reversed(value))
        for data in (duplicate, reordered):
            self.assertIn("E_UNEXPECTED_KEY", oracle.validate_bytes(data))

    def test_noncanonical_trailing_truncation_and_unsupported_types(self):
        data = cbor(transition())
        # Canonical schema 25 uses uint8, not uint16.
        nonminimal = data.replace(b"\x00\x18\x19", b"\x00\x19\x00\x19", 1)
        self.assertIn("E_NONCANONICAL", oracle.validate_bytes(nonminimal))
        self.assertIn("E_TRAILING_BYTES", oracle.validate_bytes(data + b"\0"))
        self.assertIn("E_TRUNCATED", oracle.validate_bytes(data[:-1]))
        for data in (b"\xbf\xff", b"\xf4", b"\xf5", b"\xf6", b"\xc0\x00", b"\x20", b"\xf9\0\0"):
            self.assertTrue(oracle.validate_bytes(data))
        self.assertIn("E_UNEXPECTED_TYPE", oracle.validate_bytes(b"\xa1\x61x\x00"))

    def test_new_full_history_can_exceed_legacy_limit_without_changing_it(self):
        data = cbor(history(255, enroll=True))
        self.assertGreater(len(data), 131072)
        self.assertLessEqual(len(data), 147456)
        self.assertEqual(oracle.validate_bytes(data), [])
        self.assertEqual(legacy.MAX_BUFFER, 131072)
        self.assertEqual(legacy.MAX_VECTOR_BYTES, 131072)
        self.assertEqual(legacy.SCHEMAS[18][1], 131072)
        self.assertEqual(legacy.validate_bytes(data), ["E_BUFFER_LIMIT"])
        with mock.patch.object(legacy._Decoder, "__init__", side_effect=AssertionError("legacy initializer called")):
            self.assertEqual(oracle.validate_bytes(data), [])

    def test_exact_new_byte_limit_is_enforced_without_a_larger_caller_override(self):
        data = head(2, 147451) + b"x" * 147451
        self.assertEqual(len(data), 147456)
        self.assertEqual(oracle.decode_canonical(data).kind, "bytes")
        for bound in (147456, 999999):
            self.assertEqual(oracle.validate_bytes(data + b"x", max_bytes=bound), ["E_BUFFER_LIMIT"])
        value = transition(enroll=True)
        value[8] = b"x" * 1000
        self.assertIn("E_SCHEMA_LIMIT", oracle.validate_bytes(cbor(value)))

    def test_transition_cardinality_depth_and_total_item_limits(self):
        self.assertIn("E_ITEM_LIMIT", oracle.validate_bytes(cbor(history(256))))
        value = 0
        for _ in range(6):
            value = {0: value}
        self.assertIn("E_DEPTH_LIMIT", oracle.validate_bytes(cbor(value)))
        item_bound = cbor([0] * 16383)
        self.assertEqual(len(oracle.decode_canonical(item_bound).value), 16383)
        self.assertEqual(oracle.validate_bytes(cbor([0] * 16384), max_items=999999), ["E_ITEM_LIMIT"])
        largest = cbor(transition((1 << 64) - 2, enroll=True))
        self.assertEqual(len(largest), 552)
        self.assertEqual(oracle.validate_bytes(largest, max_items=43), [])
        self.assertIn("E_ITEM_LIMIT", oracle.validate_bytes(largest, max_items=42))

    def test_invalid_caller_limits_and_wrong_input_type_are_refused(self):
        data = cbor(transition())
        for name in ("max_bytes", "max_items"):
            for value in (-1, True, None, 1.5, "secret"):
                self.assertTrue(oracle.validate_bytes(data, **{name: value}))
        self.assertIn("E_BUFFER_LIMIT", oracle.validate_bytes(data, max_bytes=len(data) - 1))
        for value in (None, bytearray(data), "private body", 17):
            self.assertEqual(oracle.validate_bytes(value), ["E_UNEXPECTED_TYPE"])

    def test_error_codes_never_echo_content_or_map_keys(self):
        secret = "private-body-and-path-should-not-echo"
        value = transition()
        value[100000000] = secret.encode()
        for errors in (oracle.validate_bytes(cbor(value)), oracle.validate_bytes(b"\x7f")):
            self.assertTrue(errors)
            for error in errors:
                self.assertRegex(error, r"^E_[A-Z0-9_]+$")
                self.assertNotIn(secret, error)
                self.assertNotIn("100000000", error)


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.schemas = self.root / "docs/schemas/secure-v1"
        self.vectors = self.schemas / "vectors"
        self.vectors.mkdir(parents=True)
        self.registry_path = self.schemas / "registry.v1.json"
        self.cddl_path = self.schemas / "secure-text-v1.cddl"
        self.positive = self.vectors / "device-bound-positive-v1.txt"
        self.negative = self.vectors / "device-bound-negative-v1.txt"
        self.registry_path.write_text(json.dumps(registry()), encoding="utf-8")
        self.cddl_path.write_text(definitions(), encoding="utf-8")
        positive, negative = vector_files()
        self.positive.write_text(positive, encoding="utf-8")
        self.negative.write_text(negative, encoding="utf-8")

    def test_complete_artifact_set_passes_and_package_version_is_not_owned_here(self):
        self.assertEqual(oracle.validate(self.root), [])
        value = registry()
        value["package_version"] = "primary-governance-controls-this"
        self.registry_path.write_text(json.dumps(value), encoding="utf-8")
        self.assertEqual(oracle.validate(self.root), [])

    def test_each_missing_artifact_and_empty_vectors_refuse(self):
        for path in (self.registry_path, self.cddl_path, self.positive, self.negative):
            with self.subTest(artifact=path.name):
                original = path.read_bytes()
                path.unlink()
                self.assertIn("E_ARTIFACT_MISSING", oracle.validate(self.root))
                path.write_bytes(original)
        for path in (self.positive, self.negative):
            original = path.read_bytes()
            path.write_text("# pending vectors\n", encoding="utf-8")
            self.assertIn("E_VECTOR_COVERAGE", oracle.validate(self.root))
            path.write_bytes(original)

    def test_registry_limits_profile_names_and_false_gates_are_exact(self):
        original = registry()
        for index, field in ((0, "name"), (0, "max_bytes"), (0, "max_depth"),
                             (0, "max_decoded_items"), (1, "max_bytes"), (1, "max_depth"),
                             (1, "max_decoded_items"), (1, "implementation"), (1, "lifecycle"),
                             (1, "visibility")):
            changed = copy.deepcopy(original)
            changed["schemas"][index][field] = "changed"
            self.registry_path.write_text(json.dumps(changed), encoding="utf-8")
            self.assertIn("E_REGISTRY", oracle.validate(self.root))
        for field in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
            for wrong in (True, 0, None):
                changed = copy.deepcopy(original)
                changed[field] = wrong
                self.registry_path.write_text(json.dumps(changed), encoding="utf-8")
                self.assertIn("E_REGISTRY", oracle.validate(self.root))
        for field, wrong in (("id", True), ("name", "ed25519-v1"), ("status", "enabled")):
            changed = copy.deepcopy(original)
            changed["wire_profiles"][0][field] = wrong
            self.registry_path.write_text(json.dumps(changed), encoding="utf-8")
            self.assertIn("E_REGISTRY", oracle.validate(self.root))

    def test_registry_duplicate_ids_and_duplicate_json_fields_refuse(self):
        for category in ("schemas", "wire_profiles"):
            changed = registry()
            changed[category].append(changed[category][0])
            self.registry_path.write_text(json.dumps(changed), encoding="utf-8")
            self.assertIn("E_REGISTRY", oracle.validate(self.root))
        self.registry_path.write_text('{"production_enabled":false,"production_enabled":true}', encoding="utf-8")
        self.assertIn("E_ARTIFACT_INVALID", oracle.validate(self.root))

    def test_cddl_new_rules_and_embedded_legacy_dependencies_are_exact(self):
        original = definitions()
        for before, after in (("schema-device-transition-v3 = 25", "schema-device-transition-v3 = 17"),
                              ("profile-ed25519-device-and-recovery-v1 = 6", "profile-ed25519-device-and-recovery-v1 = 4"),
                              ("9: b64", "9: b32"), ("[*255 device-transition-v3]", "[*255 device-transition-v2]"),
                              ("5: device-role-credential-v1", "5: b32")):
            self.cddl_path.write_text(original.replace(before, after, 1), encoding="utf-8")
            self.assertIn("E_CDDL", oracle.validate(self.root))
        self.cddl_path.write_text(original + "\nschema-device-transition-v3 = 25\n", encoding="utf-8")
        self.assertIn("E_CDDL", oracle.validate(self.root))

    def test_vectors_need_concrete_nonempty_both_schema_coverage(self):
        positive, negative = vector_files()
        for path, contents in ((self.positive, record("ONLY25", 25, cbor(transition()), "accept")),
                               (self.negative, "vector=DECLARED\nschema=device-transition-v3\nexpect=reject:E_PROFILE\nmutation=description-only\n")):
            path.write_text(contents, encoding="utf-8")
            self.assertTrue(oracle.validate(self.root))
            self.positive.write_text(positive, encoding="utf-8")
            self.negative.write_text(negative, encoding="utf-8")

    def test_wrong_expected_result_and_negative_accept_are_refused(self):
        positive, negative = vector_files()
        for path, content in ((self.positive, positive.replace("expect=accept", "expect=accept-extra", 1)),
                              (self.negative, negative.replace("reject:E_TRAILING_BYTES", "reject:E_PROFILE", 1)),
                              (self.negative, negative.replace("reject:E_TRAILING_BYTES", "accept", 1))):
            path.write_text(content, encoding="utf-8")
            self.assertIn("E_VECTOR_RESULT", oracle.validate(self.root))
            self.positive.write_text(positive, encoding="utf-8")
            self.negative.write_text(negative, encoding="utf-8")

    def test_duplicate_ids_fields_unknown_refs_and_oversize_notation_refuse(self):
        positive, negative = vector_files()
        modifications = [
            positive + record("TRANSITION", 25, cbor(transition()), "accept"),
            positive.replace("expect=accept", "expect=accept\nexpect=accept", 1),
            positive.replace("schema=device-transition-v3", "schema=identity-history-v1", 1),
            "vector=BAD\nschema=device-transition-v3\nexpect=accept\nsegments=REF(FUTURE)\n",
            "vector=BIG\nschema=device-transition-v3\nexpect=accept\nsegments=REPEAT(ff,131073)\n",
        ]
        for contents in modifications:
            self.positive.write_text(contents, encoding="utf-8")
            self.assertTrue(oracle.validate(self.root))
        self.positive.write_text(positive, encoding="utf-8")
        self.negative.write_text(negative.replace("vector=TRANSITION-TRAILING", "vector=TRANSITION"), encoding="utf-8")
        self.assertIn("E_VECTOR_RECORD", oracle.validate(self.root))

    def test_artifact_bytes_and_record_counts_are_bounded(self):
        self.positive.write_bytes(b"x" * (oracle.MAX_ARTIFACT_BYTES + 1))
        self.assertIn("E_ARTIFACT_INVALID", oracle.validate(self.root))
        self.positive.write_text("vector=A\n" * (oracle.MAX_VECTOR_RECORDS + 1), encoding="utf-8")
        self.assertIn("E_ARTIFACT_INVALID", oracle.validate(self.root))

    def test_nonregular_and_symlink_artifacts_are_refused(self):
        original = self.positive.read_bytes()
        self.positive.unlink()
        self.positive.mkdir()
        self.assertTrue(oracle.validate(self.root))
        self.positive.rmdir()
        target = self.vectors / "synthetic-target.txt"
        target.write_bytes(original)
        if hasattr(oracle.os, "O_NOFOLLOW"):
            self.positive.symlink_to(target)
            self.assertIn("E_ARTIFACT_READ", oracle.validate(self.root))
            self.positive.unlink()
        self.positive.write_bytes(original)
        self.assertEqual(oracle.validate(self.root), [])

    def test_cli_success_refusal_and_unknown_argument_do_not_echo(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(oracle.main(["--root", str(self.root)]), 0)
        self.assertIn("signatures, hashes and authorization are not verified", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        secret = "private-path-content-marker"
        for args, expected in ((["--root", str(self.root / secret)], 1), (["--" + secret], 2)):
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(oracle.main(args), expected)
            self.assertEqual(stdout.getvalue(), "")
            self.assertNotIn(secret, stderr.getvalue())
            self.assertNotIn(str(self.root), stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
