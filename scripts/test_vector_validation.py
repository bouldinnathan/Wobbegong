#!/usr/bin/env python3
"""Hostile-input regression tests for the offline vector validator."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

from vector_validation import (  # noqa: E402
    MAX_JSON_DEPTH,
    strict_json_loads,
    validate_repository_vectors,
)


class StrictVectorJsonTests(unittest.TestCase):
    def test_rejects_duplicate_nonfinite_float_and_oversized_integer(self) -> None:
        payloads = (
            '{"a": 1, "a": 2}',
            '{"a": NaN}',
            '{"a": Infinity}',
            '{"a": -Infinity}',
            '{"a": 1.0}',
            '{"a": 100000000000000000000}',
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    strict_json_loads(payload)

    def test_rejects_excessive_depth_without_counting_string_brackets(self) -> None:
        self.assertEqual(strict_json_loads('{"text": "[[[{{{"}'), {"text": "[[[{{{"})
        strict_json_loads("[" * MAX_JSON_DEPTH + "0" + "]" * MAX_JSON_DEPTH)
        with self.assertRaisesRegex(ValueError, "nesting"):
            strict_json_loads(
                "[" * (MAX_JSON_DEPTH + 1) + "0" + "]" * (MAX_JSON_DEPTH + 1)
            )


class RepositoryVectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        for relative in (
            "schemas/registry.v1.json",
            "crates/federation-recycling/src/codec.rs",
            "crates/federation-recycling/tests/language_neutral_vectors.rs",
        ):
            source = ROOT / relative
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        shutil.copytree(ROOT / "test-vectors", self.root / "test-vectors")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @property
    def registry_path(self) -> Path:
        return self.root / "test-vectors/registry.v1.json"

    @property
    def artifact_path(self) -> Path:
        return (
            self.root
            / "test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json"
        )

    @property
    def schema_registry_path(self) -> Path:
        return self.root / "schemas/registry.v1.json"

    def load(self, path: Path) -> dict[str, object]:
        value = json.loads(path.read_text(encoding="utf-8"))
        self.assertIsInstance(value, dict)
        return value

    def write(self, path: Path, value: object) -> None:
        path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")

    def sync_artifact_hash(self) -> None:
        registry = self.load(self.registry_path)
        sets = registry["sets"]
        self.assertIsInstance(sets, list)
        vector_set = sets[0]
        self.assertIsInstance(vector_set, dict)
        vector_set["artifact_sha256"] = hashlib.sha256(
            self.artifact_path.read_bytes()
        ).hexdigest()
        self.write(self.registry_path, registry)

    def mutate_artifact(self, change: object) -> None:
        artifact = self.load(self.artifact_path)
        self.assertTrue(callable(change))
        change(artifact)  # type: ignore[operator]
        self.write(self.artifact_path, artifact)
        self.sync_artifact_hash()

    def errors(self) -> list[str]:
        errors, _ = validate_repository_vectors(self.root)
        return errors

    def assert_error(self, fragment: str) -> None:
        errors = self.errors()
        self.assertTrue(
            any(fragment in error for error in errors),
            f"missing {fragment!r} in:\n" + "\n".join(errors),
        )

    def test_committed_fixture_passes_independent_model(self) -> None:
        errors, summary = validate_repository_vectors(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(summary.vector_sets, 1)
        self.assertEqual(summary.positive_cases, 4)
        self.assertEqual(summary.negative_cases, 5)

    def test_registry_rejects_duplicate_nonfinite_and_extra_keys(self) -> None:
        original = self.registry_path.read_text(encoding="utf-8")
        cases = (
            original.replace('  "version": 1,', '  "version": 1,\n  "version": 1,', 1),
            original.replace('  "version": 1,', '  "version": NaN,', 1),
            original.replace('  "version": 1,', '  "version": 1,\n  "surprise": 1,', 1),
        )
        for payload in cases:
            with self.subTest(payload=payload[:120]):
                self.registry_path.write_text(payload, encoding="utf-8")
                self.assertTrue(self.errors())
                self.registry_path.write_text(original, encoding="utf-8")

    def test_bool_is_not_an_integer(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[0], dict)
            cases[0]["input_length"] = True

        self.mutate_artifact(change)
        self.assert_error("input_length must be a nonnegative integer")

    def test_rejects_non_ascii_id_and_enum(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list)
            positive = cases[0]
            negative = cases[-1]
            assert isinstance(positive, dict) and isinstance(negative, dict)
            positive["id"] = "r\u00e9ward"
            expected = negative["expected"]
            assert isinstance(expected, dict)
            expected["error_code"] = "n\u00f6n_canonical"

        self.mutate_artifact(change)
        errors = self.errors()
        self.assertTrue(any("canonical ASCII value" in error for error in errors))

    def test_rejects_path_traversal_and_symlinks(self) -> None:
        registry = self.load(self.registry_path)
        sets = registry["sets"]
        assert isinstance(sets, list) and isinstance(sets[0], dict)
        sets[0]["artifact"] = "../schemas/registry.v1.json"
        self.write(self.registry_path, registry)
        self.assert_error("not a canonical relative path")

        registry = self.load(ROOT / "test-vectors/registry.v1.json")
        self.write(self.registry_path, registry)
        real_artifact = self.artifact_path.with_name("real-vector.json")
        self.artifact_path.rename(real_artifact)
        self.artifact_path.symlink_to(real_artifact.name)
        self.assert_error("must not traverse a symbolic link")

    def test_rejects_artifact_hash_drift_and_unregistered_file(self) -> None:
        registry = self.load(self.registry_path)
        sets = registry["sets"]
        assert isinstance(sets, list) and isinstance(sets[0], dict)
        sets[0]["artifact_sha256"] = "0" * 64
        self.write(self.registry_path, registry)
        self.assert_error("does not match committed bytes")

        self.write(self.registry_path, self.load(ROOT / "test-vectors/registry.v1.json"))
        extra = self.root / "test-vectors/unregistered.json"
        extra.write_text("{}\n", encoding="utf-8")
        self.assert_error("contains unregistered files")

    def test_rejects_uppercase_odd_hex_length_and_hash_mismatch(self) -> None:
        def uppercase(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[0], dict)
            cases[0]["input_hex"] = str(cases[0]["input_hex"]).upper()

        self.mutate_artifact(uppercase)
        self.assert_error("lowercase, even-length hexadecimal")

        shutil.copy2(
            ROOT
            / "test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json",
            self.artifact_path,
        )

        def odd(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[0], dict)
            cases[0]["input_hex"] = str(cases[0]["input_hex"])[:-1]

        self.mutate_artifact(odd)
        self.assert_error("lowercase, even-length hexadecimal")

        shutil.copy2(
            ROOT
            / "test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json",
            self.artifact_path,
        )

        def bad_hash(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[0], dict)
            cases[0]["input_sha256"] = "0" * 64

        self.mutate_artifact(bad_hash)
        self.assert_error("input_sha256 does not match input_hex")

    def test_rejects_duplicate_case_ids(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list)
            assert isinstance(cases[0], dict) and isinstance(cases[1], dict)
            cases[1]["id"] = cases[0]["id"]

        self.mutate_artifact(change)
        self.assert_error("is duplicated")

    def test_rejects_false_mutation_and_declared_error(self) -> None:
        def bad_mutation(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[4], dict)
            mutation = cases[4]["mutation"]
            assert isinstance(mutation, dict)
            mutation["offset"] = 1

        self.mutate_artifact(bad_mutation)
        self.assert_error("mutation does not reconstruct input_hex")

        shutil.copy2(
            ROOT
            / "test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json",
            self.artifact_path,
        )

        def bad_error(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[4], dict)
            expected = cases[4]["expected"]
            assert isinstance(expected, dict)
            expected["error_code"] = "unknown_kind"
            expected["rust_error"] = "UnknownKind"

        self.mutate_artifact(bad_error)
        self.assert_error("independently classified")

    def test_rejects_source_bytes_disagreement(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[0], dict)
            source = cases[0]["source"]
            assert isinstance(source, dict)
            source["units_decimal"] = "4"

        self.mutate_artifact(change)
        self.assert_error("does not independently encode to input_hex")

    def test_rejects_equal_fixed_field_sentinels(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            cases = artifact["cases"]
            assert isinstance(cases, list) and isinstance(cases[0], dict)
            source = cases[0]["source"]
            assert isinstance(source, dict)
            randomness = source["randomness"]
            expected_state = source["expected_state"]
            assert isinstance(randomness, dict) and isinstance(expected_state, dict)
            randomness["randomness_id_hex"] = source["source_id_hex"]
            expected_state["root_hex"] = source["source_id_hex"]

        self.mutate_artifact(change)
        self.assert_error("fixed 32-byte source fields must be pairwise distinct")

    def test_rejects_quarantine_or_moratorium_relaxation(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            artifact["legacy_fixture"] = False
            artifact["value_bearing"] = True
            artifact["promotion_allowed"] = True
            moratoria = artifact["moratoria"]
            assert isinstance(moratoria, dict)
            moratoria["crypto_economic"] = False

        self.mutate_artifact(change)
        errors = self.errors()
        for field in (
            "legacy_fixture",
            "value_bearing",
            "promotion_allowed",
            "moratoria.crypto_economic",
        ):
            with self.subTest(field=field):
                self.assertTrue(any(field in error for error in errors))

    def test_rejects_schema_registry_count_or_status_change(self) -> None:
        registry = self.load(self.schema_registry_path)
        registry["entry_count"] = 106
        self.write(self.schema_registry_path, registry)
        self.assert_error("retain exactly 107")

        registry = self.load(ROOT / "schemas/registry.v1.json")
        entries = registry["entries"]
        assert isinstance(entries, list) and isinstance(entries[0], dict)
        entries[0]["status"] = "absent"
        self.write(self.schema_registry_path, registry)
        self.assert_error("schema statuses changed")

    def test_reference_model_requires_artifact_bound_rust_cross_check(self) -> None:
        registry = self.load(self.registry_path)
        sets = registry["sets"]
        assert isinstance(sets, list) and isinstance(sets[0], dict)
        sets[0]["cross_check"] = "../outside.rs"
        self.write(self.registry_path, registry)
        self.assert_error("not a canonical relative path")

        self.write(self.registry_path, self.load(ROOT / "test-vectors/registry.v1.json"))
        cross_check = (
            self.root
            / "crates/federation-recycling/tests/language_neutral_vectors.rs"
        )
        cross_check.write_text("#[test]\nfn empty() {}\n", encoding="utf-8")
        self.assert_error("not an executable artifact-bound Rust cross-check")

        spoof = """
// #[test] fn positive_language_neutral_vectors_match_the_public_codec() {
//     decode_canonical(); encode_canonical();
// }
// #[test] fn negative_language_neutral_vectors_match_typed_errors_and_mutations() {}
// include_str!("../../../test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json");
fn harmless() {}
"""
        cross_check.write_text(spoof, encoding="utf-8")
        self.assert_error("not an executable artifact-bound Rust cross-check")

    def test_rejects_codec_layout_drift(self) -> None:
        def change(artifact: dict[str, object]) -> None:
            encoding = artifact["encoding"]
            assert isinstance(encoding, dict)
            encoding["maximum_evidence_bytes"] = 65_535

        self.mutate_artifact(change)
        self.assert_error("maximum_evidence_bytes must be exactly 65536")


if __name__ == "__main__":
    unittest.main()
