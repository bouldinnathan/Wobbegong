#!/usr/bin/env python3
"""Hostile-input tests for the experimental projection bundle validator."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

from experimental_projection_validation import (  # noqa: E402
    BUNDLE_RELATIVE_PATH,
    MAX_SCHEMA_BYTES,
    REGISTRATIONS,
    validate_experimental_projection_bundle,
)


SOURCE_BUNDLE = ROOT / BUNDLE_RELATIVE_PATH
RELAY_OFFER = "relay-offer.experimental.schema.json"
WORK_MANIFEST = "work-unit-manifest.experimental.schema.json"


@contextmanager
def copied_repository() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as temporary:
        repository = Path(temporary)
        shutil.copytree(SOURCE_BUNDLE, repository / BUNDLE_RELATIVE_PATH)
        yield repository


def schema_path(repository: Path, filename: str = RELAY_OFFER) -> Path:
    return repository / BUNDLE_RELATIVE_PATH / filename


def read_schema(repository: Path, filename: str = RELAY_OFFER) -> dict[str, object]:
    return json.loads(schema_path(repository, filename).read_text(encoding="utf-8"))


def write_schema(
    repository: Path, schema: dict[str, object], filename: str = RELAY_OFFER
) -> None:
    schema_path(repository, filename).write_text(
        json.dumps(schema, indent=2) + "\n", encoding="utf-8"
    )


class ExperimentalProjectionValidationTests(unittest.TestCase):
    def assert_rejected(
        self, repository: Path, marker: str | None = None
    ) -> list[str]:
        errors = validate_experimental_projection_bundle(repository)
        self.assertTrue(errors, "hostile projection bundle was accepted")
        if marker is not None:
            self.assertTrue(
                any(marker in error for error in errors),
                f"expected error marker {marker!r}; got {errors!r}",
            )
        return errors

    def test_canonical_bundle_passes_shape_and_integrity_check(self) -> None:
        self.assertEqual(validate_experimental_projection_bundle(ROOT), [])
        self.assertEqual(len(REGISTRATIONS), 6)

    def test_rejects_missing_renamed_and_unknown_bundle_files(self) -> None:
        with copied_repository() as repository:
            schema_path(repository).rename(
                schema_path(repository, "relay-offer-renamed.experimental.schema.json")
            )
            errors = self.assert_rejected(repository, "missing registered bundle files")
            self.assertTrue(any("unknown bundle files" in error for error in errors))

        for filename, payload in (
            ("unregistered.experimental.schema.json", "{}\n"),
            ("notes.txt", "not part of the reviewed bundle\n"),
        ):
            with self.subTest(filename=filename), copied_repository() as repository:
                (repository / BUNDLE_RELATIVE_PATH / filename).write_text(
                    payload, encoding="utf-8"
                )
                self.assert_rejected(repository, "unknown bundle files")

    def test_rejects_symlinks_invalid_utf8_and_oversized_inputs(self) -> None:
        with copied_repository() as repository:
            target = schema_path(repository)
            source = target.read_text(encoding="utf-8")
            target.unlink()
            outside = repository / "outside.json"
            outside.write_text(source, encoding="utf-8")
            target.symlink_to(outside)
            self.assert_rejected(repository, "symbolic links")

        with copied_repository() as repository:
            schema_path(repository).write_bytes(b"{\xff}")
            self.assert_rejected(repository, "invalid start byte")

        with copied_repository() as repository:
            schema_path(repository).write_bytes(b" " * (MAX_SCHEMA_BYTES + 1))
            self.assert_rejected(repository, "limit is")

    def test_rejects_duplicate_nonfinite_float_deep_and_huge_numbers(self) -> None:
        mutations = (
            (
                "duplicate",
                lambda source: source.replace(
                    '  "title":', '  "title": "spoof",\n  "title":', 1
                ),
                "duplicate JSON object key",
            ),
            (
                "nan",
                lambda source: source.replace(
                    '  "type": "object",',
                    '  "nonfinite": NaN,\n  "type": "object",',
                    1,
                ),
                "non-standard JSON numeric constant",
            ),
            (
                "infinity",
                lambda source: source.replace(
                    '  "type": "object",',
                    '  "nonfinite": Infinity,\n  "type": "object",',
                    1,
                ),
                "non-standard JSON numeric constant",
            ),
            (
                "negative-infinity",
                lambda source: source.replace(
                    '  "type": "object",',
                    '  "nonfinite": -Infinity,\n  "type": "object",',
                    1,
                ),
                "non-standard JSON numeric constant",
            ),
            (
                "float",
                lambda source: source.replace('"minItems": 1', '"minItems": 1.0', 1),
                "floating-point JSON number",
            ),
            (
                "huge-integer",
                lambda source: source.replace(
                    '"maxItems": 3', '"maxItems": ' + "9" * 129, 1
                ),
                "128-digit limit",
            ),
        )
        for label, mutate, marker in mutations:
            with self.subTest(label=label), copied_repository() as repository:
                path = schema_path(repository)
                path.write_text(
                    mutate(path.read_text(encoding="utf-8")), encoding="utf-8"
                )
                self.assert_rejected(repository, marker)

        with copied_repository() as repository:
            schema_path(repository).write_text(
                "[" * 65 + "0" + "]" * 65, encoding="utf-8"
            )
            self.assert_rejected(repository, "nesting exceeds")

    def test_rejects_id_model_and_rust_source_binding_drift(self) -> None:
        cases = (
            (
                "id",
                lambda schema: schema.__setitem__(
                    "$id",
                    "https://wobbegong.invalid/experimental/"
                    "m0-json-projections/other/v0",
                ),
                "$id does not match",
            ),
            (
                "model-title",
                lambda schema: schema.__setitem__(
                    "title", "Published RelayOffer contract"
                ),
                "registered model",
            ),
            (
                "rust-source",
                lambda schema: schema["x-wobbegong-projection"].__setitem__(
                    "rust_source", "crates/spoof/src/lib.rs::RelayOffer"
                ),
                "rust_source does not match",
            ),
        )
        for label, mutate, marker in cases:
            with self.subTest(label=label), copied_repository() as repository:
                schema = read_schema(repository)
                mutate(schema)
                write_schema(repository, schema)
                self.assert_rejected(repository, marker)

        with copied_repository() as repository:
            first = schema_path(repository, RELAY_OFFER)
            second = schema_path(repository, WORK_MANIFEST)
            first_bytes, second_bytes = first.read_bytes(), second.read_bytes()
            first.write_bytes(second_bytes)
            second.write_bytes(first_bytes)
            self.assert_rejected(repository, "$id does not match")

    def test_rejects_quarantine_and_status_laundering(self) -> None:
        cases = (
            (
                "maturity",
                lambda schema: schema["x-wobbegong-projection"].__setitem__(
                    "maturity", "published_schema"
                ),
                "maturity must be exactly",
            ),
            (
                "true-flag",
                lambda schema: schema["x-wobbegong-projection"].__setitem__(
                    "normative_protocol", True
                ),
                "must be boolean false",
            ),
            (
                "integer-zero-flag",
                lambda schema: schema["x-wobbegong-projection"].__setitem__(
                    "wire_encoding", 0
                ),
                "must be boolean false",
            ),
            (
                "metadata-status",
                lambda schema: schema["x-wobbegong-projection"].__setitem__(
                    "status", "stable"
                ),
                "metadata keys do not match",
            ),
            (
                "top-level-status",
                lambda schema: schema.__setitem__("status", "published_schema"),
                "top-level schema keys do not match",
            ),
            (
                "comment-laundering",
                lambda schema: schema.__setitem__(
                    "$comment", "Stable normative protocol schema."
                ),
                "missing quarantine markers",
            ),
        )
        for label, mutate, marker in cases:
            with self.subTest(label=label), copied_repository() as repository:
                schema = read_schema(repository)
                mutate(schema)
                write_schema(repository, schema)
                self.assert_rejected(repository, marker)

    def test_rejects_platform_and_moratorium_drift(self) -> None:
        cases = (
            (
                "platform-order",
                ["linux-desktop", "android", "grapheneos-no-google", "apple"],
                ["crypto-economic", "workload-safety"],
                "platform_order",
            ),
            (
                "graphene-requires-google",
                ["linux-desktop", "grapheneos", "android", "apple"],
                ["crypto-economic", "workload-safety"],
                "platform_order",
            ),
            (
                "missing-economic-moratorium",
                ["linux-desktop", "grapheneos-no-google", "android", "apple"],
                ["workload-safety"],
                "moratoria must contain exactly",
            ),
            (
                "moratorium-order",
                ["linux-desktop", "grapheneos-no-google", "android", "apple"],
                ["workload-safety", "crypto-economic"],
                "moratoria must contain exactly",
            ),
        )
        for label, platforms, moratoria, marker in cases:
            with self.subTest(label=label), copied_repository() as repository:
                schema = read_schema(repository)
                metadata = schema["x-wobbegong-projection"]
                metadata["platform_order"] = platforms
                metadata["moratoria"] = moratoria
                write_schema(repository, schema)
                self.assert_rejected(repository, marker)

    def test_rejects_open_or_drifted_top_level_instance_shape(self) -> None:
        def remove_property(schema: dict[str, object]) -> None:
            schema["properties"].pop("privacy")

        def remove_required(schema: dict[str, object]) -> None:
            schema["required"].remove("privacy")

        def duplicate_required(schema: dict[str, object]) -> None:
            schema["required"].append("privacy")

        def add_definition(schema: dict[str, object]) -> None:
            schema["$defs"]["laundered_status"] = {"const": "stable"}

        cases = (
            (
                "wrong-type",
                lambda schema: schema.__setitem__("type", "array"),
                "instance type must be exactly",
            ),
            (
                "open-object",
                lambda schema: schema.__setitem__("additionalProperties", True),
                "additionalProperties must be boolean false",
            ),
            (
                "bool-as-int-closure",
                lambda schema: schema.__setitem__("additionalProperties", 0),
                "additionalProperties must be boolean false",
            ),
            ("missing-property", remove_property, "properties do not match"),
            ("missing-required", remove_required, "must be required"),
            ("duplicate-required", duplicate_required, "must not contain duplicates"),
            ("extra-definition", add_definition, "$defs do not match"),
        )
        for label, mutate, marker in cases:
            with self.subTest(label=label), copied_repository() as repository:
                schema = read_schema(repository)
                mutate(schema)
                write_schema(repository, schema)
                self.assert_rejected(repository, marker)

    def test_rejects_remote_path_trick_unresolved_and_scope_changing_refs(self) -> None:
        reference_cases = (
            "https://attacker.invalid/schema.json",
            "file:///etc/passwd",
            "../outside.schema.json",
            "#/../outside",
            "#/$defs/../outside",
            "#/$defs/nonzero_hex32/child",
            "#/$defs/%6eonzero_hex32",
            "#/$defs/missing_definition",
        )
        for reference in reference_cases:
            with self.subTest(reference=reference), copied_repository() as repository:
                schema = read_schema(repository)
                schema["properties"]["operator"]["$ref"] = reference
                write_schema(repository, schema)
                marker = (
                    "unresolved local"
                    if reference.endswith("missing_definition")
                    else "only simple local"
                )
                self.assert_rejected(repository, marker)

        cases = (
            (
                "dynamic-ref",
                lambda schema: schema["properties"]["operator"].__setitem__(
                    "$dynamicRef", "#/$defs/nonzero_hex32"
                ),
                "scope-changing reference",
            ),
            (
                "nested-id",
                lambda schema: schema["properties"]["operator"].__setitem__(
                    "$id", "https://attacker.invalid/base/"
                ),
                "nested $id",
            ),
            (
                "anchor",
                lambda schema: schema["$defs"]["nonzero_hex32"].__setitem__(
                    "$anchor", "redirect"
                ),
                "anchors are outside",
            ),
        )
        for label, mutate, marker in cases:
            with self.subTest(label=label), copied_repository() as repository:
                schema = read_schema(repository)
                mutate(schema)
                write_schema(repository, schema)
                self.assert_rejected(repository, marker)

    def test_rejects_boolean_in_numeric_schema_keyword(self) -> None:
        with copied_repository() as repository:
            schema = read_schema(repository)
            schema["properties"]["lanes"]["maxItems"] = True
            write_schema(repository, schema)
            self.assert_rejected(repository, "never a boolean")

        with copied_repository() as repository:
            schema = read_schema(repository)
            schema["properties"]["lanes"]["uniqueItems"] = 1
            write_schema(repository, schema)
            self.assert_rejected(repository, "never an integer")

        with copied_repository() as repository:
            schema = read_schema(repository, WORK_MANIFEST)
            schema["properties"]["max_copies"]["const"] = True
            write_schema(repository, schema, WORK_MANIFEST)
            self.assert_rejected(repository, "never boolean true")


if __name__ == "__main__":
    unittest.main()
