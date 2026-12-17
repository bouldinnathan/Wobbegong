#!/usr/bin/env python3
"""Regression tests for the master-plan documentation traceability ledger."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
LEDGER_PATH = ROOT / "docs/master-requirement-traceability.v1.json"
SCHEMA_PATH = ROOT / "docs/master-requirement-traceability.schema.v1.json"
sys.path.insert(0, str(SCRIPTS))

from validate_phase0_gate_matrix import load_json  # noqa: E402
import validate_master_requirement_traceability as traceability  # noqa: E402
from validate_master_requirement_traceability import (  # noqa: E402
    EXPECTED_IDS,
    EXPECTED_ROWS,
    validate_ledger,
    validate_schema_projection,
)


class MasterRequirementTraceabilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ledger, cls.ledger_digest = load_json(LEDGER_PATH)
        cls.schema, cls.schema_digest = load_json(SCHEMA_PATH)
        errors = validate_ledger(cls.ledger)
        if errors:
            raise AssertionError(f"canonical ledger is invalid: {errors}")

    def assert_rejected(self, document: dict, fragment: str) -> None:
        errors = validate_ledger(document)
        self.assertTrue(errors)
        self.assertTrue(
            any(fragment in error for error in errors),
            f"missing {fragment!r} in {errors!r}",
        )

    def test_canonical_ledger_has_complete_documentation_coverage_only(self) -> None:
        self.assertEqual(validate_ledger(self.ledger), [])
        self.assertEqual(len(self.ledger["requirements"]), 56)
        self.assertEqual(
            [item["id"] for item in self.ledger["requirements"]],
            list(EXPECTED_IDS),
        )
        self.assertEqual(self.ledger["aggregate"]["documentation_covered_count"], 56)
        self.assertEqual(self.ledger["aggregate"]["delivery_complete_count"], 0)
        self.assertEqual(
            self.ledger["aggregate"]["delivery_status_counts"],
            {
                "environment_blocked": 0,
                "moratorium_gated": 2,
                "open": 36,
                "owner_decision": 1,
                "partial_synthetic": 7,
                "present_documentary": 10,
            },
        )
        self.assertTrue(
            all(
                item["documentation_coverage"] == "covered"
                for item in self.ledger["requirements"]
            )
        )
        self.assertEqual(len(self.ledger_digest), 64)

    def test_inventory_covers_all_numbered_sections(self) -> None:
        sections = {
            int(item_id[len("section") : len("section") + 2])
            for item_id in EXPECTED_IDS
            if item_id.startswith("section")
        }
        self.assertEqual(sections, set(range(1, 23)))
        self.assertEqual(len(EXPECTED_ROWS), 56)

    def test_checked_schema_projection_is_aligned(self) -> None:
        self.assertEqual(validate_schema_projection(self.schema), [])
        self.assertEqual(len(self.schema_digest), 64)

    def test_cli_reports_coverage_without_delivery_completion(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [sys.executable, "scripts/validate_master_requirement_traceability.py"],
            cwd=ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["documentation_covered_count"], 56)
        self.assertEqual(payload["delivery_complete_count"], 0)
        self.assertFalse(payload["later_platform_implementation_authorized"])

    def test_top_level_fields_are_closed_and_required(self) -> None:
        missing = copy.deepcopy(self.ledger)
        del missing["authority"]
        self.assert_rejected(missing, "missing keys")
        extra = copy.deepcopy(self.ledger)
        extra["release_ready"] = True
        self.assert_rejected(extra, "unknown keys")
        wrong_type = copy.deepcopy(self.ledger)
        wrong_type["contract_version"] = True
        self.assert_rejected(wrong_type, "contract_version")
        overstated_binding = copy.deepcopy(self.ledger)
        overstated_binding["evidence_binding"] = "content-hashed"
        self.assert_rejected(overstated_binding, "evidence_binding")

    def test_source_digest_is_bound_to_the_current_master(self) -> None:
        document = copy.deepcopy(self.ledger)
        document["source_sha256"] = "0" * 64
        self.assert_rejected(document, "does not match")

    def test_ids_and_order_are_frozen(self) -> None:
        for mutate in (
            lambda rows: rows.pop(),
            lambda rows: rows.reverse(),
            lambda rows: rows.__setitem__(1, copy.deepcopy(rows[0])),
        ):
            document = copy.deepcopy(self.ledger)
            mutate(document["requirements"])
            with self.subTest(count=len(document["requirements"])):
                self.assert_rejected(document, "requirement IDs")

    def test_source_heading_mapping_is_frozen_and_present(self) -> None:
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["source_heading"] = "Working method"
        self.assert_rejected(document, "frozen source mapping")
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["source_heading"] = "Missing heading"
        errors = validate_ledger(document)
        self.assertTrue(any("absent from MASTER" in error for error in errors))
        source_sha = self.ledger["source_sha256"]
        with mock.patch.object(
            traceability,
            "_read_source",
            return_value=(
                traceability.EXPECTED_MASTER_HEADING_SEQUENCE
                + ("23. Unmapped addition",),
                source_sha,
            ),
        ):
            self.assert_rejected(self.ledger, "heading inventory changed")
        document = copy.deepcopy(self.ledger)
        document["parent_scope_bindings"][0]["child_count"] = 5
        self.assert_rejected(document, "parent scope bindings")

    def test_artifact_paths_must_exist_and_stay_in_repository(self) -> None:
        for path, fragment in (
            ("docs/DOES_NOT_EXIST.md", "does not exist"),
            ("../outside.md", "normalized repository-relative"),
            ("/etc/passwd", "normalized repository-relative"),
            ("docs\\README.md", "backslash"),
            ("docs//README.md", "normalized repository-relative"),
            ("docs/./README.md", "normalized repository-relative"),
            ("./docs/README.md", "normalized repository-relative"),
            ("docs/README.md\x00ignored", "NUL byte"),
        ):
            document = copy.deepcopy(self.ledger)
            document["requirements"][0]["documentation_evidence"][0] = path
            with self.subTest(path=path):
                self.assert_rejected(document, fragment)
        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)
            real = temporary_root / "real"
            real.mkdir()
            (real / "evidence.md").write_text("evidence\n", encoding="utf-8")
            (temporary_root / "empty.md").write_bytes(b"")
            (temporary_root / "link").symlink_to(real, target_is_directory=True)
            with mock.patch.object(traceability, "ROOT", temporary_root):
                error = traceability._validate_artifact("link/evidence.md")
                empty_error = traceability._validate_artifact("empty.md")
            self.assertIsNotNone(error)
            self.assertIn("symlink component", error)
            self.assertIsNotNone(empty_error)
            self.assertIn("nonempty regular", empty_error)

    def test_duplicate_artifact_paths_are_rejected(self) -> None:
        document = copy.deepcopy(self.ledger)
        evidence = document["requirements"][0]["documentation_evidence"]
        evidence.append(evidence[0])
        self.assert_rejected(document, "duplicate paths")
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["documentation_evidence"] = [[]]
        self.assert_rejected(document, "paths must all be strings")

    def test_aggregate_cannot_promote_product_or_later_platform(self) -> None:
        for field, value in (
            ("delivery_complete_count", 1),
            ("active_native_stage", "grapheneos_no_google"),
            ("later_platform_implementation_authorized", True),
            ("documentation_covered_count", 55),
            (
                "delivery_status_counts",
                {
                    "environment_blocked": 0,
                    "moratorium_gated": 2,
                    "open": 35,
                    "owner_decision": 1,
                    "partial_synthetic": 7,
                    "present_documentary": 11,
                },
            ),
        ):
            document = copy.deepcopy(self.ledger)
            document["aggregate"][field] = value
            with self.subTest(field=field):
                self.assert_rejected(document, "aggregate")
        exact_type_mutations = (
            lambda aggregate: aggregate.__setitem__("delivery_complete_count", False),
            lambda aggregate: aggregate.__setitem__(
                "later_platform_implementation_authorized", 0
            ),
            lambda aggregate: aggregate["delivery_status_counts"].__setitem__(
                "environment_blocked", False
            ),
            lambda aggregate: aggregate["delivery_status_counts"].__setitem__(
                "owner_decision", True
            ),
        )
        for mutate in exact_type_mutations:
            document = copy.deepcopy(self.ledger)
            mutate(document["aggregate"])
            with self.subTest(type_mutation=mutate):
                self.assert_rejected(document, "aggregate")

    def test_platform_order_is_exact(self) -> None:
        document = copy.deepcopy(self.ledger)
        document["platform_order"][1:3] = ["broader_android", "grapheneos_no_google"]
        self.assert_rejected(document, "platform_order")

    def test_two_moratoria_remain_active_and_independent(self) -> None:
        for mutate in (
            lambda values: values.pop(),
            lambda values: values[0].__setitem__("status", "lifted"),
            lambda values: values[1].__setitem__("independent_from", "none"),
            lambda values: values.reverse(),
        ):
            document = copy.deepcopy(self.ledger)
            mutate(document["moratoria"])
            self.assert_rejected(document, "moratoria")

    def test_documentation_coverage_cannot_hide_an_untracked_gap(self) -> None:
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["documentation_coverage"] = "partial"
        self.assert_rejected(document, "untracked gap")

    def test_status_cannot_launder_a_broader_claim(self) -> None:
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["claim_permitted"] = "blocker-status-only"
        self.assert_rejected(document, "launders")
        document = copy.deepcopy(self.ledger)
        row = document["requirements"][5]
        row["requirement_family"] = "x"
        row["documentation_evidence"] = ["Cargo.lock"]
        row["delivery_status"] = "present/documentary"
        row["blocker_class"] = "implementation"
        row["claim_permitted"] = "documentary-presence-only"
        row["next_gate"] = "x"
        self.assert_rejected(document, "row semantics")

    def test_status_requires_a_consistent_blocker_class(self) -> None:
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["blocker_class"] = "moratorium"
        self.assert_rejected(document, "inconsistent")
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["delivery_status"] = []
        self.assert_rejected(document, "closed vocabulary")
        document = copy.deepcopy(self.ledger)
        document["requirements"][0]["blocker_class"] = []
        self.assert_rejected(document, "inconsistent")

    def test_requirement_entries_are_closed(self) -> None:
        missing = copy.deepcopy(self.ledger)
        del missing["requirements"][0]["next_gate"]
        self.assert_rejected(missing, "missing keys")
        extra = copy.deepcopy(self.ledger)
        extra["requirements"][0]["product_complete"] = True
        self.assert_rejected(extra, "unknown keys")

    def test_schema_cannot_relax_count_or_completion(self) -> None:
        for key, value in (
            ("requirement_group_count", 55),
            ("delivery_complete_count", 1),
            ("active_native_stage", "grapheneos_no_google"),
        ):
            schema = copy.deepcopy(self.schema)
            schema["properties"]["aggregate"]["properties"][key]["const"] = value
            errors = validate_schema_projection(schema)
            with self.subTest(key=key):
                self.assertTrue(errors)
                self.assertTrue(any("schema semantics" in error for error in errors))

    def test_schema_keeps_top_level_and_entries_closed(self) -> None:
        schema = copy.deepcopy(self.schema)
        schema["additionalProperties"] = True
        self.assertTrue(validate_schema_projection(schema))
        schema = copy.deepcopy(self.schema)
        schema["$defs"]["requirement"]["additionalProperties"] = True
        self.assertTrue(validate_schema_projection(schema))
        mutations = (
            lambda value: value["$defs"]["cryptoMoratorium"]["properties"][
                "status"
            ].__setitem__("const", "lifted"),
            lambda value: value["properties"].__setitem__(
                "moratoria", {"type": "array"}
            ),
            lambda value: value["$defs"]["requirement"]["properties"][
                "blocker_class"
            ]["enum"].append("none"),
            lambda value: value["$defs"]["requirement"]["properties"]["id"].__setitem__(
                "pattern", ".*"
            ),
            lambda value: value["$defs"]["requirement"]["properties"][
                "documentation_evidence"
            ].__setitem__("items", {"type": "string"}),
            lambda value: value["properties"].__setitem__(
                "authority", {"type": "string"}
            ),
        )
        for mutate in mutations:
            schema = copy.deepcopy(self.schema)
            mutate(schema)
            with self.subTest(mutation=mutate):
                errors = validate_schema_projection(schema)
                self.assertTrue(errors)
                self.assertTrue(any("schema semantics" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
