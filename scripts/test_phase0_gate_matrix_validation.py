#!/usr/bin/env python3
"""Regression tests for the machine-readable Phase-0 gate matrix."""

from __future__ import annotations

import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
MATRIX_PATH = ROOT / "docs/phase0-gate-matrix.v1.json"
SCHEMA_PATH = ROOT / "docs/phase0-gate-matrix.schema.v1.json"
sys.path.insert(0, str(SCRIPTS))

from validate_phase0_gate_matrix import (  # noqa: E402
    EXPECTED_GATE_IDS,
    ValidationFailure,
    load_json,
    load_json_bytes,
    validate_matrix,
    validate_schema_projection,
)


class Phase0GateMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.matrix, cls.matrix_digest = load_json(MATRIX_PATH)
        cls.schema, cls.schema_digest = load_json(SCHEMA_PATH)
        baseline_errors = validate_matrix(cls.matrix)
        if baseline_errors:
            raise AssertionError(f"canonical matrix is invalid: {baseline_errors}")

    def assert_rejected(self, document: dict, fragment: str) -> None:
        errors = validate_matrix(document)
        self.assertTrue(errors)
        self.assertTrue(
            any(fragment in error for error in errors),
            f"missing {fragment!r} in {errors!r}",
        )

    def test_canonical_matrix_is_valid_and_has_stable_shape(self) -> None:
        self.assertEqual(validate_matrix(self.matrix), [])
        self.assertEqual(len(self.matrix["gates"]), 31)
        self.assertEqual(
            [gate["gate_id"] for gate in self.matrix["gates"]],
            EXPECTED_GATE_IDS,
        )
        self.assertEqual(
            self.matrix["status_overlays"],
            [{"gate_id": "linux.packaging_and_updates", "status": "open"}],
        )
        self.assertEqual(len(self.matrix_digest), 64)

    def test_checked_schema_projection_is_aligned(self) -> None:
        self.assertEqual(validate_schema_projection(self.schema), [])
        self.assertEqual(len(self.schema_digest), 64)

    def test_cli_reports_validation_not_phase0_pass(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        result = subprocess.run(
            [
                sys.executable,
                "scripts/validate_phase0_gate_matrix.py",
                "docs/phase0-gate-matrix.v1.json",
            ],
            cwd=ROOT,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"aggregate_pass_count":0', result.stdout)
        self.assertIn('"passed":true', result.stdout)
        self.assertIn('"phase0_exit_passed":false', result.stdout)

    def test_strict_loader_rejects_duplicate_and_nonfinite_values(self) -> None:
        for payload in (
            b'{"a":1,"a":2}\n',
            b'{"a":NaN}\n',
            b'{"a":Infinity}\n',
            b'{"a":-Infinity}\n',
            b'{"a":"\\ud800"}\n',
            b'{"a":9223372036854775808}\n',
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationFailure):
                    load_json_bytes(payload)

    def test_strict_loader_requires_lf_and_bounded_input(self) -> None:
        for payload in (b'{"a":1}', b'{"a":1}\r\n', b""):
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationFailure):
                    load_json_bytes(payload)
        with self.assertRaises(ValidationFailure):
            load_json_bytes(b" " * (512 * 1024 + 1))

    def test_strict_loader_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / "source.json"
            source.write_bytes(b'{"a":1}\n')
            link = directory / "link.json"
            link.symlink_to(source)
            with self.assertRaises(ValidationFailure):
                load_json(link)

    def test_top_level_fields_are_closed_and_required(self) -> None:
        missing = copy.deepcopy(self.matrix)
        del missing["repository_context"]
        self.assert_rejected(missing, "missing keys")
        extra = copy.deepcopy(self.matrix)
        extra["surprise"] = False
        self.assert_rejected(extra, "unknown keys")

    def test_gate_ids_must_exactly_match_sorted_prose_rows(self) -> None:
        for mutate in (
            lambda gates: gates.pop(),
            lambda gates: gates.reverse(),
            lambda gates: gates.__setitem__(1, copy.deepcopy(gates[0])),
        ):
            document = copy.deepcopy(self.matrix)
            mutate(document["gates"])
            with self.subTest(count=len(document["gates"])):
                self.assert_rejected(document, "gate IDs must exactly match")

    def test_aggregate_pass_count_cannot_be_promoted(self) -> None:
        document = copy.deepcopy(self.matrix)
        document["aggregate"]["aggregate_pass_count"] = 1
        document["aggregate"]["phase0_exit_passed"] = True
        self.assert_rejected(document, "aggregate")

    def test_gate_status_cannot_be_promoted_to_pass(self) -> None:
        document = copy.deepcopy(self.matrix)
        document["gates"][0]["status"] = "pass"
        document["gates"][0]["blocker_class"] = "none"
        document["gates"][0]["claim_permitted"] = "complete-gate-pass"
        document["gates"][0]["last_observed_result"]["outcome"] = "complete-gate-pass"
        self.assert_rejected(document, "prose-matrix status mismatch")

    def test_serious_candidate_count_must_remain_zero(self) -> None:
        document = copy.deepcopy(self.matrix)
        document["aggregate"]["serious_candidate_count"] = 1
        self.assert_rejected(document, "serious")

    def test_candidate_measurement_readiness_remains_environment_blocked(self) -> None:
        document = copy.deepcopy(self.matrix)
        readiness = document["aggregate"]["candidate_measurement_readiness"]
        readiness["ready"] = True
        readiness["status"] = "pass"
        self.assert_rejected(document, "aggregate")

    def test_installable_linux_readiness_is_separate_and_false(self) -> None:
        for field, value in (
            ("ready", True),
            ("installable_client_exists", True),
            ("separate_from", "linux.framework_selection"),
        ):
            document = copy.deepcopy(self.matrix)
            document["aggregate"]["installable_linux_readiness"][field] = value
            with self.subTest(field=field):
                self.assert_rejected(document, "aggregate")

    def test_managed_snapshot_git_limitation_is_fixed(self) -> None:
        for field, value in (
            ("normal_clean_tracked_head_available", True),
            ("evidence_scope", "clean-tracked-head"),
            ("git_state", "normal-clean-tracked-head"),
        ):
            document = copy.deepcopy(self.matrix)
            document["repository_context"][field] = value
            with self.subTest(field=field):
                self.assert_rejected(document, "repository_context")

    def test_platform_order_and_linux_only_authorization_are_fixed(self) -> None:
        cases = (
            ("delivery_order", ["linux_desktop", "broader_android", "grapheneos_no_google", "apple"]),
            ("active_stage", "grapheneos_no_google"),
            ("later_platform_implementation_authorized", True),
            ("early_later_platform_boundary_probe_used", True),
        )
        for field, value in cases:
            document = copy.deepcopy(self.matrix)
            document["platform"][field] = value
            with self.subTest(field=field):
                self.assert_rejected(document, "platform")

    def test_two_moratoria_remain_active_and_independent(self) -> None:
        cases = (
            lambda values: values.pop(),
            lambda values: values[0].__setitem__("status", "lifted"),
            lambda values: values[1].__setitem__("independent_from", "none"),
            lambda values: values.reverse(),
        )
        for mutate in cases:
            document = copy.deepcopy(self.matrix)
            mutate(document["moratoria"])
            with self.subTest(moratoria=document["moratoria"]):
                self.assert_rejected(document, "moratoria")

    def test_status_cannot_launder_a_broader_claim(self) -> None:
        document = copy.deepcopy(self.matrix)
        document["gates"][0]["claim_permitted"] = "complete-gate-pass"
        self.assert_rejected(document, "status laundering")

    def test_last_observed_outcome_must_match_status(self) -> None:
        document = copy.deepcopy(self.matrix)
        document["gates"][0]["last_observed_result"]["outcome"] = "complete-gate-pass"
        self.assert_rejected(document, "status/result mismatch")

    def test_blocker_class_must_match_status(self) -> None:
        document = copy.deepcopy(self.matrix)
        document["gates"][0]["blocker_class"] = "none"
        self.assert_rejected(document, "incompatible with status")

    def test_accountable_owner_role_is_required_even_when_unassigned(self) -> None:
        missing = copy.deepcopy(self.matrix)
        del missing["gates"][0]["owner_role"]
        self.assert_rejected(missing, "missing keys")
        unknown = copy.deepcopy(self.matrix)
        unknown["gates"][0]["owner_role"] = "someone"
        self.assert_rejected(unknown, "unknown owner role")

    def test_evidence_artifacts_must_exist_inside_repository(self) -> None:
        for artifacts in (["../outside"], ["docs/not-present.md"], []):
            document = copy.deepcopy(self.matrix)
            document["gates"][0]["evidence"]["artifacts"] = artifacts
            with self.subTest(artifacts=artifacts):
                self.assert_rejected(document, "artifacts")

    def test_evidence_commands_are_sorted_unique_printable_lines(self) -> None:
        newline = copy.deepcopy(self.matrix)
        newline["gates"][2]["evidence"]["commands"] = ["cargo test\nclaim pass"]
        self.assert_rejected(newline, "printable line")
        duplicate = copy.deepcopy(self.matrix)
        command = duplicate["gates"][2]["evidence"]["commands"][0]
        duplicate["gates"][2]["evidence"]["commands"] = [command, command]
        self.assert_rejected(duplicate, "sorted and unique")

    def test_required_commit_and_environment_are_closed_vocabularies(self) -> None:
        bad_commit = copy.deepcopy(self.matrix)
        bad_commit["gates"][0]["required_context"]["commit"] = "current-working-tree"
        self.assert_rejected(bad_commit, "unknown requirement")
        bad_environment = copy.deepcopy(self.matrix)
        bad_environment["gates"][0]["required_context"]["environments"] = ["android"]
        self.assert_rejected(bad_environment, "unknown entries")
        empty = copy.deepcopy(self.matrix)
        empty["gates"][0]["required_context"]["environments"] = []
        self.assert_rejected(empty, "cannot be empty")

    def test_last_observed_date_and_summary_are_bounded(self) -> None:
        wrong_date = copy.deepcopy(self.matrix)
        wrong_date["gates"][0]["last_observed_result"]["date"] = "2026-08-03"
        self.assert_rejected(wrong_date, "snapshot date mismatch")
        multiline = copy.deepcopy(self.matrix)
        multiline["gates"][0]["last_observed_result"]["summary"] = "claim\npass"
        self.assert_rejected(multiline, "invalid bounded summary")

    def test_schema_projection_rejects_vocabulary_and_closure_drift(self) -> None:
        status_drift = copy.deepcopy(self.schema)
        status_drift["$defs"]["gate"]["properties"]["status"]["enum"].pop()
        self.assertTrue(validate_schema_projection(status_drift))
        open_gate = copy.deepcopy(self.schema)
        open_gate["$defs"]["gate"]["additionalProperties"] = True
        self.assertTrue(validate_schema_projection(open_gate))


if __name__ == "__main__":
    unittest.main()
