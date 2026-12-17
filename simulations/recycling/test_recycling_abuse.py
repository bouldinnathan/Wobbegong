#!/usr/bin/env python3
"""Regression tests for the bounded legacy recycling abuse simulation."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest import mock


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import recycling_abuse as oracle  # noqa: E402
from recycling_abuse import (  # noqa: E402
    BASELINE,
    MAX_PRNG_WORDS,
    MAX_TRANSITION_ATTEMPTS,
    SplitMix64,
    Ledger,
    build_candidate,
    canonical_json,
    main,
)


class PinnedPrngTests(unittest.TestCase):
    def test_oracle_imports_no_python_random_and_has_no_float_literals(self) -> None:
        source = (HERE / "recycling_abuse.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module.split(".", 1)[0])
        self.assertNotIn("random", imported_modules)
        self.assertEqual(
            [
                node.value
                for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and type(node.value) is float
            ],
            [],
        )

    def test_splitmix64_known_answer_stream(self) -> None:
        generator = SplitMix64(0)
        self.assertEqual(
            [generator.next_u64() for _ in range(5)],
            [
                0xE220A8397B1DCDAF,
                0x6E789E6AA1B965F4,
                0x06C45D188009454F,
                0xF88BB8A8724C81EC,
                0x1B39896A51A8749B,
            ],
        )

    def test_uniform_mapping_known_answers(self) -> None:
        generator = SplitMix64(0)
        self.assertEqual(
            [generator.uniform_below(upper) for upper in (3, 5, 8, 1_000)],
            [1, 0, 7, 444],
        )
        self.assertEqual(generator.words_drawn, 4)

    def test_uniform_rejection_branch_known_answer(self) -> None:
        generator = SplitMix64(3)
        self.assertEqual(
            generator.uniform_below((1 << 63) + 1),
            3_694_763_184_872_335_752,
        )
        self.assertEqual(generator.words_drawn, 2)

    def test_seed_and_upper_bounds_reject_bool_and_out_of_range(self) -> None:
        for seed in (True, -1, 1 << 64):
            with self.subTest(seed=seed):
                with self.assertRaises(ValueError):
                    SplitMix64(seed)
        generator = SplitMix64(1)
        for upper in (True, 0, -1, 1 << 64):
            with self.subTest(upper=upper):
                with self.assertRaises(ValueError):
                    generator.uniform_below(upper)


class LedgerAbuseTests(unittest.TestCase):
    def test_unverified_service_and_invalid_bool_units_fail_without_mutation(self) -> None:
        ledger = Ledger(fixed_supply=100, transfer_tax_bps=250, seed=1)
        before = ledger._state_snapshot()
        unverified = ledger.apply(
            "earn",
            contribution_id="unverified-contribution",
            compensation_id="unverified-compensation",
            output_id="unverified-position",
            owner="unverified-owner",
            units=10,
            service_verified=False,
        )
        invalid_units = ledger.apply(
            "earn",
            contribution_id="bool-contribution",
            compensation_id="bool-compensation",
            output_id="bool-position",
            owner="bool-owner",
            units=True,
            service_verified=True,
        )
        self.assertEqual(unverified["error"], "unverified_service")
        self.assertEqual(invalid_units["error"], "invalid_units")
        self.assertEqual(ledger._state_snapshot(), before)
        self.assertEqual(ledger.snapshot()["pool_units"], 100)
        self.assertEqual(ledger.rejected_state_changes, 0)

    def test_supply_and_tax_partition_hold_after_transfer(self) -> None:
        ledger = Ledger(fixed_supply=1_000, transfer_tax_bps=250, seed=2)
        reward = ledger.apply(
            "earn",
            contribution_id="tax-contribution",
            compensation_id="tax-compensation",
            output_id="tax-input",
            owner="tax-owner",
            units=500,
            service_verified=True,
        )
        transfer = ledger.apply(
            "transfer",
            transfer_id="tax-transfer",
            input_id="tax-input",
            output_id="tax-output",
            owner="tax-recipient",
            gross_units=101,
            purpose="ordinary",
        )
        self.assertTrue(reward["accepted"])
        self.assertEqual(transfer["tax_units"], 3)
        self.assertEqual(transfer["net_units"], 98)
        self.assertEqual(ledger.pool_units, 503)
        self.assertEqual(
            ledger.snapshot()["pool_units"] + ledger.snapshot()["positioned_units"],
            1_000,
        )

    def test_duplicate_and_dual_compensation_checks_are_exercised(self) -> None:
        scenario = build_candidate()["scenarios"]["service_identity_abuse"]
        self.assertIsInstance(scenario, dict)
        checks = scenario["checks"]
        self.assertIsInstance(checks, dict)
        for name in (
            "contribution_double_spend_rejected",
            "compensation_double_spend_rejected",
            "reward_then_direct_dual_compensation_rejected",
            "direct_then_reward_dual_compensation_rejected",
        ):
            with self.subTest(name=name):
                self.assertIs(checks[name], True)

    def test_pool_first_shortage_and_lock_exclusion_are_exercised(self) -> None:
        scenario = build_candidate()["scenarios"][
            "pool_first_and_lock_exclusion"
        ]
        self.assertIsInstance(scenario, dict)
        checks = scenario["checks"]
        self.assertIsInstance(checks, dict)
        self.assertTrue(all(checks.values()))
        raw = scenario["raw"]
        self.assertIsInstance(raw, dict)
        reward = raw["reward"]
        self.assertIsInstance(reward, dict)
        self.assertEqual(reward["from_pool_units"], 100)
        self.assertEqual(reward["reclaimed_units"], 150)
        self.assertNotIn("pool-b-position-1", reward["reclaimed_by_position"])

    def test_empty_pool_mass_pressure_fails_closed(self) -> None:
        scenario = build_candidate()["scenarios"][
            "mass_redemption_empty_pool_pressure"
        ]
        self.assertIsInstance(scenario, dict)
        self.assertIs(scenario["passed"], True)
        raw = scenario["raw"]
        self.assertIsInstance(raw, dict)
        self.assertEqual(raw["accepted_redemptions"], 5)
        self.assertEqual(raw["queued_or_rejected_redemptions"], 1)
        self.assertEqual(raw["final_state"]["locked_units"], 1_000)
        self.assertEqual(raw["final_state"]["pool_units"], 0)


class CandidateAndCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.candidate = build_candidate()
        cls.encoded = canonical_json(cls.candidate)

    def test_candidate_is_deterministic_and_all_rules_pass(self) -> None:
        self.assertEqual(self.encoded, canonical_json(build_candidate()))
        self.assertIs(self.candidate["passed"], True)
        self.assertTrue(all(self.candidate["pass_rules"].values()))

    def test_uniform_raw_counts_are_pinned_and_unit_weighted(self) -> None:
        raw = self.candidate["scenarios"]["uniform_no_age_sampling"]["raw"]
        self.assertEqual(
            raw["counts"],
            {
                "uniform-position-0": 523,
                "uniform-position-1": 989,
                "uniform-position-2": 2_584,
            },
        )
        self.assertEqual(
            raw["expected_by_position"],
            {
                "uniform-position-0": 512,
                "uniform-position-1": 1_024,
                "uniform-position-2": 2_560,
            },
        )
        self.assertTrue(
            self.candidate["scenarios"]["uniform_no_age_sampling"]["checks"][
                "age_is_not_a_model_input"
            ]
        )

    def test_runtime_and_draw_acceptance_bounds_pass(self) -> None:
        aggregate = self.candidate["raw_aggregate"]
        self.assertLessEqual(aggregate["attempts"], MAX_TRANSITION_ATTEMPTS)
        self.assertLessEqual(aggregate["prng_words_drawn"], MAX_PRNG_WORDS)
        self.assertEqual(aggregate["max_abs_supply_deviation"], 0)
        self.assertEqual(aggregate["rejected_state_changes"], 0)

    def test_quarantine_moratoria_and_platform_order_are_literal(self) -> None:
        self.assertEqual(
            self.candidate["authority"],
            {
                "transparent_legacy_oracle": True,
                "private_or_shielded": False,
                "normative_protocol": False,
                "value_bearing": False,
                "production_economic_mechanism": False,
                "crypto_economic_moratorium": True,
                "workload_safety_moratorium": True,
            },
        )
        self.assertEqual(
            self.candidate["platform_order"],
            [
                "linux_desktop",
                "grapheneos_no_google",
                "broader_android",
                "apple",
            ],
        )

    def test_reviewed_baseline_is_exact_canonical_output(self) -> None:
        self.assertEqual(BASELINE.read_text(encoding="utf-8"), self.encoded)

    def test_default_cli_prints_candidate_and_check_never_rewrites(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertEqual(json.loads(output.getvalue()), self.candidate)

        before = BASELINE.read_bytes()
        digest_before = hashlib.sha256(before).digest()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["--check"]), 0)
        self.assertIn("matches", output.getvalue())
        self.assertEqual(hashlib.sha256(BASELINE.read_bytes()).digest(), digest_before)

    def test_check_rejects_byte_matching_failed_candidate_and_baseline(self) -> None:
        failed = {
            "passed": False,
            "pass_rules": {"hostile_rule": False},
        }
        matching_baseline = canonical_json(failed).encode("utf-8")
        digest_before = hashlib.sha256(BASELINE.read_bytes()).digest()
        stderr = io.StringIO()
        with (
            mock.patch.object(oracle, "build_candidate", return_value=failed),
            mock.patch.object(
                oracle, "_read_baseline", return_value=matching_baseline
            ),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(main(["--check"]), 1)
        self.assertIn("candidate refuses", stderr.getvalue())
        self.assertEqual(hashlib.sha256(BASELINE.read_bytes()).digest(), digest_before)

    def test_check_rejects_failed_or_non_boolean_baseline_semantics(self) -> None:
        digest_before = hashlib.sha256(BASELINE.read_bytes()).digest()
        hostile_baselines = (
            {"passed": False, "pass_rules": {"rule": True}},
            {"passed": 1, "pass_rules": {"rule": True}},
            {"passed": True, "pass_rules": {"rule": 1}},
            {"passed": True, "pass_rules": {}},
        )
        for hostile in hostile_baselines:
            with self.subTest(hostile=hostile):
                stderr = io.StringIO()
                encoded = canonical_json(hostile).encode("utf-8")
                with (
                    mock.patch.object(
                        oracle, "_read_baseline", return_value=encoded
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(stderr),
                ):
                    self.assertEqual(main(["--check"]), 1)
                self.assertIn("baseline refuses", stderr.getvalue())
        self.assertEqual(hashlib.sha256(BASELINE.read_bytes()).digest(), digest_before)

    def test_cli_has_no_rewrite_mode(self) -> None:
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            main(["--write"])
        self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
