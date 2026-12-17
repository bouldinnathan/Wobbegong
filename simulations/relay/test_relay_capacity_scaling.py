#!/usr/bin/env python3
"""Regression and hostile-input tests for relay_capacity_scaling.py."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import relay_capacity_scaling as simulation  # noqa: E402


class RelayCapacityScalingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.candidate = simulation.build_candidate()
        cls.candidate_text = simulation.render_candidate(cls.candidate)

    def test_fixed_scenarios_and_global_results(self) -> None:
        self.assertEqual(
            [item["participant_count"] for item in self.candidate["scenarios"]],
            [1_000, 10_000, 100_000],
        )
        self.assertTrue(
            self.candidate["checked_results"]["all_reviewed_invariants_hold"]
        )
        self.assertTrue(all(self.candidate["checked_results"].values()))
        self.assertTrue(
            self.candidate["checked_results"]["every_scenario_invariant_holds"]
        )
        self.assertTrue(
            all(
                all(scenario["checked_invariants"].values())
                for scenario in self.candidate["scenarios"]
            )
        )

    def test_output_is_integer_only_and_has_required_safety_labels(self) -> None:
        stack: list[object] = [self.candidate]
        while stack:
            value = stack.pop()
            self.assertNotIsInstance(value, float)
            if isinstance(value, dict):
                stack.extend(value.values())
            elif isinstance(value, list):
                stack.extend(value)

        artifact = self.candidate["artifact"]
        self.assertEqual(
            artifact["classification"],
            ["synthetic", "non-predictive", "non-product"],
        )
        self.assertEqual(
            set(artifact["moratoria"]),
            {"crypto-economic", "workload-safety"},
        )
        self.assertEqual(
            artifact["platform_delivery_order"],
            [
                "linux-desktop",
                "grapheneos-no-google",
                "android",
                "apple",
            ],
        )

    def test_independent_links_scale_and_same_link_sybils_do_not(self) -> None:
        for scenario in self.candidate["scenarios"]:
            with self.subTest(participants=scenario["participant_count"]):
                comparison = scenario["identity_and_scaling_comparisons"]
                self.assertGreater(
                    comparison["honest_independent_added_physical_link_count"], 0
                )
                self.assertGreater(
                    comparison["honest_independent_added_useful_link_count"], 0
                )
                self.assertGreater(
                    comparison["honest_independent_addition_delta_bps"], 0
                )
                self.assertGreater(
                    comparison["same_link_sybil_naive_identity_inflation_bps"],
                    0,
                )
                self.assertEqual(
                    comparison["after_same_link_sybils_useful_claim_bps"]
                    - comparison["honest_offer_deduplicated_useful_claim_bps"],
                    comparison["same_link_sybil_useful_claim_delta_bps"],
                )
                self.assertEqual(
                    comparison["same_link_sybil_useful_claim_delta_bps"], 0
                )
                self.assertEqual(
                    comparison[
                        "honest_plus_sybil_deduplicated_physical_link_count"
                    ],
                    comparison["honest_offer_deduplicated_physical_link_count"],
                )
                self.assertGreater(
                    comparison["per_physical_link_dedup_removed_bps"], 0
                )

    def test_offer_dedup_negative_control_counts_a_genuinely_new_link(self) -> None:
        links = [
            simulation.PhysicalLink(
                link_index=0,
                failure_domain=0,
                diversity_factor_basis_points=6_500,
                bandwidth_tier="test-a",
                advertised_bps=10_000_000,
                measured_lower_bound_bps=8_000_000,
                protected_headroom_bps=1_000_000,
                churn_class="stable",
                reachable=True,
                independently_audited=True,
                churn_available=True,
            ),
            simulation.PhysicalLink(
                link_index=1,
                failure_domain=1,
                diversity_factor_basis_points=9_500,
                bandwidth_tier="test-b",
                advertised_bps=20_000_000,
                measured_lower_bound_bps=15_000_000,
                protected_headroom_bps=2_000_000,
                churn_class="stable",
                reachable=True,
                independently_audited=True,
                churn_available=True,
            ),
        ]
        base = simulation.aggregate_offer_supply(
            links, [simulation.SyntheticRelayOffer(0, 0)]
        )
        same_link = simulation.aggregate_offer_supply(
            links,
            [
                simulation.SyntheticRelayOffer(0, 0),
                simulation.SyntheticRelayOffer(1, 0),
            ],
        )
        new_link = simulation.aggregate_offer_supply(
            links,
            [
                simulation.SyntheticRelayOffer(0, 0),
                simulation.SyntheticRelayOffer(2, 1),
            ],
        )

        self.assertGreater(
            same_link["naive_identity_net_capacity_bps"],
            base["naive_identity_net_capacity_bps"],
        )
        self.assertEqual(
            same_link["deduplicated_diversity_claim_bps"],
            base["deduplicated_diversity_claim_bps"],
        )
        self.assertGreater(
            new_link["deduplicated_diversity_claim_bps"],
            base["deduplicated_diversity_claim_bps"],
        )
        self.assertEqual(new_link["deduplicated_physical_link_count"], 2)

    def test_diversity_correlated_failure_and_admission_are_conservative(self) -> None:
        for scenario in self.candidate["scenarios"]:
            with self.subTest(participants=scenario["participant_count"]):
                raw = scenario["raw_aggregates"]
                diversity = scenario["diversity_and_correlated_failure"]
                reservations = scenario["bounded_reservation_admission"]
                low_budget = scenario["low_budget_capacity_rejection_fixture"]
                raw_net = raw["reachable_audited_net_capacity_bps"]
                claim = diversity["diversity_discounted_useful_claim_bps"]
                post_failure = diversity[
                    "post_correlated_failure_useful_claim_bps"
                ]
                admitted = reservations["admitted_bps"]

                self.assertGreater(raw_net, claim)
                self.assertGreater(claim, post_failure)
                self.assertLessEqual(admitted, claim)
                self.assertLessEqual(admitted, raw_net)
                self.assertLessEqual(
                    reservations["admitted_reservation_count"],
                    reservations["reservation_record_limit"],
                )
                self.assertLessEqual(
                    reservations["attempted_reservation_count"],
                    reservations["reservation_attempt_limit"],
                )
                for result in (reservations, low_budget):
                    self.assertEqual(
                        result["attempted_reservation_count"],
                        result["admitted_reservation_count"]
                        + result["rejected_capacity_count"]
                        + result["rejected_record_limit_count"],
                    )
                    self.assertEqual(
                        result["requested_bps"],
                        result["admitted_bps"]
                        + result["rejected_capacity_bps"]
                        + result["rejected_record_limit_bps"],
                    )
                    self.assertEqual(
                        result["admission_budget_bps"],
                        result["admitted_bps"]
                        + result["unused_discounted_admission_budget_bps"],
                    )
                self.assertGreater(low_budget["rejected_capacity_count"], 0)
                self.assertGreater(low_budget["rejected_capacity_bps"], 0)
                self.assertGreater(
                    low_budget["unused_discounted_admission_budget_bps"], 0
                )
                self.assertEqual(low_budget["rejected_record_limit_count"], 0)
                self.assertEqual(
                    raw["reachable_audited_before_headroom_bps"],
                    raw["reachable_audited_net_capacity_bps"]
                    + raw["useful_links_applied_headroom_bps"],
                )
                self.assertTrue(all(scenario["checked_invariants"].values()))

    def test_observed_distribution_counts_reconstruct_physical_links(self) -> None:
        for scenario in self.candidate["scenarios"]:
            observed = scenario["observed_distributions"]
            physical_links = scenario["raw_aggregates"]["physical_link_count"]
            for key in (
                "bandwidth_tier_link_counts",
                "churn_class_link_counts",
                "diversity_factor_link_counts",
            ):
                with self.subTest(
                    participants=scenario["participant_count"], distribution=key
                ):
                    self.assertEqual(sum(observed[key].values()), physical_links)

    def test_seeded_scenario_is_deterministic(self) -> None:
        first = simulation.simulate_scenario(1_000)
        second = simulation.simulate_scenario(1_000)
        self.assertEqual(first, second)
        self.assertEqual(
            simulation.render_candidate({"scenario": first}),
            simulation.render_candidate({"scenario": second}),
        )

    def test_participant_and_seed_bounds_reject_bool_as_int(self) -> None:
        for participant_count in (
            True,
            False,
            0,
            -1,
            1,
            4,
            999,
            100_001,
            "1000",
        ):
            with self.subTest(participant_count=participant_count):
                with self.assertRaises(ValueError):
                    simulation.simulate_scenario(participant_count)
        for seed in (True, -1, 1 << 64, "seed"):
            with self.subTest(seed=seed):
                with self.assertRaises(ValueError):
                    simulation.simulate_scenario(1_000, seed)

    def test_strict_baseline_reader_rejects_hostile_inputs(self) -> None:
        hostile = (
            ('{"a": 1, "a": 2}\n', "duplicate JSON object key"),
            ('{"a": NaN}\n', "non-standard JSON numeric constant"),
            ('{"a": Infinity}\n', "non-standard JSON numeric constant"),
            ('{"a": -Infinity}\n', "non-standard JSON numeric constant"),
            ('{"a": 1.5}\n', "floating-point JSON value"),
            ("[" * 65 + "0" + "]" * 65, "nesting exceeds"),
        )
        for source, marker in hostile:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "baseline.json"
                path.write_text(source, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, marker):
                    simulation.load_reviewed_baseline(path)

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            path.write_bytes(b" " * (simulation.MAX_BASELINE_BYTES + 1))
            with self.assertRaisesRegex(ValueError, "limit is"):
                simulation.load_reviewed_baseline(path)

        with tempfile.TemporaryDirectory() as temp:
            outside = Path(temp) / "outside.json"
            outside.write_text("{}\n", encoding="utf-8")
            link = Path(temp) / "baseline.json"
            link.symlink_to(outside)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                simulation.load_reviewed_baseline(link)

    def test_reviewed_baseline_matches_and_check_never_rewrites(self) -> None:
        before = simulation.BASELINE_PATH.read_bytes()
        self.assertEqual(
            simulation.check_reviewed_baseline(self.candidate_text), []
        )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = simulation.main(["--check"])

        self.assertEqual(result, 0)
        self.assertEqual(stdout.getvalue(), self.candidate_text)
        self.assertIn("no files rewritten", stderr.getvalue())
        self.assertEqual(simulation.BASELINE_PATH.read_bytes(), before)

    def test_check_detects_baseline_drift_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            baseline = {"reviewed": "different"}
            original = simulation.render_candidate(baseline)
            path.write_text(original, encoding="utf-8")
            errors = simulation.check_reviewed_baseline(self.candidate_text, path)
            self.assertTrue(any("differs" in error for error in errors))
            self.assertEqual(path.read_text(encoding="utf-8"), original)

    def test_check_rejects_byte_matching_failed_candidate_and_baseline(self) -> None:
        failed = {
            "checked_results": {"all_reviewed_invariants_hold": False},
            "scenarios": [{"checked_invariants": {"hostile_rule": False}}],
        }
        candidate_text = simulation.render_candidate(failed)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            path.write_text(candidate_text, encoding="utf-8")
            before = path.read_bytes()
            errors = simulation.check_reviewed_baseline(candidate_text, path)
            self.assertTrue(any("candidate refuses" in error for error in errors))
            self.assertTrue(any("baseline refuses" in error for error in errors))
            self.assertFalse(any("differs" in error for error in errors))
            self.assertEqual(path.read_bytes(), before)

    def test_check_rejects_non_boolean_or_empty_passing_semantics(self) -> None:
        hostile_documents = (
            {"checked_results": {}, "scenarios": []},
            {
                "checked_results": {"all_reviewed_invariants_hold": 1},
                "scenarios": [{"checked_invariants": {"rule": True}}],
            },
            {
                "checked_results": {"all_reviewed_invariants_hold": True},
                "scenarios": [{"checked_invariants": {"rule": 1}}],
            },
        )
        for hostile in hostile_documents:
            with self.subTest(hostile=hostile), tempfile.TemporaryDirectory() as temp:
                text = simulation.render_candidate(hostile)
                path = Path(temp) / "baseline.json"
                path.write_text(text, encoding="utf-8")
                errors = simulation.check_reviewed_baseline(text, path)
                self.assertTrue(any("candidate refuses" in error for error in errors))
                self.assertTrue(any("baseline refuses" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
