#!/usr/bin/env python3
"""Deterministic, valueless abuse model for the transparent legacy recycler.

This standard-library-only simulator is a bounded model oracle. It is not a
private or shielded protocol, a source of cryptographic randomness, or a
production economic mechanism.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent
BASELINE = ROOT / "baseline.v1.json"

FORMAT = "org.wobbegong.simulation.legacy-recycling-abuse/v1"
MODEL_VERSION = 1
BASIS_POINTS = 10_000
MASK_64 = (1 << 64) - 1

# SplitMix64 constants are part of this simulation format. Python's random
# module is intentionally not used because its implementation is not this
# fixture's cross-language contract.
SPLITMIX_INCREMENT = 0x9E3779B97F4A7C15
SPLITMIX_MULTIPLIER_1 = 0xBF58476D1CE4E5B9
SPLITMIX_MULTIPLIER_2 = 0x94D049BB133111EB

MAX_SUPPLY_UNITS = 10_000
MAX_UNIFORM_TRIALS = 8_192
UNIFORM_TRIALS = 4_096
UNIFORM_CANDIDATES = 8
UNIFORM_SEED_BASE = 0x574F424245474F4E
MAX_REJECTION_DRAWS = 128
MAX_TRANSITION_ATTEMPTS = 100_000
MAX_PRNG_WORDS = 2_000_000
MAX_BASELINE_BYTES = 2 * 1024 * 1024

IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


class RejectedOperation(ValueError):
    """A modeled operation rejected before any ledger state mutation."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass
class Position:
    owner: str
    units: int
    locked_units: int = 0


class SplitMix64:
    """Pinned unsigned-64-bit SplitMix64 stream with explicit wraparound."""

    def __init__(self, seed: int):
        if type(seed) is not int or not 0 <= seed <= MASK_64:
            raise ValueError("seed must be an unsigned 64-bit integer")
        self.state = seed
        self.words_drawn = 0

    def next_u64(self) -> int:
        self.state = (self.state + SPLITMIX_INCREMENT) & MASK_64
        value = self.state
        value = ((value ^ (value >> 30)) * SPLITMIX_MULTIPLIER_1) & MASK_64
        value = ((value ^ (value >> 27)) * SPLITMIX_MULTIPLIER_2) & MASK_64
        value ^= value >> 31
        self.words_drawn += 1
        return value & MASK_64

    def uniform_below(self, upper: int) -> int:
        """Return an unbiased index using the pinned rejection-prefix rule."""

        if type(upper) is not int or not 0 < upper <= MASK_64:
            raise ValueError("uniform upper bound must be in 1..2^64-1")
        rejection_prefix = ((-upper) & MASK_64) % upper
        for _ in range(MAX_REJECTION_DRAWS):
            word = self.next_u64()
            if word >= rejection_prefix:
                return word % upper
        raise RuntimeError("pinned uniform sampler exhausted its draw bound")


class Ledger:
    """Small transparent fixed-supply state machine used only by this model."""

    def __init__(self, fixed_supply: int, transfer_tax_bps: int, seed: int):
        if (
            type(fixed_supply) is not int
            or not 0 < fixed_supply <= MAX_SUPPLY_UNITS
        ):
            raise ValueError("fixed supply is outside the simulation bound")
        if (
            type(transfer_tax_bps) is not int
            or not 0 < transfer_tax_bps < BASIS_POINTS
        ):
            raise ValueError("transfer tax must be in 1..9999 basis points")
        self.fixed_supply = fixed_supply
        self.transfer_tax_bps = transfer_tax_bps
        self.pool_units = fixed_supply
        self.positions: dict[str, Position] = {}
        self.active_locks: dict[str, tuple[str, int]] = {}
        self.used_contribution_ids: set[str] = set()
        self.used_compensation_ids: set[str] = set()
        self.used_transfer_ids: set[str] = set()
        self.used_output_ids: set[str] = set()
        self.used_obligation_ids: set[str] = set()
        self.prng = SplitMix64(seed)
        self.attempts = 0
        self.accepted = 0
        self.rejected: Counter[str] = Counter()
        self.rejected_state_changes = 0
        self.supply_checks = 0
        self.max_abs_supply_deviation = 0
        self.reward_requested_units = 0
        self.reward_pool_units = 0
        self.reward_reclaimed_units = 0
        self.reward_issued_units = 0
        self.reclamation_events = 0
        self.transfer_gross_units = 0
        self.transfer_tax_units = 0
        self.transfer_net_units = 0
        self._check_invariants()

    def _state_snapshot(self) -> tuple[object, ...]:
        return (
            self.pool_units,
            self.prng.state,
            self.prng.words_drawn,
            tuple(
                (identifier, position.owner, position.units, position.locked_units)
                for identifier, position in sorted(self.positions.items())
            ),
            tuple(sorted(self.active_locks.items())),
            tuple(sorted(self.used_contribution_ids)),
            tuple(sorted(self.used_compensation_ids)),
            tuple(sorted(self.used_transfer_ids)),
            tuple(sorted(self.used_output_ids)),
            tuple(sorted(self.used_obligation_ids)),
        )

    def _check_invariants(self) -> None:
        positioned = 0
        for identifier, position in self.positions.items():
            if not _valid_identifier(identifier):
                raise AssertionError("invalid position identifier entered state")
            if (
                type(position.units) is not int
                or type(position.locked_units) is not int
                or position.units <= 0
                or not 0 <= position.locked_units <= position.units
            ):
                raise AssertionError("invalid position or lock balance")
            positioned += position.units
        total = self.pool_units + positioned
        deviation = abs(total - self.fixed_supply)
        self.max_abs_supply_deviation = max(
            self.max_abs_supply_deviation, deviation
        )
        self.supply_checks += 1
        if deviation != 0:
            raise AssertionError("fixed total supply was not conserved")
        if self.pool_units < 0:
            raise AssertionError("pool balance became negative")

    def apply(self, operation: str, **arguments: object) -> dict[str, object]:
        handlers: dict[str, Callable[..., dict[str, object]]] = {
            "earn": self._earn,
            "transfer": self._transfer,
            "lock": self._lock,
        }
        if operation not in handlers:
            raise ValueError(f"unknown simulator operation {operation!r}")
        self.attempts += 1
        before = self._state_snapshot()
        try:
            result = handlers[operation](**arguments)
        except RejectedOperation as rejection:
            if self._state_snapshot() != before:
                self.rejected_state_changes += 1
                raise AssertionError("a rejected operation mutated ledger state")
            self.rejected[rejection.code] += 1
            self._check_invariants()
            return {
                "accepted": False,
                "operation": operation,
                "error": rejection.code,
            }
        self.accepted += 1
        self._check_invariants()
        return {"accepted": True, "operation": operation, **result}

    def _earn(
        self,
        *,
        contribution_id: object,
        compensation_id: object,
        output_id: object,
        owner: object,
        units: object,
        service_verified: object,
    ) -> dict[str, object]:
        contribution = _require_identifier(contribution_id, "contribution_id")
        compensation = _require_identifier(compensation_id, "compensation_id")
        output = _require_identifier(output_id, "output_id")
        beneficiary = _require_identifier(owner, "owner")
        amount = _require_units(units, self.fixed_supply)
        if service_verified is not True:
            raise RejectedOperation("unverified_service")
        if contribution in self.used_contribution_ids:
            raise RejectedOperation("contribution_already_used")
        if compensation in self.used_compensation_ids:
            raise RejectedOperation("compensation_already_used")
        if output in self.used_output_ids:
            raise RejectedOperation("output_already_used")

        pool_before = self.pool_units
        from_pool = min(pool_before, amount)
        shortage = amount - from_pool
        eligible = self.eligible_unlocked_units()
        if shortage > eligible:
            raise RejectedOperation("insufficient_unlocked_units")

        words_before = self.prng.words_drawn
        reclaimed_by_position: Counter[str] = Counter()
        if shortage:
            candidates: list[tuple[str, int]] = []
            for position_id, position in sorted(self.positions.items()):
                candidates.extend(
                    (position_id, ordinal)
                    for ordinal in range(position.locked_units, position.units)
                )
            for _ in range(shortage):
                selected_index = self.prng.uniform_below(len(candidates))
                position_id, _ = candidates.pop(selected_index)
                reclaimed_by_position[position_id] += 1
            for position_id, reclaimed in reclaimed_by_position.items():
                position = self.positions[position_id]
                position.units -= reclaimed
                if position.units == 0:
                    del self.positions[position_id]
            self.reclamation_events += 1

        self.pool_units -= from_pool
        self.positions[output] = Position(owner=beneficiary, units=amount)
        self.used_contribution_ids.add(contribution)
        self.used_compensation_ids.add(compensation)
        self.used_output_ids.add(output)
        self.reward_requested_units += amount
        self.reward_pool_units += from_pool
        self.reward_reclaimed_units += shortage
        self.reward_issued_units += amount
        return {
            "requested_units": amount,
            "from_pool_units": from_pool,
            "shortage_units": shortage,
            "reclaimed_units": shortage,
            "reclaimed_by_position": dict(sorted(reclaimed_by_position.items())),
            "prng_words_used": self.prng.words_drawn - words_before,
            "pool_before": pool_before,
            "pool_after": self.pool_units,
            "output_id": output,
        }

    def _transfer(
        self,
        *,
        transfer_id: object,
        input_id: object,
        output_id: object,
        owner: object,
        gross_units: object,
        purpose: object,
        compensation_id: object = None,
        service_verified: object = False,
    ) -> dict[str, object]:
        transfer = _require_identifier(transfer_id, "transfer_id")
        input_position = _require_identifier(input_id, "input_id")
        output = _require_identifier(output_id, "output_id")
        beneficiary = _require_identifier(owner, "owner")
        gross = _require_units(gross_units, self.fixed_supply)
        if transfer in self.used_transfer_ids:
            raise RejectedOperation("transfer_already_used")
        if output in self.used_output_ids:
            raise RejectedOperation("output_already_used")
        position = self.positions.get(input_position)
        if position is None:
            raise RejectedOperation("unknown_input")
        if gross > position.units - position.locked_units:
            raise RejectedOperation("insufficient_unlocked_units")

        compensation: str | None
        if purpose == "ordinary":
            if compensation_id is not None:
                raise RejectedOperation("unexpected_compensation_id")
            compensation = None
        elif purpose == "direct_service":
            compensation = _require_identifier(
                compensation_id, "compensation_id"
            )
            if service_verified is not True:
                raise RejectedOperation("unverified_service")
            if compensation in self.used_compensation_ids:
                raise RejectedOperation("compensation_already_used")
        else:
            raise RejectedOperation("invalid_transfer_purpose")

        tax = (gross * self.transfer_tax_bps + BASIS_POINTS - 1) // BASIS_POINTS
        net = gross - tax
        if net <= 0:
            raise RejectedOperation("zero_net_transfer")

        position.units -= gross
        if position.units == 0:
            del self.positions[input_position]
        self.pool_units += tax
        self.positions[output] = Position(owner=beneficiary, units=net)
        self.used_transfer_ids.add(transfer)
        self.used_output_ids.add(output)
        if compensation is not None:
            self.used_compensation_ids.add(compensation)
        self.transfer_gross_units += gross
        self.transfer_tax_units += tax
        self.transfer_net_units += net
        return {
            "purpose": purpose,
            "gross_units": gross,
            "tax_units": tax,
            "net_units": net,
            "pool_after": self.pool_units,
            "output_id": output,
        }

    def _lock(
        self,
        *,
        obligation_id: object,
        position_id: object,
        units: object,
    ) -> dict[str, object]:
        obligation = _require_identifier(obligation_id, "obligation_id")
        identifier = _require_identifier(position_id, "position_id")
        amount = _require_units(units, self.fixed_supply)
        if obligation in self.used_obligation_ids:
            raise RejectedOperation("obligation_already_used")
        position = self.positions.get(identifier)
        if position is None:
            raise RejectedOperation("unknown_position")
        if amount > position.units - position.locked_units:
            raise RejectedOperation("insufficient_unlocked_units")
        position.locked_units += amount
        self.active_locks[obligation] = (identifier, amount)
        self.used_obligation_ids.add(obligation)
        return {
            "obligation_id": obligation,
            "position_id": identifier,
            "locked_units": amount,
        }

    def eligible_unlocked_units(self) -> int:
        return sum(
            position.units - position.locked_units
            for position in self.positions.values()
        )

    def snapshot(self) -> dict[str, object]:
        positioned = sum(position.units for position in self.positions.values())
        locked = sum(position.locked_units for position in self.positions.values())
        return {
            "fixed_supply": self.fixed_supply,
            "pool_units": self.pool_units,
            "positioned_units": positioned,
            "locked_units": locked,
            "eligible_unlocked_units": positioned - locked,
            "position_count": len(self.positions),
        }

    def metrics(self) -> dict[str, object]:
        return {
            "attempts": self.attempts,
            "accepted": self.accepted,
            "rejected": dict(sorted(self.rejected.items())),
            "rejected_state_changes": self.rejected_state_changes,
            "supply_checks": self.supply_checks,
            "max_abs_supply_deviation": self.max_abs_supply_deviation,
            "reward_requested_units": self.reward_requested_units,
            "reward_pool_units": self.reward_pool_units,
            "reward_reclaimed_units": self.reward_reclaimed_units,
            "reward_issued_units": self.reward_issued_units,
            "reclamation_events": self.reclamation_events,
            "transfer_gross_units": self.transfer_gross_units,
            "transfer_tax_units": self.transfer_tax_units,
            "transfer_net_units": self.transfer_net_units,
            "prng_words_drawn": self.prng.words_drawn,
        }


def _valid_identifier(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.isascii()
        and IDENTIFIER_RE.fullmatch(value) is not None
    )


def _require_identifier(value: object, field: str) -> str:
    if not _valid_identifier(value):
        raise RejectedOperation(f"invalid_{field}")
    return value


def _require_units(value: object, maximum: int) -> int:
    if type(value) is not int or not 0 < value <= maximum:
        raise RejectedOperation("invalid_units")
    return value


def _earn(
    ledger: Ledger,
    index: int,
    units: int,
    *,
    prefix: str,
    verified: bool = True,
) -> dict[str, object]:
    return ledger.apply(
        "earn",
        contribution_id=f"{prefix}-contribution-{index}",
        compensation_id=f"{prefix}-compensation-{index}",
        output_id=f"{prefix}-position-{index}",
        owner=f"{prefix}-owner-{index}",
        units=units,
        service_verified=verified,
    )


def _run_service_identity_abuse() -> tuple[dict[str, object], dict[str, object]]:
    ledger = Ledger(fixed_supply=1_000, transfer_tax_bps=250, seed=1)
    unverified = _earn(ledger, 0, 80, prefix="fake", verified=False)
    accepted = _earn(ledger, 1, 300, prefix="service")
    duplicate_contribution = ledger.apply(
        "earn",
        contribution_id="service-contribution-1",
        compensation_id="duplicate-compensation",
        output_id="duplicate-position-a",
        owner="duplicate-owner-a",
        units=20,
        service_verified=True,
    )
    duplicate_compensation = ledger.apply(
        "earn",
        contribution_id="duplicate-contribution",
        compensation_id="service-compensation-1",
        output_id="duplicate-position-b",
        owner="duplicate-owner-b",
        units=20,
        service_verified=True,
    )
    dual_transfer = ledger.apply(
        "transfer",
        transfer_id="dual-transfer",
        input_id="service-position-1",
        output_id="service-payment-position",
        owner="service-provider",
        gross_units=50,
        purpose="direct_service",
        compensation_id="service-compensation-1",
        service_verified=True,
    )
    direct_service = ledger.apply(
        "transfer",
        transfer_id="fresh-transfer",
        input_id="service-position-1",
        output_id="service-payment-position",
        owner="service-provider",
        gross_units=50,
        purpose="direct_service",
        compensation_id="fresh-direct-compensation",
        service_verified=True,
    )
    dual_reward = ledger.apply(
        "earn",
        contribution_id="dual-reward-contribution",
        compensation_id="fresh-direct-compensation",
        output_id="dual-reward-position",
        owner="dual-reward-owner",
        units=10,
        service_verified=True,
    )
    checks = {
        "unverified_service_earned_zero": (
            not unverified["accepted"] and ledger.reward_issued_units == 300
        ),
        "verified_service_earned": accepted["accepted"],
        "contribution_double_spend_rejected": (
            duplicate_contribution.get("error") == "contribution_already_used"
        ),
        "compensation_double_spend_rejected": (
            duplicate_compensation.get("error") == "compensation_already_used"
        ),
        "reward_then_direct_dual_compensation_rejected": (
            dual_transfer.get("error") == "compensation_already_used"
        ),
        "direct_then_reward_dual_compensation_rejected": (
            dual_reward.get("error") == "compensation_already_used"
        ),
        "rejected_output_id_not_consumed": direct_service["accepted"],
        "fixed_supply_preserved": ledger.max_abs_supply_deviation == 0,
        "rejections_changed_no_state": ledger.rejected_state_changes == 0,
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "raw": {
            "accepted_verified_reward_units": 300,
            "accepted_direct_service_transfer": direct_service,
            "rejection_codes": dict(sorted(ledger.rejected.items())),
            "final_state": ledger.snapshot(),
        },
    }, ledger.metrics()


def _tax_ledger(prefix: str) -> Ledger:
    ledger = Ledger(fixed_supply=1_000, transfer_tax_bps=250, seed=2)
    result = _earn(ledger, 1, 500, prefix=prefix)
    if not result["accepted"]:
        raise AssertionError("tax fixture setup failed")
    return ledger


def _run_tax_return() -> tuple[dict[str, object], dict[str, object]]:
    unsplit = _tax_ledger("unsplit")
    unsplit_result = unsplit.apply(
        "transfer",
        transfer_id="unsplit-transfer",
        input_id="unsplit-position-1",
        output_id="unsplit-output",
        owner="unsplit-recipient",
        gross_units=101,
        purpose="ordinary",
    )

    split = _tax_ledger("split")
    split_first = split.apply(
        "transfer",
        transfer_id="split-transfer-a",
        input_id="split-position-1",
        output_id="split-output-a",
        owner="split-recipient-a",
        gross_units=50,
        purpose="ordinary",
    )
    split_second = split.apply(
        "transfer",
        transfer_id="split-transfer-b",
        input_id="split-position-1",
        output_id="split-output-b",
        owner="split-recipient-b",
        gross_units=51,
        purpose="ordinary",
    )
    checks = {
        "ceiling_tax_exact": (
            unsplit_result.get("tax_units") == 3
            and split_first.get("tax_units") == 2
            and split_second.get("tax_units") == 2
        ),
        "tax_returned_to_pool": (
            unsplit.snapshot()["pool_units"] == 503
            and split.snapshot()["pool_units"] == 504
        ),
        "splitting_did_not_reduce_tax": (
            split.transfer_tax_units >= unsplit.transfer_tax_units
        ),
        "fixed_supply_preserved": (
            unsplit.max_abs_supply_deviation == 0
            and split.max_abs_supply_deviation == 0
        ),
    }
    combined = _combine_metrics([unsplit.metrics(), split.metrics()])
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "raw": {
            "tax_basis_points": 250,
            "unsplit": {
                "gross_units": 101,
                "tax_units": unsplit.transfer_tax_units,
                "net_units": unsplit.transfer_net_units,
                "final_pool_units": unsplit.pool_units,
            },
            "split": {
                "gross_units": 101,
                "tax_units": split.transfer_tax_units,
                "net_units": split.transfer_net_units,
                "final_pool_units": split.pool_units,
            },
        },
    }, combined


def _run_pool_first_and_lock_exclusion() -> tuple[dict[str, object], dict[str, object]]:
    ledger = Ledger(fixed_supply=1_000, transfer_tax_bps=250, seed=3)
    setup = [
        _earn(ledger, 1, 400, prefix="pool-a"),
        _earn(ledger, 1, 300, prefix="pool-b"),
        _earn(ledger, 1, 200, prefix="pool-c"),
    ]
    reclamation_before_shortage = ledger.reclamation_events
    lock = ledger.apply(
        "lock",
        obligation_id="locked-service-obligation",
        position_id="pool-b-position-1",
        units=300,
    )
    reward = _earn(ledger, 1, 250, prefix="shortage")
    reclaimed = reward.get("reclaimed_by_position", {})
    if not isinstance(reclaimed, dict):
        raise AssertionError("reclamation result is malformed")
    checks = {
        "setup_used_pool_without_reclamation": (
            all(result["accepted"] for result in setup)
            and reclamation_before_shortage == 0
        ),
        "lock_accepted": lock["accepted"],
        "pool_consumed_first": (
            reward.get("pool_before") == 100
            and reward.get("from_pool_units") == 100
        ),
        "reclamation_equals_shortage": (
            reward.get("shortage_units") == 150
            and reward.get("reclaimed_units") == 150
        ),
        "locked_position_excluded": "pool-b-position-1" not in reclaimed,
        "reclamation_only_on_shortage": (
            reclamation_before_shortage == 0 and ledger.reclamation_events == 1
        ),
        "fixed_supply_preserved": ledger.max_abs_supply_deviation == 0,
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "raw": {
            "locked_position_units": 300,
            "reward": reward,
            "final_state": ledger.snapshot(),
        },
    }, ledger.metrics()


def _uniform_trial(seed: int) -> tuple[str, dict[str, object]]:
    ledger = Ledger(fixed_supply=UNIFORM_CANDIDATES, transfer_tax_bps=250, seed=seed)
    for index, units in enumerate((1, 2, 5)):
        result = _earn(ledger, index, units, prefix="uniform")
        if not result["accepted"]:
            raise AssertionError("uniform fixture setup failed")
    selected = _earn(ledger, 99, 1, prefix="uniform-reward")
    reclaimed = selected.get("reclaimed_by_position")
    if not isinstance(reclaimed, dict) or len(reclaimed) != 1:
        raise AssertionError("uniform trial did not reclaim one candidate")
    return next(iter(reclaimed)), ledger.metrics()


def _run_uniform_sampling() -> tuple[dict[str, object], dict[str, object]]:
    if UNIFORM_TRIALS > MAX_UNIFORM_TRIALS:
        raise AssertionError("uniform trial count exceeds its declared bound")
    counts: Counter[str] = Counter()
    metrics: list[dict[str, object]] = []
    for trial in range(UNIFORM_TRIALS):
        selected, trial_metrics = _uniform_trial(
            (UNIFORM_SEED_BASE + trial) & MASK_64
        )
        counts[selected] += 1
        metrics.append(trial_metrics)
    expected = UNIFORM_TRIALS // UNIFORM_CANDIDATES
    expected_by_position = {
        "uniform-position-0": expected,
        "uniform-position-1": expected * 2,
        "uniform-position-2": expected * 5,
    }
    deviations = {
        identifier: abs(count - expected_by_position[identifier])
        for identifier, count in sorted(counts.items())
    }
    max_deviation = max(deviations.values())
    squared_deviation_sum = sum(value * value for value in deviations.values())
    # This is only a deterministic smoke threshold, not a statistical proof of
    # external randomness or adversarial anti-grinding.
    within_threshold = all(
        deviations[identifier] * 10_000 <= expected_count * 1_500
        for identifier, expected_count in expected_by_position.items()
    )
    checks = {
        "all_positions_observed": set(counts) == set(expected_by_position),
        "deterministic_frequency_smoke_threshold": within_threshold,
        "sampling_is_unit_weighted": (
            sum(counts.values()) == UNIFORM_TRIALS
            and expected_by_position["uniform-position-2"]
            == expected_by_position["uniform-position-0"] * 5
        ),
        "age_is_not_a_model_input": "age" not in Position.__dataclass_fields__,
        "trial_bound_respected": UNIFORM_TRIALS <= MAX_UNIFORM_TRIALS,
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "raw": {
            "trials": UNIFORM_TRIALS,
            "candidate_units": UNIFORM_CANDIDATES,
            "position_units": {
                "uniform-position-0": 1,
                "uniform-position-1": 2,
                "uniform-position-2": 5,
            },
            "expected_by_position": expected_by_position,
            "counts": dict(sorted(counts.items())),
            "absolute_deviations": deviations,
            "maximum_absolute_deviation": max_deviation,
            "squared_deviation_sum": squared_deviation_sum,
            "pass_threshold_basis_points": 1_500,
            "seed_base_decimal": str(UNIFORM_SEED_BASE),
        },
    }, _combine_metrics(metrics)


def _run_mass_redemption_pressure() -> tuple[dict[str, object], dict[str, object]]:
    ledger = Ledger(fixed_supply=1_000, transfer_tax_bps=250, seed=4)
    for index in range(10):
        result = _earn(ledger, index, 100, prefix="banked")
        if not result["accepted"]:
            raise AssertionError("mass-redemption fixture setup failed")
    if ledger.pool_units != 0:
        raise AssertionError("mass-redemption fixture did not empty its pool")

    accepted_redemptions = 0
    requested_redemption_units = 0
    for index in range(5):
        reward = _earn(ledger, index, 200, prefix="redemption")
        requested_redemption_units += 200
        if reward["accepted"]:
            accepted_redemptions += 1
            locked = ledger.apply(
                "lock",
                obligation_id=f"redemption-obligation-{index}",
                position_id=f"redemption-position-{index}",
                units=200,
            )
            if not locked["accepted"]:
                raise AssertionError("accepted redemption could not be locked")
    words_before_pressure_rejection = ledger.prng.words_drawn
    pressure = _earn(ledger, 99, 200, prefix="redemption-pressure")
    requested_redemption_units += 200
    words_after_pressure_rejection = ledger.prng.words_drawn
    checks = {
        "empty_pool_exercised": ledger.pool_units == 0,
        "five_redemptions_satisfied_by_reclamation": accepted_redemptions == 5,
        "accepted_redemptions_locked": ledger.snapshot()["locked_units"] == 1_000,
        "sixth_redemption_failed_closed": (
            pressure.get("error") == "insufficient_unlocked_units"
        ),
        "failed_pressure_did_not_draw_randomness": (
            words_before_pressure_rejection == words_after_pressure_rejection
        ),
        "no_inflation_under_pressure": ledger.max_abs_supply_deviation == 0,
        "failed_pressure_changed_no_state": ledger.rejected_state_changes == 0,
    }
    return {
        "checks": checks,
        "passed": all(checks.values()),
        "raw": {
            "requested_redemptions": 6,
            "requested_redemption_units": requested_redemption_units,
            "accepted_redemptions": accepted_redemptions,
            "queued_or_rejected_redemptions": 1,
            "pressure_result": pressure,
            "final_state": ledger.snapshot(),
            "prng_words_before_pressure_rejection": words_before_pressure_rejection,
            "prng_words_after_pressure_rejection": words_after_pressure_rejection,
        },
    }, ledger.metrics()


METRIC_COUNTER_KEYS = (
    "attempts",
    "accepted",
    "rejected_state_changes",
    "supply_checks",
    "reward_requested_units",
    "reward_pool_units",
    "reward_reclaimed_units",
    "reward_issued_units",
    "reclamation_events",
    "transfer_gross_units",
    "transfer_tax_units",
    "transfer_net_units",
    "prng_words_drawn",
)


def _combine_metrics(metrics: list[dict[str, object]]) -> dict[str, object]:
    combined: dict[str, object] = {key: 0 for key in METRIC_COUNTER_KEYS}
    combined["max_abs_supply_deviation"] = 0
    rejected: Counter[str] = Counter()
    for metric in metrics:
        for key in METRIC_COUNTER_KEYS:
            value = metric[key]
            if type(value) is not int:
                raise AssertionError(f"metric {key} is not an integer")
            combined[key] = int(combined[key]) + value
        deviation = metric["max_abs_supply_deviation"]
        if type(deviation) is not int:
            raise AssertionError("supply deviation is not an integer")
        combined["max_abs_supply_deviation"] = max(
            int(combined["max_abs_supply_deviation"]), deviation
        )
        raw_rejected = metric["rejected"]
        if not isinstance(raw_rejected, dict):
            raise AssertionError("rejected metric is not an object")
        for code, count in raw_rejected.items():
            if not isinstance(code, str) or type(count) is not int:
                raise AssertionError("rejected metric has invalid types")
            rejected[code] += count
    combined["rejected"] = dict(sorted(rejected.items()))
    return combined


def build_candidate() -> dict[str, object]:
    """Run every fixed scenario and return the canonical candidate object."""

    scenario_runners = {
        "mass_redemption_empty_pool_pressure": _run_mass_redemption_pressure,
        "pool_first_and_lock_exclusion": _run_pool_first_and_lock_exclusion,
        "service_identity_abuse": _run_service_identity_abuse,
        "tax_return_and_split_pressure": _run_tax_return,
        "uniform_no_age_sampling": _run_uniform_sampling,
    }
    scenarios: dict[str, object] = {}
    metrics: list[dict[str, object]] = []
    for name, runner in scenario_runners.items():
        scenario, scenario_metrics = runner()
        scenarios[name] = scenario
        metrics.append(scenario_metrics)
    aggregate = _combine_metrics(metrics)
    pass_rules = {
        "all_scenarios_pass": all(
            isinstance(value, dict) and value.get("passed") is True
            for value in scenarios.values()
        ),
        "fixed_supply_deviation_is_zero": (
            aggregate["max_abs_supply_deviation"] == 0
        ),
        "rejected_operations_changed_no_state": (
            aggregate["rejected_state_changes"] == 0
        ),
        "transition_attempt_bound_respected": (
            type(aggregate["attempts"]) is int
            and aggregate["attempts"] <= MAX_TRANSITION_ATTEMPTS
        ),
        "prng_word_bound_respected": (
            type(aggregate["prng_words_drawn"]) is int
            and aggregate["prng_words_drawn"] <= MAX_PRNG_WORDS
        ),
        "reward_sources_balance": (
            type(aggregate["reward_issued_units"]) is int
            and aggregate["reward_issued_units"]
            == aggregate["reward_pool_units"] + aggregate["reward_reclaimed_units"]
        ),
        "transfer_partition_balances": (
            type(aggregate["transfer_gross_units"]) is int
            and aggregate["transfer_gross_units"]
            == aggregate["transfer_tax_units"] + aggregate["transfer_net_units"]
        ),
    }
    candidate = {
        "format": FORMAT,
        "model_version": MODEL_VERSION,
        "authority": {
            "transparent_legacy_oracle": True,
            "private_or_shielded": False,
            "normative_protocol": False,
            "value_bearing": False,
            "production_economic_mechanism": False,
            "crypto_economic_moratorium": True,
            "workload_safety_moratorium": True,
        },
        "platform_order": [
            "linux_desktop",
            "grapheneos_no_google",
            "broader_android",
            "apple",
        ],
        "determinism": {
            "prng": "splitmix64-v1",
            "word_bits": 64,
            "wraparound_modulus_decimal": str(1 << 64),
            "increment_hex": f"{SPLITMIX_INCREMENT:016x}",
            "multiplier_1_hex": f"{SPLITMIX_MULTIPLIER_1:016x}",
            "multiplier_2_hex": f"{SPLITMIX_MULTIPLIER_2:016x}",
            "uniform_mapping": "reject-low-prefix-then-modulo",
            "candidate_order": "ascii-position-id-then-unlocked-unit-ordinal",
            "selection": "without-replacement",
        },
        "bounds": {
            "maximum_supply_units": MAX_SUPPLY_UNITS,
            "uniform_trials": UNIFORM_TRIALS,
            "maximum_uniform_trials": MAX_UNIFORM_TRIALS,
            "maximum_rejection_draws_per_selection": MAX_REJECTION_DRAWS,
            "maximum_transition_attempts": MAX_TRANSITION_ATTEMPTS,
            "maximum_prng_words": MAX_PRNG_WORDS,
        },
        "invariants": [
            "pool_units + positioned_units == fixed_supply after every attempt",
            "only verified service may issue reward units",
            "contribution and compensation identifiers are one-use",
            "direct-service and reward paths share one compensation namespace",
            "ceiling-rounded transfer tax returns to the fixed-supply pool",
            "reward consumes pool units before reclaiming any position units",
            "reclamation equals shortage and samples unlocked atomic units uniformly",
            "locked units are excluded from reclamation candidates",
            "age is absent from state, candidates, and selection",
            "insufficient unlocked supply rejects without inflation or partial mutation",
        ],
        "scenarios": scenarios,
        "raw_aggregate": aggregate,
        "pass_rules": pass_rules,
        "passed": all(pass_rules.values()),
    }
    return candidate


def canonical_json(candidate: dict[str, object]) -> str:
    return json.dumps(
        candidate,
        ensure_ascii=True,
        allow_nan=False,
        indent=2,
        sort_keys=True,
    ) + "\n"


def _read_baseline() -> bytes:
    try:
        with BASELINE.open("rb") as handle:
            data = handle.read(MAX_BASELINE_BYTES + 1)
    except OSError as error:
        raise ValueError(f"cannot read reviewed baseline: {error}") from error
    if len(data) > MAX_BASELINE_BYTES:
        raise ValueError("reviewed baseline exceeds its byte bound")
    return data


def _has_exact_passing_semantics(document: object) -> bool:
    if not isinstance(document, dict) or document.get("passed") is not True:
        return False
    pass_rules = document.get("pass_rules")
    return (
        isinstance(pass_rules, dict)
        and bool(pass_rules)
        and all(value is True for value in pass_rules.values())
    )


def _decode_baseline(data: bytes) -> object:
    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"reviewed baseline is not valid JSON: {error}") from error


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the bounded valueless legacy recycling abuse model."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare deterministic output with the reviewed baseline",
    )
    parsed = parser.parse_args(arguments)
    candidate_document = build_candidate()
    candidate = canonical_json(candidate_document)
    if not parsed.check:
        sys.stdout.write(candidate)
        return 0
    try:
        baseline = _read_baseline()
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    try:
        baseline_document = _decode_baseline(baseline)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    if not _has_exact_passing_semantics(candidate_document):
        print(
            "recycling candidate refuses check acceptance: passed and every "
            "pass rule must be the exact boolean true",
            file=sys.stderr,
        )
        return 1
    if not _has_exact_passing_semantics(baseline_document):
        print(
            "reviewed recycling baseline refuses check acceptance: passed and "
            "every pass rule must be the exact boolean true",
            file=sys.stderr,
        )
        return 1
    candidate_bytes = candidate.encode("utf-8")
    if candidate_bytes != baseline:
        print(
            "recycling simulation differs from the reviewed baseline; "
            "run without --check to inspect the candidate (no file is rewritten)",
            file=sys.stderr,
        )
        return 1
    print(
        "recycling simulation matches the reviewed valueless legacy baseline; "
        "this is not private/shielded or production economic evidence"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
