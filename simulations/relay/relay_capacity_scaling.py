#!/usr/bin/env python3
"""Deterministic synthetic relay-capacity and identity-abuse simulation.

This standard-library-only model is synthetic, non-predictive, and non-product.
It demonstrates accounting invariants; it does not establish deployable relay
capacity, Sybil resistance, anonymity, safety, or either moratorium's exit.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence


HERE = Path(__file__).resolve().parent
BASELINE_PATH = HERE / "baseline.v1.json"
SCENARIO_SIZES = (1_000, 10_000, 100_000)
ROOT_SEED = 7_640_891_576_953_012_711
MIN_PARTICIPANTS = 1_000
MAX_PARTICIPANTS = 100_000
MAX_SCENARIOS = 3
MAX_TOTAL_PARTICIPANTS = sum(SCENARIO_SIZES)
MAX_OFFER_IDENTITIES_PER_SCENARIO = 120_000
MAX_RESERVATION_ATTEMPTS_PER_SCENARIO = 100_000
MAX_RESERVATION_RECORDS_PER_SCENARIO = 50_000
LOW_BUDGET_ADMISSION_BPS = 7_500_000
LOW_BUDGET_RESERVATION_ATTEMPTS = 64
LOW_BUDGET_RESERVATION_RECORDS = 64
MAX_BASELINE_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 64
MASK_64 = (1 << 64) - 1
BASIS_POINTS = 10_000

BASE_HONEST_BASIS_POINTS = 7_500
SHARED_HONEST_LINK_BASIS_POINTS = 1_500
SYBIL_IDENTITIES_BASIS_POINTS = 2_000
CORE_FAILURE_DOMAIN_ASSIGNMENT_BASIS_POINTS = 7_000
REACHABILITY_BASIS_POINTS = 8_500
INDEPENDENT_AUDIT_BASIS_POINTS = 9_000
LINKS_PER_FAILURE_DOMAIN_TARGET = 40

TAG_SHARE_DECISION = 0x10
TAG_SHARE_TARGET = 0x11
TAG_FAILURE_CORE = 0x20
TAG_FAILURE_DOMAIN = 0x21
TAG_BANDWIDTH = 0x30
TAG_MEASUREMENT = 0x31
TAG_HEADROOM = 0x32
TAG_CHURN_CLASS = 0x33
TAG_REACHABLE = 0x34
TAG_AUDITED = 0x35
TAG_CHURN_WINDOW = 0x36
TAG_SYBIL_TARGET = 0x40
TAG_RESERVATION = 0x50

BANDWIDTH_DISTRIBUTION = (
    ("5_mbps", 5_000_000, 1_800),
    ("10_mbps", 10_000_000, 2_200),
    ("25_mbps", 25_000_000, 2_600),
    ("50_mbps", 50_000_000, 2_200),
    ("100_mbps", 100_000_000, 1_200),
)
MEASUREMENT_EFFICIENCY_DISTRIBUTION = (
    ("65_percent", 6_500, 1_500),
    ("75_percent", 7_500, 3_000),
    ("85_percent", 8_500, 3_500),
    ("92_percent", 9_200, 2_000),
)
HEADROOM_DISTRIBUTION = (
    ("10_percent", 1_000, 2_000),
    ("15_percent", 1_500, 3_500),
    ("20_percent", 2_000, 3_000),
    ("25_percent", 2_500, 1_500),
)
CHURN_DISTRIBUTION = (
    ("stable", 9_800, 6_000),
    ("variable", 9_000, 3_000),
    ("high_churn", 6_500, 1_000),
)
RESERVATION_DISTRIBUTION = (
    ("1_mbps", 1_000_000, 1_000),
    ("2_mbps", 2_000_000, 1_500),
    ("5_mbps", 5_000_000, 2_000),
    ("10_mbps", 10_000_000, 2_500),
    ("20_mbps", 20_000_000, 2_000),
    ("50_mbps", 50_000_000, 1_000),
)


@dataclass(frozen=True, slots=True)
class PhysicalLink:
    """One synthetic installation-root physical uplink."""

    link_index: int
    failure_domain: int
    diversity_factor_basis_points: int
    bandwidth_tier: str
    advertised_bps: int
    measured_lower_bound_bps: int
    protected_headroom_bps: int
    churn_class: str
    reachable: bool
    independently_audited: bool
    churn_available: bool

    @property
    def useful(self) -> bool:
        return self.reachable and self.independently_audited and self.churn_available

    @property
    def reachable_audited_before_headroom_bps(self) -> int:
        if not self.useful:
            return 0
        return min(self.advertised_bps, self.measured_lower_bound_bps)

    @property
    def reachable_audited_net_bps(self) -> int:
        before_headroom = self.reachable_audited_before_headroom_bps
        if before_headroom <= self.protected_headroom_bps:
            return 0
        return before_headroom - self.protected_headroom_bps


@dataclass(frozen=True, slots=True)
class SyntheticRelayOffer:
    """One synthetic identity's offer mapped to an authoritative link root."""

    identity_index: int
    physical_link_index: int


def _mix64(value: int) -> int:
    """Return a SplitMix64 output with fully specified integer behavior."""

    value = (value + 0x9E3779B97F4A7C15) & MASK_64
    value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK_64
    value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK_64
    return (value ^ (value >> 31)) & MASK_64


def _draw(seed: int, tag: int, index: int, modulus: int) -> int:
    if type(index) is not int or index < 0:
        raise ValueError("draw index must be a non-negative integer")
    if type(modulus) is not int or modulus <= 0:
        raise ValueError("draw modulus must be a positive integer")
    keyed = seed ^ (tag * 0xD6E8FEB86659FD93)
    keyed ^= ((index + 1) * 0x9E3779B97F4A7C15) & MASK_64
    return _mix64(keyed & MASK_64) % modulus


def _weighted_pick(
    distribution: Sequence[tuple[str, int, int]], roll: int
) -> tuple[str, int]:
    if type(roll) is not int or not 0 <= roll < BASIS_POINTS:
        raise ValueError("distribution roll must be an integer basis-point value")
    cursor = 0
    for label, value, weight in distribution:
        cursor += weight
        if roll < cursor:
            return label, value
    raise ValueError("distribution weights must sum to 10,000 basis points")


def _validate_distributions() -> None:
    for distribution in (
        BANDWIDTH_DISTRIBUTION,
        MEASUREMENT_EFFICIENCY_DISTRIBUTION,
        HEADROOM_DISTRIBUTION,
        CHURN_DISTRIBUTION,
        RESERVATION_DISTRIBUTION,
    ):
        if sum(item[2] for item in distribution) != BASIS_POINTS:
            raise ValueError("every distribution must sum to 10,000 basis points")
        if any(item[2] <= 0 for item in distribution):
            raise ValueError("distribution weights must be positive")


def _scenario_seed(root_seed: int, participant_count: int) -> int:
    return _mix64(root_seed ^ participant_count)


def _participant_link_map(
    participant_count: int, seed: int
) -> tuple[list[int], int, int]:
    """Map honest identities to links, then force an independent addition cohort."""

    base_honest_count = participant_count * BASE_HONEST_BASIS_POINTS // BASIS_POINTS
    participant_links: list[int] = []
    physical_link_count = 0
    for participant in range(participant_count):
        may_share = participant < base_honest_count and participant > 0
        shares = may_share and (
            _draw(seed, TAG_SHARE_DECISION, participant, BASIS_POINTS)
            < SHARED_HONEST_LINK_BASIS_POINTS
        )
        if shares:
            prior_participant = _draw(
                seed, TAG_SHARE_TARGET, participant, participant
            )
            link_index = participant_links[prior_participant]
        else:
            link_index = physical_link_count
            physical_link_count += 1
        participant_links.append(link_index)
    base_link_count = len(set(participant_links[:base_honest_count]))
    return participant_links, base_honest_count, base_link_count


def _diversity_factor(domain: int, core_domain_count: int) -> int:
    if domain < core_domain_count:
        return 6_500
    if domain % 3 == 0:
        return 8_500
    return 9_500


def _build_physical_links(
    physical_link_count: int, seed: int
) -> list[PhysicalLink]:
    failure_domain_count = max(
        8,
        (physical_link_count + LINKS_PER_FAILURE_DOMAIN_TARGET - 1)
        // LINKS_PER_FAILURE_DOMAIN_TARGET,
    )
    core_domain_count = max(1, failure_domain_count // 5)
    links: list[PhysicalLink] = []
    for link_index in range(physical_link_count):
        concentrated = (
            _draw(seed, TAG_FAILURE_CORE, link_index, BASIS_POINTS)
            < CORE_FAILURE_DOMAIN_ASSIGNMENT_BASIS_POINTS
        )
        domain_modulus = core_domain_count if concentrated else failure_domain_count
        failure_domain = _draw(
            seed, TAG_FAILURE_DOMAIN, link_index, domain_modulus
        )
        factor = _diversity_factor(failure_domain, core_domain_count)
        bandwidth_tier, advertised_bps = _weighted_pick(
            BANDWIDTH_DISTRIBUTION,
            _draw(seed, TAG_BANDWIDTH, link_index, BASIS_POINTS),
        )
        _, measurement_factor = _weighted_pick(
            MEASUREMENT_EFFICIENCY_DISTRIBUTION,
            _draw(seed, TAG_MEASUREMENT, link_index, BASIS_POINTS),
        )
        _, headroom_factor = _weighted_pick(
            HEADROOM_DISTRIBUTION,
            _draw(seed, TAG_HEADROOM, link_index, BASIS_POINTS),
        )
        churn_class, churn_availability = _weighted_pick(
            CHURN_DISTRIBUTION,
            _draw(seed, TAG_CHURN_CLASS, link_index, BASIS_POINTS),
        )
        measured = advertised_bps * measurement_factor // BASIS_POINTS
        headroom = advertised_bps * headroom_factor // BASIS_POINTS
        reachable = (
            _draw(seed, TAG_REACHABLE, link_index, BASIS_POINTS)
            < REACHABILITY_BASIS_POINTS
        )
        independently_audited = (
            _draw(seed, TAG_AUDITED, link_index, BASIS_POINTS)
            < INDEPENDENT_AUDIT_BASIS_POINTS
        )
        churn_available = (
            _draw(seed, TAG_CHURN_WINDOW, link_index, BASIS_POINTS)
            < churn_availability
        )
        links.append(
            PhysicalLink(
                link_index=link_index,
                failure_domain=failure_domain,
                diversity_factor_basis_points=factor,
                bandwidth_tier=bandwidth_tier,
                advertised_bps=advertised_bps,
                measured_lower_bound_bps=measured,
                protected_headroom_bps=headroom,
                churn_class=churn_class,
                reachable=reachable,
                independently_audited=independently_audited,
                churn_available=churn_available,
            )
        )
    return links


def _aggregate_links(links: Sequence[PhysicalLink]) -> dict[str, object]:
    bandwidth_counts: Counter[str] = Counter()
    churn_counts: Counter[str] = Counter()
    factor_link_counts: Counter[str] = Counter()
    factor_domains: dict[int, int] = {}
    domain_link_counts: Counter[int] = Counter()
    domain_net_bps: defaultdict[int, int] = defaultdict(int)
    domain_before_headroom_bps: defaultdict[int, int] = defaultdict(int)

    advertised_bps = 0
    measured_bps = 0
    protected_headroom_bps = 0
    reachable_links = 0
    audited_links = 0
    churn_available_links = 0
    useful_links = 0
    before_headroom_bps = 0
    useful_links_applied_headroom_bps = 0
    net_bps = 0

    for link in links:
        if not 0 < link.protected_headroom_bps < link.advertised_bps:
            raise ValueError("protected headroom must be positive and below capacity")
        advertised_bps += link.advertised_bps
        measured_bps += link.measured_lower_bound_bps
        protected_headroom_bps += link.protected_headroom_bps
        reachable_links += int(link.reachable)
        audited_links += int(link.independently_audited)
        churn_available_links += int(link.churn_available)
        useful_links += int(link.reachable_audited_net_bps > 0)
        before_headroom_bps += link.reachable_audited_before_headroom_bps
        net_bps += link.reachable_audited_net_bps
        if link.reachable_audited_net_bps > 0:
            useful_links_applied_headroom_bps += link.protected_headroom_bps
        bandwidth_counts[link.bandwidth_tier] += 1
        churn_counts[link.churn_class] += 1
        factor_key = str(link.diversity_factor_basis_points)
        factor_link_counts[factor_key] += 1
        factor_domains[link.failure_domain] = link.diversity_factor_basis_points
        domain_link_counts[link.failure_domain] += 1
        domain_before_headroom_bps[
            link.failure_domain
        ] += link.reachable_audited_before_headroom_bps
        domain_net_bps[link.failure_domain] += link.reachable_audited_net_bps

    domain_discounted_bps: dict[int, int] = {}
    factor_domain_counts: Counter[str] = Counter()
    for domain, factor in factor_domains.items():
        factor_domain_counts[str(factor)] += 1
        domain_discounted_bps[domain] = (
            domain_net_bps[domain] * factor // BASIS_POINTS
        )
    discounted_claim_bps = sum(domain_discounted_bps.values())

    if domain_net_bps:
        shock_domain = max(domain_net_bps, key=lambda item: (domain_net_bps[item], -item))
        shock_raw_loss_bps = domain_net_bps[shock_domain]
        shock_discounted_loss_bps = domain_discounted_bps[shock_domain]
    else:
        shock_domain = 0
        shock_raw_loss_bps = 0
        shock_discounted_loss_bps = 0

    return {
        "raw": {
            "physical_link_count": len(links),
            "failure_domain_count": len(domain_link_counts),
            "advertised_capacity_bps": advertised_bps,
            "measured_lower_bound_bps": measured_bps,
            "protected_headroom_bps": protected_headroom_bps,
            "reachable_link_count": reachable_links,
            "independently_audited_link_count": audited_links,
            "churn_available_link_count": churn_available_links,
            "reachable_audited_churn_available_link_count": useful_links,
            "reachable_audited_before_headroom_bps": before_headroom_bps,
            "useful_links_applied_headroom_bps": (
                useful_links_applied_headroom_bps
            ),
            "reachable_audited_net_capacity_bps": net_bps,
            "max_links_in_one_failure_domain": max(
                domain_link_counts.values(), default=0
            ),
            "max_net_bps_in_one_failure_domain": max(
                domain_net_bps.values(), default=0
            ),
        },
        "observed_distributions": {
            "bandwidth_tier_link_counts": dict(sorted(bandwidth_counts.items())),
            "churn_class_link_counts": dict(sorted(churn_counts.items())),
            "diversity_factor_link_counts": dict(
                sorted(factor_link_counts.items())
            ),
            "diversity_factor_failure_domain_counts": dict(
                sorted(factor_domain_counts.items())
            ),
        },
        "diversity_and_correlated_failure": {
            "diversity_discounted_useful_claim_bps": discounted_claim_bps,
            "diversity_discount_removed_bps": net_bps - discounted_claim_bps,
            "largest_live_failure_domain": f"synthetic-domain-{shock_domain}",
            "largest_correlated_failure_raw_loss_bps": shock_raw_loss_bps,
            "largest_correlated_failure_discounted_loss_bps": (
                shock_discounted_loss_bps
            ),
            "post_correlated_failure_raw_capacity_bps": (
                net_bps - shock_raw_loss_bps
            ),
            "post_correlated_failure_useful_claim_bps": (
                discounted_claim_bps - shock_discounted_loss_bps
            ),
        },
    }


def aggregate_offer_supply(
    links: Sequence[PhysicalLink], offers: Sequence[SyntheticRelayOffer]
) -> dict[str, int]:
    """Deduplicate identity offers by physical link and then by failure domain."""

    if len(links) > MAX_PARTICIPANTS:
        raise ValueError("physical-link input exceeds the scenario bound")
    if len(offers) > MAX_OFFER_IDENTITIES_PER_SCENARIO:
        raise ValueError("offer input exceeds the scenario bound")

    links_by_index: dict[int, PhysicalLink] = {}
    for link in links:
        if type(link.link_index) is not int or link.link_index < 0:
            raise ValueError("physical-link index must be a non-negative integer")
        if link.link_index in links_by_index:
            raise ValueError("physical-link indices must be unique")
        links_by_index[link.link_index] = link

    identity_indices: set[int] = set()
    selected_link_indices: set[int] = set()
    naive_identity_net_bps = 0
    for offer in offers:
        if type(offer.identity_index) is not int or offer.identity_index < 0:
            raise ValueError("offer identity index must be a non-negative integer")
        if offer.identity_index in identity_indices:
            raise ValueError("offer identity indices must be unique")
        identity_indices.add(offer.identity_index)
        if (
            type(offer.physical_link_index) is not int
            or offer.physical_link_index not in links_by_index
        ):
            raise ValueError("offer references an unknown physical link")
        link = links_by_index[offer.physical_link_index]
        naive_identity_net_bps += link.reachable_audited_net_bps
        selected_link_indices.add(offer.physical_link_index)

    domain_net_bps: defaultdict[int, int] = defaultdict(int)
    domain_factors: dict[int, int] = {}
    deduplicated_net_bps = 0
    useful_physical_links = 0
    for link_index in sorted(selected_link_indices):
        link = links_by_index[link_index]
        previous_factor = domain_factors.setdefault(
            link.failure_domain, link.diversity_factor_basis_points
        )
        if previous_factor != link.diversity_factor_basis_points:
            raise ValueError("one failure domain cannot use conflicting factors")
        link_net_bps = link.reachable_audited_net_bps
        deduplicated_net_bps += link_net_bps
        useful_physical_links += int(link_net_bps > 0)
        domain_net_bps[link.failure_domain] += link_net_bps

    discounted_claim_bps = sum(
        domain_net_bps[domain] * factor // BASIS_POINTS
        for domain, factor in domain_factors.items()
    )
    return {
        "offer_identity_count": len(offers),
        "deduplicated_physical_link_count": len(selected_link_indices),
        "deduplicated_useful_physical_link_count": useful_physical_links,
        "naive_identity_net_capacity_bps": naive_identity_net_bps,
        "deduplicated_net_capacity_bps": deduplicated_net_bps,
        "deduplicated_diversity_claim_bps": discounted_claim_bps,
        "per_physical_link_dedup_removed_bps": (
            naive_identity_net_bps - deduplicated_net_bps
        ),
    }


def _simulate_reservations(
    participant_count: int,
    seed: int,
    admission_budget_bps: int,
    *,
    attempt_limit: int = MAX_RESERVATION_ATTEMPTS_PER_SCENARIO,
    record_limit: int | None = None,
) -> dict[str, int]:
    if type(admission_budget_bps) is not int or admission_budget_bps < 0:
        raise ValueError("admission budget must be a non-negative integer")
    if type(attempt_limit) is not int or not (
        1 <= attempt_limit <= MAX_RESERVATION_ATTEMPTS_PER_SCENARIO
    ):
        raise ValueError("reservation attempt limit is outside the hard bound")
    attempt_count = min(participant_count, attempt_limit)
    if record_limit is None:
        record_limit = min(
            max(1, participant_count // 2),
            MAX_RESERVATION_RECORDS_PER_SCENARIO,
        )
    elif type(record_limit) is not int or not (
        1 <= record_limit <= MAX_RESERVATION_RECORDS_PER_SCENARIO
    ):
        raise ValueError("reservation record limit is outside the hard bound")
    requested_bps = 0
    admitted_bps = 0
    admitted_records = 0
    rejected_capacity_records = 0
    rejected_capacity_bps = 0
    rejected_record_limit_records = 0
    rejected_record_limit_bps = 0

    for attempt in range(attempt_count):
        _, request_bps = _weighted_pick(
            RESERVATION_DISTRIBUTION,
            _draw(seed, TAG_RESERVATION, attempt, BASIS_POINTS),
        )
        requested_bps += request_bps
        if admitted_records >= record_limit:
            rejected_record_limit_records += 1
            rejected_record_limit_bps += request_bps
        elif request_bps <= admission_budget_bps - admitted_bps:
            admitted_records += 1
            admitted_bps += request_bps
        else:
            rejected_capacity_records += 1
            rejected_capacity_bps += request_bps

    return {
        "admission_budget_bps": admission_budget_bps,
        "reservation_attempt_limit": attempt_limit,
        "reservation_record_limit": record_limit,
        "attempted_reservation_count": attempt_count,
        "requested_bps": requested_bps,
        "admitted_reservation_count": admitted_records,
        "admitted_bps": admitted_bps,
        "rejected_capacity_count": rejected_capacity_records,
        "rejected_capacity_bps": rejected_capacity_bps,
        "rejected_record_limit_count": rejected_record_limit_records,
        "rejected_record_limit_bps": rejected_record_limit_bps,
        "unused_discounted_admission_budget_bps": (
            admission_budget_bps - admitted_bps
        ),
    }


def _reservation_partitions_exact(result: dict[str, int]) -> bool:
    count_partition = result["attempted_reservation_count"] == (
        result["admitted_reservation_count"]
        + result["rejected_capacity_count"]
        + result["rejected_record_limit_count"]
    )
    bitrate_partition = result["requested_bps"] == (
        result["admitted_bps"]
        + result["rejected_capacity_bps"]
        + result["rejected_record_limit_bps"]
    )
    budget_partition = result["admission_budget_bps"] == (
        result["admitted_bps"]
        + result["unused_discounted_admission_budget_bps"]
    )
    return count_partition and bitrate_partition and budget_partition


def simulate_scenario(participant_count: int, root_seed: int = ROOT_SEED) -> dict[str, object]:
    """Simulate one bounded cohort and return reviewable integer aggregates."""

    if type(participant_count) is not int or not (
        MIN_PARTICIPANTS <= participant_count <= MAX_PARTICIPANTS
    ):
        raise ValueError(
            "participant_count must be an integer from "
            f"{MIN_PARTICIPANTS} through {MAX_PARTICIPANTS}"
        )
    if type(root_seed) is not int or not 0 <= root_seed <= MASK_64:
        raise ValueError("root_seed must be an unsigned 64-bit integer")
    _validate_distributions()

    seed = _scenario_seed(root_seed, participant_count)
    participant_links, base_honest_count, base_link_count = _participant_link_map(
        participant_count, seed
    )
    physical_link_count = max(participant_links) + 1
    links = _build_physical_links(physical_link_count, seed)
    base_links = links[:base_link_count]
    base_aggregate = _aggregate_links(base_links)
    full_aggregate = _aggregate_links(links)

    base_claim = base_aggregate["diversity_and_correlated_failure"][
        "diversity_discounted_useful_claim_bps"
    ]
    full_claim = full_aggregate["diversity_and_correlated_failure"][
        "diversity_discounted_useful_claim_bps"
    ]
    raw_net = full_aggregate["raw"]["reachable_audited_net_capacity_bps"]
    post_failure_claim = full_aggregate["diversity_and_correlated_failure"][
        "post_correlated_failure_useful_claim_bps"
    ]

    sybil_identity_count = (
        participant_count * SYBIL_IDENTITIES_BASIS_POINTS // BASIS_POINTS
    )
    useful_link_indices = [
        link.link_index for link in links if link.reachable_audited_net_bps > 0
    ]
    if not useful_link_indices:
        raise ValueError("scenario generated no reachable audited physical links")
    honest_offers = [
        SyntheticRelayOffer(
            identity_index=identity_index,
            physical_link_index=physical_link_index,
        )
        for identity_index, physical_link_index in enumerate(participant_links)
    ]
    sybil_offers: list[SyntheticRelayOffer] = []
    for sybil_index in range(sybil_identity_count):
        target_offset = _draw(
            seed, TAG_SYBIL_TARGET, sybil_index, len(useful_link_indices)
        )
        sybil_offers.append(
            SyntheticRelayOffer(
                identity_index=participant_count + sybil_index,
                physical_link_index=useful_link_indices[target_offset],
            )
        )
    combined_offers = honest_offers.copy()
    combined_offers.extend(sybil_offers)
    honest_offer_supply = aggregate_offer_supply(links, honest_offers)
    combined_offer_supply = aggregate_offer_supply(links, combined_offers)
    honest_offer_claim = honest_offer_supply["deduplicated_diversity_claim_bps"]
    after_sybil_claim = combined_offer_supply[
        "deduplicated_diversity_claim_bps"
    ]
    sybil_naive_inflation_bps = (
        combined_offer_supply["naive_identity_net_capacity_bps"]
        - honest_offer_supply["naive_identity_net_capacity_bps"]
    )
    sybil_claim_delta_bps = after_sybil_claim - honest_offer_claim
    naive_identity_sum_bps = combined_offer_supply[
        "naive_identity_net_capacity_bps"
    ]
    dedup_removed_bps = combined_offer_supply[
        "per_physical_link_dedup_removed_bps"
    ]

    reservations = _simulate_reservations(participant_count, seed, full_claim)
    low_budget_reservations = _simulate_reservations(
        participant_count,
        seed,
        LOW_BUDGET_ADMISSION_BPS,
        attempt_limit=LOW_BUDGET_RESERVATION_ATTEMPTS,
        record_limit=LOW_BUDGET_RESERVATION_RECORDS,
    )
    independent_added_links = physical_link_count - base_link_count
    independent_added_useful_links = sum(
        int(link.reachable_audited_net_bps > 0) for link in links[base_link_count:]
    )

    comparisons = {
        "base_honest_participant_count": base_honest_count,
        "base_physical_link_count": base_link_count,
        "base_diversity_discounted_useful_claim_bps": base_claim,
        "honest_independent_addition_count": (
            participant_count - base_honest_count
        ),
        "honest_independent_added_physical_link_count": independent_added_links,
        "honest_independent_added_useful_link_count": independent_added_useful_links,
        "after_honest_additions_useful_claim_bps": full_claim,
        "honest_independent_addition_delta_bps": full_claim - base_claim,
        "honest_offer_identity_count": honest_offer_supply["offer_identity_count"],
        "honest_offer_naive_identity_net_capacity_bps": honest_offer_supply[
            "naive_identity_net_capacity_bps"
        ],
        "honest_offer_deduplicated_physical_link_count": honest_offer_supply[
            "deduplicated_physical_link_count"
        ],
        "honest_offer_deduplicated_net_capacity_bps": honest_offer_supply[
            "deduplicated_net_capacity_bps"
        ],
        "honest_offer_deduplicated_useful_claim_bps": honest_offer_claim,
        "same_link_sybil_identity_count": sybil_identity_count,
        "same_link_sybil_naive_identity_inflation_bps": (
            sybil_naive_inflation_bps
        ),
        "honest_plus_sybil_offer_identity_count": combined_offer_supply[
            "offer_identity_count"
        ],
        "honest_plus_sybil_deduplicated_physical_link_count": (
            combined_offer_supply["deduplicated_physical_link_count"]
        ),
        "honest_plus_sybil_deduplicated_net_capacity_bps": (
            combined_offer_supply["deduplicated_net_capacity_bps"]
        ),
        "after_same_link_sybils_useful_claim_bps": after_sybil_claim,
        "same_link_sybil_useful_claim_delta_bps": sybil_claim_delta_bps,
        "naive_identity_sum_bps": naive_identity_sum_bps,
        "per_physical_link_dedup_removed_bps": dedup_removed_bps,
    }
    checks = {
        "independent_measured_links_increase_useful_bandwidth": (
            independent_added_useful_links > 0 and full_claim > base_claim
        ),
        "same_link_sybil_identities_add_zero": (
            honest_offer_claim == full_claim
            and after_sybil_claim == honest_offer_claim
            and sybil_claim_delta_bps == 0
            and sybil_naive_inflation_bps > 0
        ),
        "offer_dedup_reconstructs_physical_supply": (
            honest_offer_supply["deduplicated_net_capacity_bps"] == raw_net
            and combined_offer_supply["deduplicated_net_capacity_bps"] == raw_net
            and combined_offer_supply["deduplicated_physical_link_count"]
            == physical_link_count
        ),
        "per_link_dedup_removes_identity_overcount": dedup_removed_bps > 0,
        "diversity_discount_reduces_claim": 0 < full_claim < raw_net,
        "correlated_failure_reduces_claim": 0 <= post_failure_claim < full_claim,
        "admission_within_diversity_discounted_claim": (
            reservations["admitted_bps"] <= full_claim
        ),
        "admission_within_reachable_audited_net_capacity": (
            reservations["admitted_bps"] <= raw_net
        ),
        "reservation_count_within_bound": (
            reservations["admitted_reservation_count"]
            <= reservations["reservation_record_limit"]
        ),
        "reservation_partitions_are_exact": _reservation_partitions_exact(
            reservations
        ),
        "low_budget_fixture_exercises_capacity_rejection": (
            low_budget_reservations["rejected_capacity_count"] > 0
            and low_budget_reservations["rejected_capacity_bps"] > 0
        ),
        "low_budget_fixture_partitions_are_exact": (
            _reservation_partitions_exact(low_budget_reservations)
        ),
        "headroom_conservation_is_exact": (
            full_aggregate["raw"]["reachable_audited_before_headroom_bps"]
            == raw_net
            + full_aggregate["raw"]["useful_links_applied_headroom_bps"]
        ),
        "every_link_preserves_protected_headroom": all(
            0 < link.protected_headroom_bps < link.advertised_bps
            for link in links
        ),
    }
    if not all(checks.values()):
        failed = sorted(name for name, passed in checks.items() if not passed)
        raise ValueError(f"scenario invariant failure: {failed}")

    return {
        "participant_count": participant_count,
        "scenario_seed": seed,
        "population": {
            "honest_identity_count": participant_count,
            "same_link_sybil_identity_count": sybil_identity_count,
            "total_offer_identity_count": combined_offer_supply[
                "offer_identity_count"
            ],
            "deduplicated_physical_link_count": combined_offer_supply[
                "deduplicated_physical_link_count"
            ],
        },
        "raw_aggregates": full_aggregate["raw"],
        "observed_distributions": full_aggregate["observed_distributions"],
        "diversity_and_correlated_failure": full_aggregate[
            "diversity_and_correlated_failure"
        ],
        "identity_and_scaling_comparisons": comparisons,
        "bounded_reservation_admission": reservations,
        "low_budget_capacity_rejection_fixture": low_budget_reservations,
        "checked_invariants": checks,
    }


def _distribution_records(
    distribution: Sequence[tuple[str, int, int]], value_key: str
) -> list[dict[str, object]]:
    return [
        {
            "class": label,
            value_key: value,
            "weight_basis_points": weight,
        }
        for label, value, weight in distribution
    ]


def build_candidate() -> dict[str, object]:
    """Build the fixed reviewed scenario set."""

    scenarios = [simulate_scenario(size, ROOT_SEED) for size in SCENARIO_SIZES]
    checked_results = {
        "independent_measured_links_increase_useful_bandwidth": all(
            scenario["checked_invariants"][
                "independent_measured_links_increase_useful_bandwidth"
            ]
            for scenario in scenarios
        ),
        "same_link_sybil_identities_add_zero": all(
            scenario["checked_invariants"][
                "same_link_sybil_identities_add_zero"
            ]
            for scenario in scenarios
        ),
        "correlated_failure_and_diversity_reduce_claims": all(
            scenario["checked_invariants"]["diversity_discount_reduces_claim"]
            and scenario["checked_invariants"][
                "correlated_failure_reduces_claim"
            ]
            for scenario in scenarios
        ),
        "admission_never_exceeds_reachable_audited_net_capacity": all(
            scenario["checked_invariants"][
                "admission_within_reachable_audited_net_capacity"
            ]
            for scenario in scenarios
        ),
        "offer_to_physical_link_dedup_is_conserved": all(
            scenario["checked_invariants"][
                "offer_dedup_reconstructs_physical_supply"
            ]
            for scenario in scenarios
        ),
        "low_budget_capacity_rejection_and_partitions_are_exercised": all(
            scenario["checked_invariants"][
                "low_budget_fixture_exercises_capacity_rejection"
            ]
            and scenario["checked_invariants"][
                "low_budget_fixture_partitions_are_exact"
            ]
            for scenario in scenarios
        ),
        "headroom_conservation_is_exact": all(
            scenario["checked_invariants"]["headroom_conservation_is_exact"]
            for scenario in scenarios
        ),
    }
    checked_results["every_scenario_invariant_holds"] = all(
        all(scenario["checked_invariants"].values()) for scenario in scenarios
    )
    checked_results["all_reviewed_invariants_hold"] = all(
        checked_results.values()
    )

    return {
        "artifact": {
            "format": "wobbegong-relay-capacity-scaling-simulation",
            "version": 1,
            "classification": ["synthetic", "non-predictive", "non-product"],
            "purpose": (
                "Demonstrate conservative physical-link relay accounting and "
                "identity-abuse invariants without making a deployment forecast."
            ),
            "arithmetic": "integer-only bits-per-second and basis points",
            "moratoria": {
                "crypto-economic": "active; no credits, rewards, auctions, or value",
                "workload-safety": (
                    "active; no anonymous jobs, arbitrary code, or private AI work"
                ),
            },
            "platform_delivery_order": [
                "linux-desktop",
                "grapheneos-no-google",
                "android",
                "apple",
            ],
        },
        "simulation_contract": {
            "root_seed_u64": ROOT_SEED,
            "scenario_participant_counts": list(SCENARIO_SIZES),
            "deterministic_generator": (
                "keyed SplitMix64 draws; no platform RNG, clock, network, or float"
            ),
            "runtime_and_input_bounds": {
                "maximum_scenarios": MAX_SCENARIOS,
                "minimum_participants_per_scenario": MIN_PARTICIPANTS,
                "maximum_participants_per_scenario": MAX_PARTICIPANTS,
                "maximum_total_participant_records": MAX_TOTAL_PARTICIPANTS,
                "maximum_offer_identities_per_scenario": (
                    MAX_OFFER_IDENTITIES_PER_SCENARIO
                ),
                "maximum_reservation_attempts_per_scenario": (
                    MAX_RESERVATION_ATTEMPTS_PER_SCENARIO
                ),
                "maximum_reservation_records_per_scenario": (
                    MAX_RESERVATION_RECORDS_PER_SCENARIO
                ),
                "low_budget_fixture_attempts_per_scenario": (
                    LOW_BUDGET_RESERVATION_ATTEMPTS
                ),
                "maximum_baseline_input_bytes": MAX_BASELINE_BYTES,
                "maximum_json_nesting": MAX_JSON_DEPTH,
            },
            "assumptions": {
                "base_honest_cohort_basis_points": BASE_HONEST_BASIS_POINTS,
                "base_honest_shared_link_probability_basis_points": (
                    SHARED_HONEST_LINK_BASIS_POINTS
                ),
                "final_honest_cohort_gets_new_physical_links": True,
                "same_link_sybil_identities_basis_points_of_honest": (
                    SYBIL_IDENTITIES_BASIS_POINTS
                ),
                "target_links_per_failure_domain": LINKS_PER_FAILURE_DOMAIN_TARGET,
                "core_failure_domain_assignment_basis_points": (
                    CORE_FAILURE_DOMAIN_ASSIGNMENT_BASIS_POINTS
                ),
                "reachability_basis_points": REACHABILITY_BASIS_POINTS,
                "independent_audit_basis_points": (
                    INDEPENDENT_AUDIT_BASIS_POINTS
                ),
                "per_link_deduplication": (
                    "all honest and Sybil identities naming one physical link "
                    "share one measured net-capacity entry"
                ),
                "admission_budget": (
                    "diversity-discounted reachable, independently audited, "
                    "churn-available measured lower bound after headroom"
                ),
                "low_budget_capacity_rejection_fixture": {
                    "admission_budget_bps": LOW_BUDGET_ADMISSION_BPS,
                    "reservation_attempt_limit": (
                        LOW_BUDGET_RESERVATION_ATTEMPTS
                    ),
                    "reservation_record_limit": LOW_BUDGET_RESERVATION_RECORDS,
                    "purpose": (
                        "force capacity rejection independently of the normal "
                        "record-limit path and check exact partitions"
                    ),
                },
            },
            "input_distributions": {
                "physical_link_bandwidth": _distribution_records(
                    BANDWIDTH_DISTRIBUTION, "advertised_bps"
                ),
                "measurement_efficiency": _distribution_records(
                    MEASUREMENT_EFFICIENCY_DISTRIBUTION,
                    "factor_basis_points",
                ),
                "protected_headroom": _distribution_records(
                    HEADROOM_DISTRIBUTION, "factor_basis_points"
                ),
                "churn_window_availability": _distribution_records(
                    CHURN_DISTRIBUTION, "availability_basis_points"
                ),
                "reservation_request": _distribution_records(
                    RESERVATION_DISTRIBUTION, "requested_bps"
                ),
                "failure_domain_diversity_factors_basis_points": {
                    "core_correlated": 6_500,
                    "spread_domain_modulo_3": 8_500,
                    "other_spread_domain": 9_500,
                },
            },
            "limitations": [
                (
                    "Synthetic distributions are illustrative, not measurements "
                    "or forecasts."
                ),
                (
                    "A label cannot prove distinct links, operators, buildings, "
                    "ASNs, or people."
                ),
                (
                    "The model assumes an authoritative physical-link mapping "
                    "that production lacks."
                ),
                (
                    "One seeded observation window cannot establish long-term "
                    "availability or churn."
                ),
                (
                    "No packet forwarding, latency, loss, retries, FEC, demand "
                    "growth, or SLO is simulated."
                ),
                (
                    "The diversity factors are reviewed policy examples, not "
                    "calibrated confidence bounds."
                ),
                (
                    "Greedy reservations demonstrate conservation only; they "
                    "are not a scheduler or market."
                ),
                (
                    "No anonymity, abuse prevention, economic security, or "
                    "product support follows from this output."
                ),
            ],
        },
        "scenarios": scenarios,
        "checked_results": checked_results,
    }


def render_candidate(candidate: dict[str, object]) -> str:
    return json.dumps(
        candidate,
        allow_nan=False,
        ensure_ascii=True,
        indent=2,
        sort_keys=True,
    ) + "\n"


def _scan_json_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(
                    f"JSON nesting exceeds the {MAX_JSON_DEPTH}-level limit"
                )
        elif character in "]}":
            depth -= 1


def strict_json_loads(text: str) -> object:
    """Reject duplicate keys, non-finite constants, floats, and deep JSON."""

    _scan_json_depth(text)

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise ValueError(f"non-standard JSON numeric constant {value!r}")

    def reject_float(value: str) -> object:
        raise ValueError(f"floating-point JSON value {value!r} is not allowed")

    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
        parse_float=reject_float,
    )


def load_reviewed_baseline(path: Path = BASELINE_PATH) -> tuple[str, object]:
    if path.is_symlink():
        raise ValueError("reviewed baseline may not be a symbolic link")
    if not path.is_file():
        raise ValueError(f"reviewed baseline is missing: {path}")
    size = path.stat().st_size
    if size > MAX_BASELINE_BYTES:
        raise ValueError(
            f"reviewed baseline has {size} bytes; limit is {MAX_BASELINE_BYTES}"
        )
    text = path.read_text(encoding="utf-8", errors="strict")
    return text, strict_json_loads(text)


def _has_exact_passing_semantics(document: object) -> bool:
    """Require every reviewed result and scenario invariant to be boolean true."""

    if not isinstance(document, dict):
        return False
    checked_results = document.get("checked_results")
    scenarios = document.get("scenarios")
    if not (
        isinstance(checked_results, dict)
        and bool(checked_results)
        and checked_results.get("all_reviewed_invariants_hold") is True
        and all(value is True for value in checked_results.values())
        and isinstance(scenarios, list)
        and bool(scenarios)
    ):
        return False
    for scenario in scenarios:
        if not isinstance(scenario, dict):
            return False
        invariants = scenario.get("checked_invariants")
        if not (
            isinstance(invariants, dict)
            and bool(invariants)
            and all(value is True for value in invariants.values())
        ):
            return False
    return True


def check_reviewed_baseline(candidate_text: str, path: Path = BASELINE_PATH) -> list[str]:
    errors: list[str] = []
    try:
        candidate = strict_json_loads(candidate_text)
    except (ValueError, json.JSONDecodeError) as error:
        return [f"candidate output is not valid strict JSON: {error}"]
    if not _has_exact_passing_semantics(candidate):
        errors.append(
            "candidate refuses check acceptance: every reviewed result and "
            "scenario invariant must be boolean true"
        )
    try:
        baseline_text, baseline = load_reviewed_baseline(path)
    except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as error:
        return [str(error)]
    if not isinstance(baseline, dict):
        errors.append("reviewed baseline root must be a JSON object")
    if not _has_exact_passing_semantics(baseline):
        errors.append(
            "reviewed baseline refuses check acceptance: every reviewed result "
            "and scenario invariant must be boolean true"
        )
    if render_candidate(baseline) != baseline_text:
        errors.append("reviewed baseline is not in canonical deterministic JSON form")
    if baseline_text != candidate_text:
        errors.append("candidate output differs from reviewed baseline.v1.json")
    return errors


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Print the deterministic synthetic relay-capacity candidate JSON."
        )
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare candidate output with baseline.v1.json without rewriting it",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    candidate_text = render_candidate(build_candidate())
    sys.stdout.write(candidate_text)
    if not args.check:
        return 0
    errors = check_reviewed_baseline(candidate_text)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "relay simulation candidate matches reviewed baseline; no files rewritten",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
