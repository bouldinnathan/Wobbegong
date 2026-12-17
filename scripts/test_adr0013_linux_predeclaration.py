#!/usr/bin/env python3
"""Regression tests for the ADR-0013 Linux predeclaration gate."""

from __future__ import annotations

import copy
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

import validate_adr0013_linux_predeclaration as validator  # noqa: E402
from validate_adr0013_linux_predeclaration import (  # noqa: E402
    MAX_ARRAY_ITEMS,
    MAX_ARTIFACT_BYTES,
    MAX_DOCUMENT_BYTES,
    MAX_INTEGER,
    MAX_RAW_RECORD_BYTES,
    MAX_TOTAL_ARTIFACT_BYTES,
    NONCLAIMS,
    PLATFORM_ORDER,
    ACCESSIBILITY_MODALITIES,
    ACCESSIBILITY_PHASES,
    ACCESSIBILITY_SEMANTICS,
    ACCESSIBILITY_TRANSITIONS,
    CANDIDATE_PATHS,
    HARD_GATE_IDS,
    METRIC_CATEGORIES,
    RAW_RECORD_ALLOWED_FIELDS,
    RAW_RECORD_ATTEMPT_COHERENCE,
    RAW_RECORD_CONTRACT_ID,
    RAW_RECORD_DIGEST_FIELD,
    RAW_RECORD_PREDECLARATION_REFERENCES,
    RAW_RECORD_REQUIRED_FIELDS,
    REQUIRED_ARTIFACT_ROLES,
    SCORING_DIMENSIONS,
    VERTICAL_SLICE_SECTIONS,
    WORKLOAD_CATEGORIES,
    FORBIDDEN_PRIVACY_FIELDS,
    RepositoryVerificationContext,
    ValidationFailure,
    canonical_json_line,
    derive_raw_record_lookup,
    discover_repository_commit,
    discover_repository_object_format,
    load_predeclaration,
    load_predeclaration_bytes,
    validate_predeclaration,
    validate_raw_record_bytes,
)


EXAMPLE = (
    ROOT
    / "measurements"
    / "adr-0013-linux-desktop"
    / "predeclaration.incomplete.v1.json"
)
SCHEMA = EXAMPLE.with_name("predeclaration.schema.v1.json")
RAW_RECORD_CONTRACT = EXAMPLE.with_name("raw-record.contract.v1.json")
VALIDATOR = SCRIPTS / "validate_adr0013_linux_predeclaration.py"


def _git(repository: Path, *arguments: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repository), *arguments],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(result.stderr.decode("utf-8", "replace"))
    return result.stdout.decode("ascii", "strict").strip()


def _raw_record_contract() -> dict[str, object]:
    return {
        "allowed_fields": RAW_RECORD_ALLOWED_FIELDS,
        "attempt_coherence": RAW_RECORD_ATTEMPT_COHERENCE,
        "contract_id": RAW_RECORD_CONTRACT_ID,
        "contract_version": {"major": 1, "minor": 0},
        "forbidden_fields": FORBIDDEN_PRIVACY_FIELDS,
        "max_record_bytes": MAX_RAW_RECORD_BYTES,
        "predeclaration_digest": {
            "algorithm": "sha256",
            "field": RAW_RECORD_DIGEST_FIELD,
            "required": True,
        },
        "predeclaration_references": RAW_RECORD_PREDECLARATION_REFERENCES,
        "reject_unknown_fields": True,
        "repository_commit": {"field": "repository_commit", "required": True},
        "required_fields": RAW_RECORD_REQUIRED_FIELDS,
        "value_profile": "flat_bounded_integer_no_null_no_float",
    }


def _ready_repository(
    repository: Path,
) -> tuple[dict[str, object], Path, RepositoryVerificationContext]:
    _git(repository, "init", "--quiet")
    _git(repository, "config", "user.name", "Wobbegong validator test")
    _git(repository, "config", "user.email", "validator-test@invalid.example")
    object_format = discover_repository_object_format(repository)

    evidence_directory = repository / "evidence"
    evidence_directory.mkdir()
    roles = sorted(
        set(REQUIRED_ARTIFACT_ROLES)
        | {
            "candidate_binary",
            "candidate_source",
            "dependency_lock",
            "instrument_config",
            "measurement_criterion",
            "reproduction_recipe",
            "sample_size_rationale",
            "synthetic_input",
            "toolchain_manifest",
        }
    )
    artifacts: list[dict[str, object]] = []
    artifact_by_role: dict[str, str] = {}
    for role in roles:
        artifact_id = f"artifact_{role}"
        relative_path = f"evidence/{role}.json"
        payload = (
            canonical_json_line(_raw_record_contract())
            if role == "raw_record_schema"
            else canonical_json_line({"test_evidence_role": role})
        )
        (repository / relative_path).write_bytes(payload)
        artifacts.append(
            {
                "artifact_id": artifact_id,
                "path": relative_path,
                "role": role,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "size_bytes": len(payload),
            }
        )
        artifact_by_role[role] = artifact_id

    active = {
        "gtk4_gtk_rs": "candidate_gtk",
        "qt_quick_cxx_qt": "candidate_qt",
        "slint_rust": "candidate_slint",
        "tauri2": "candidate_tauri",
    }
    candidate_coverage: list[dict[str, object]] = []
    for path_id in sorted(CANDIDATE_PATHS):
        if path_id in active:
            candidate_coverage.append(
                {
                    "candidate_id": active[path_id],
                    "path_id": path_id,
                    "status": "active",
                }
            )
        else:
            candidate_coverage.append(
                {
                    "evidence_artifact_id": artifact_by_role[
                        "measurement_criterion"
                    ],
                    "path_id": path_id,
                    "status": "omitted_hard_gate_failure",
                }
            )
    path_by_candidate = {
        candidate_id: path_id for path_id, candidate_id in active.items()
    }
    boundary_by_candidate = {
        "candidate_gtk": "direct_rust_native_widgets",
        "candidate_qt": "generated_rust_cpp_objects",
        "candidate_slint": "direct_rust_scene_graph",
        "candidate_tauri": "bounded_json_ipc",
    }
    candidates = []
    for candidate_id in sorted(path_by_candidate):
        candidates.append(
            {
                "boundary_kind": boundary_by_candidate[candidate_id],
                "build": {
                    "artifact_id": artifact_by_role["candidate_binary"],
                    "dependency_lock_artifact_id": artifact_by_role[
                        "dependency_lock"
                    ],
                    "flags": [],
                    "instrumentation_changes_timing": False,
                    "profile": "release",
                    "recipe_artifact_id": artifact_by_role[
                        "reproduction_recipe"
                    ],
                    "source_artifact_id": artifact_by_role["candidate_source"],
                    "toolchain_artifact_id": artifact_by_role[
                        "toolchain_manifest"
                    ],
                },
                "candidate_id": candidate_id,
                "framework": {"name": candidate_id, "version": "1.0.0-test"},
                "path_id": path_by_candidate[candidate_id],
                "process_model": "in_process",
                "role": (
                    "gtk_control"
                    if candidate_id == "candidate_gtk"
                    else "serious_candidate"
                ),
            }
        )

    def hardware(reference: bool) -> dict[str, object]:
        return {
            "architecture": "x86_64",
            "audio_profile": "synthetic_test_audio",
            "cpu_model": "synthetic_test_cpu",
            "display_profile": "synthetic_test_display",
            "driver_versions": ["synthetic-test-driver-1"],
            "firmware_version": "synthetic-test-firmware-1",
            "gpu_model": "synthetic_test_gpu",
            "installed_memory_bytes": 8 * 1024 * 1024 * 1024 if reference else 1,
            "logical_threads": 2,
            "network_profile": "isolated_test_network",
            "physical_cores": 1,
            "storage_filesystem": "synthetic_test_filesystem",
            "storage_model": "synthetic_test_storage",
        }

    environments = []
    first = True
    for family in ("arch", "debian"):
        for desktop in ("gnome", "kde"):
            for session in ("wayland", "x11"):
                reference = first
                first = False
                environments.append(
                    {
                        "desktop": {
                            "compositor": "1.0-test",
                            "desktop_environment": desktop,
                            "scale_percent": 200 if reference else 100,
                            "session_type": session,
                        },
                        "distribution": {
                            "family": family,
                            "kernel": "6.0-test",
                            "release": "1.0-test",
                            "repository_snapshot": (
                                "2026-01-01" if family == "arch" else "test-snapshot-1"
                            ),
                        },
                        "environment_id": f"environment_{family}_{desktop}_{session}",
                        "hardware": hardware(reference),
                        "inventory_artifact_id": artifact_by_role[
                            "instrument_config"
                        ],
                        "reference_8_gib": reference,
                    }
                )
    environments.sort(key=lambda entry: str(entry["environment_id"]))

    workload_artifacts = sorted(
        [
            artifact_by_role["functional_fixture"],
            artifact_by_role["synthetic_input"],
            artifact_by_role["vertical_slice"],
        ]
    )
    workloads = [
        {
            "artifact_ids": workload_artifacts,
            "cache_state": "not_applicable",
            "category": category,
            "input_class": "synthetic",
            "vertical_slice_sections": (
                VERTICAL_SLICE_SECTIONS
                if category == "common_vertical_slice"
                else []
            ),
            "workload_id": f"workload_{category}",
        }
        for category in sorted(WORKLOAD_CATEGORIES)
    ]

    scored_categories = sorted(METRIC_CATEGORIES)[: len(SCORING_DIMENSIONS)]
    metrics: list[dict[str, object]] = []
    for category in sorted(METRIC_CATEGORIES):
        scored = category in scored_categories
        metrics.append(
            {
                "applicability": {"status": "measured"},
                "boundary": {"end": "test_end", "start": "test_start"},
                "category": category,
                "decision": (
                    {
                        "comparator": "lte",
                        "kind": "threshold",
                        "unit": "test_units",
                        "value": 1,
                    }
                    if scored
                    else {"kind": "descriptive"}
                ),
                "decision_use": "scored" if scored else "descriptive",
                "direction": "lower_is_better" if scored else "none",
                "hard_gate_ids": [],
                "instrument": {
                    "artifact_id": artifact_by_role["instrument_config"],
                    "name": "synthetic_test_instrument",
                    "version": "1.0-test",
                },
                "metric_id": f"metric_{category}",
                "statistic": {"confidence_interval": False, "primary": "count"},
                "unit": "test_units",
            }
        )
    for gate_id in sorted(HARD_GATE_IDS):
        metrics.append(
            {
                "applicability": {"status": "measured"},
                "boundary": {"end": "test_end", "start": "test_start"},
                "category": "command_latency",
                "decision": {
                    "artifact_id": artifact_by_role["measurement_criterion"],
                    "kind": "rubric",
                },
                "decision_use": "hard_gate",
                "direction": "none",
                "hard_gate_ids": [gate_id],
                "instrument": {
                    "artifact_id": artifact_by_role["instrument_config"],
                    "name": "synthetic_test_instrument",
                    "version": "1.0-test",
                },
                "metric_id": f"metric_gate_{gate_id}",
                "statistic": {"confidence_interval": False, "primary": "count"},
                "unit": "test_units",
            }
        )
    metrics.sort(key=lambda entry: str(entry["metric_id"]))

    candidate_ids = sorted(active.values())
    environment_ids = sorted(str(entry["environment_id"]) for entry in environments)
    workload_ids = sorted(str(entry["workload_id"]) for entry in workloads)
    metric_ids = sorted(str(entry["metric_id"]) for entry in metrics)
    trial_plans = [
        {
            "candidate_ids": candidate_ids,
            "coverage_model": "full_cartesian_product",
            "environment_ids": environment_ids,
            "exclusion_rules": [
                {
                    "predicate": "environment_admission_failed_before_candidate_start",
                    "requires_before_candidate_start": True,
                    "rule_id": "prestart_environment_rejection",
                }
            ],
            "failure_policy": {
                "candidate_failure": "retain_and_count",
                "environment_failure": "retain_and_apply_only_predeclared_exclusion",
                "raw_attempts_retained": True,
                "rejected_run": "retain_and_count",
                "timeout": "retain_as_failure_and_tail",
            },
            "independent_unit": "machine_run",
            "metric_ids": metric_ids,
            "order": {"method": "seeded_randomized", "seed_sha256": "0" * 64},
            "statistics": {
                "confidence_level_bps": 9500,
                "confidence_method": "analytical",
                "quantiles_bps": [5000, 9500, 9900],
                "resamples": 0,
                "sample_size_rationale_artifact_id": artifact_by_role[
                    "sample_size_rationale"
                ],
            },
            "timeout_ns": 1,
            "trial_count": 2,
            "trial_plan_id": "test_full_cartesian_plan",
            "warmup_count": 1,
            "workload_ids": workload_ids,
        }
    ]
    hard_gates = [
        {
            "candidate_ids": candidate_ids,
            "criterion_artifact_id": artifact_by_role["measurement_criterion"],
            "evidence_metric_ids": [f"metric_gate_{gate_id}"],
            "failure_disposition": "ineligible_before_scoring",
            "gate_id": gate_id,
        }
        for gate_id in sorted(HARD_GATE_IDS)
    ]
    dimensions = sorted(SCORING_DIMENSIONS)
    scored_metric_ids = [f"metric_{category}" for category in scored_categories]
    scoring = {
        "dimensions": [
            {
                "component_metric_ids": [scored_metric_ids[index]],
                "dimension_id": dimension,
                "normalization": "predeclared_fixed",
                "rubric_artifact_id": artifact_by_role["measurement_criterion"],
                "weight_bps": 2000,
            }
            for index, dimension in enumerate(dimensions)
        ],
        "hard_gate_first": True,
        "later_platform_unknown_policy": "cannot_reduce_linux_hard_gate",
        "pareto_dimensions": [
            {"dimension_id": dimension, "direction": "lower_is_better"}
            for dimension in dimensions
        ],
        "status": "predeclared",
        "tie_policy": "no_automatic_winner",
    }
    document: dict[str, object] = {
        "accessibility": {
            "automated_only_can_pass": False,
            "critical_defect_policy_artifact_id": artifact_by_role[
                "measurement_criterion"
            ],
            "hostile_enumeration_phases": ACCESSIBILITY_PHASES,
            "hostile_enumeration_transitions": ACCESSIBILITY_TRANSITIONS,
            "manual_disabled_user_sessions_required": True,
            "modalities": ACCESSIBILITY_MODALITIES,
            "participant_reporting": "aggregate_only_no_direct_identifiers",
            "planned_disabled_user_sessions": 1,
            "semantic_checks": ACCESSIBILITY_SEMANTICS,
            "status": "predeclared",
            "task_protocol_artifact_id": artifact_by_role[
                "measurement_criterion"
            ],
        },
        "artifacts": artifacts,
        "candidate_coverage": candidate_coverage,
        "candidates": candidates,
        "classification": "experimental_linux_desktop_measurement_predeclaration",
        "collection_readiness": "collection_ready",
        "contract_id": "org.wobbegong.measurement.adr-0013-linux-desktop-predeclaration/v1",
        "contract_version": {"major": 1, "minor": 0},
        "decision": {
            "adr_id": "ADR-0013",
            "adr_path": "docs/adrs/0013-linux-desktop-client-and-ffi-strategy.md",
            "performance_budgets_path": "docs/PERFORMANCE_BUDGETS.md",
        },
        "environments": environments,
        "hard_gates": hard_gates,
        "metrics": metrics,
        "moratoria": {
            "crypto_economic": {
                "prohibits": "live_or_transferable_value_and_market_paths",
                "status": "active",
            },
            "independent": True,
            "wire_denial": "both",
            "workload_safety": {
                "prohibits": "external_arbitrary_or_private_workloads",
                "status": "active",
            },
        },
        "nonclaims": NONCLAIMS,
        "platform": {
            "delivery_order": PLATFORM_ORDER,
            "early_probe": "none",
            "later_platform_artifacts": [],
            "measurement_stage": "linux_desktop",
        },
        "privacy": {
            "direct_identifiers_collected": False,
            "forbidden_fields": FORBIDDEN_PRIVACY_FIELDS,
            "hardware_fingerprinting_risk_acknowledged": True,
            "participant_reporting": "aggregate_only_no_direct_identifiers",
            "raw_access": "restricted_redacted",
            "stable_cross_route_ids_collected": False,
        },
        "result_binding": {
            "predeclaration_digest_algorithm": "sha256",
            "raw_record_schema_artifact_id": artifact_by_role["raw_record_schema"],
            "raw_records_must_bind_digest": True,
            "raw_records_must_bind_repository_commit": True,
            "status": "predeclared",
        },
        "scoring": scoring,
        "source": {"dirty": False, "object_format": object_format, "status": "recorded"},
        "state": "frozen",
        "trial_plans": trial_plans,
        "workloads": workloads,
    }
    predeclaration = repository / "measurements" / "ready.test.json"
    predeclaration.parent.mkdir()
    payload = canonical_json_line(document)
    predeclaration.write_bytes(payload)
    _git(repository, "add", "--all")
    _git(repository, "commit", "--quiet", "-m", "synthetic validator evidence")
    repository_commit = discover_repository_commit(repository)
    context = RepositoryVerificationContext(
        repository_root=repository.resolve(strict=True),
        repository_commit=repository_commit,
        repository_object_format=object_format,
        predeclaration_path=predeclaration.resolve(strict=True),
        predeclaration_sha256=hashlib.sha256(payload).hexdigest(),
    )
    return document, predeclaration, context


def _commit_ready_document(
    repository: Path,
    predeclaration: Path,
    document: dict[str, object],
    *,
    message: str,
) -> RepositoryVerificationContext:
    payload = canonical_json_line(document)
    predeclaration.write_bytes(payload)
    relative = predeclaration.relative_to(repository).as_posix()
    _git(repository, "add", "--", relative)
    _git(repository, "commit", "--quiet", "-m", message)
    return RepositoryVerificationContext(
        repository_root=repository.resolve(strict=True),
        repository_commit=discover_repository_commit(repository),
        repository_object_format=discover_repository_object_format(repository),
        predeclaration_path=predeclaration.resolve(strict=True),
        predeclaration_sha256=hashlib.sha256(payload).hexdigest(),
    )


class PredeclarationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.payload = EXAMPLE.read_bytes()
        cls.document = load_predeclaration_bytes(cls.payload)

    def errors_for(
        self, mutation: dict[str, object], *, ready: bool = False
    ) -> list[str]:
        return validate_predeclaration(
            mutation,
            require_collection_ready=ready,
        )

    def assert_error_contains(
        self, mutation: dict[str, object], needle: str, *, ready: bool = False
    ) -> None:
        errors = self.errors_for(mutation, ready=ready)
        self.assertTrue(
            any(needle in error for error in errors),
            f"missing {needle!r} in {errors!r}",
        )

    def test_committed_example_is_canonical_structurally_valid_and_stable(self) -> None:
        document, digest = load_predeclaration(EXAMPLE)
        self.assertEqual(document, self.document)
        self.assertEqual(self.payload, canonical_json_line(document))
        self.assertEqual(
            digest,
            "a2e072207478a9e2cd705a907d7483d6fde96ff70149750fa5627a59ba3db29b",
        )
        self.assertEqual(
            validate_predeclaration(document, require_collection_ready=False), []
        )

    def test_committed_raw_record_contract_matches_validator_constants(self) -> None:
        payload = RAW_RECORD_CONTRACT.read_bytes()
        contract = load_predeclaration_bytes(payload)
        expected = _raw_record_contract()
        self.assertEqual(contract, expected)
        self.assertEqual(payload, canonical_json_line(expected))
        self.assertEqual(
            hashlib.sha256(payload).hexdigest(),
            "6d46b235f216ab9045c8c11bcca78e28d6a8eb61187165321e913a4165671403",
        )
        errors: list[str] = []
        validator._validate_raw_record_contract(contract, errors)
        self.assertEqual(errors, [])

    def test_incomplete_example_fails_collection_readiness(self) -> None:
        errors = self.errors_for(self.document, ready=True)
        self.assertTrue(errors)
        self.assertIn(
            "collection is blocked until state=frozen and "
            "collection_readiness=collection_ready",
            errors,
        )
        self.assertTrue(any("three materially different" in error for error in errors))
        self.assertTrue(any("GTK4/gtk-rs" in error for error in errors))
        self.assertTrue(any("accessibility protocol" in error for error in errors))

    def test_default_cli_fails_closed_and_explicit_incomplete_mode_passes(self) -> None:
        default = subprocess.run(
            [sys.executable, str(VALIDATOR), str(EXAMPLE)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(default.returncode, 1)
        self.assertEqual(default.stdout, b"")
        self.assertIn(b"collection is blocked", default.stderr)

        incomplete = subprocess.run(
            [
                sys.executable,
                str(VALIDATOR),
                "--mode",
                "structural-incomplete",
                str(EXAMPLE),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(incomplete.returncode, 0)
        self.assertEqual(incomplete.stderr, b"")
        report = json.loads(incomplete.stdout)
        self.assertEqual(report["collection_ready"], False)
        self.assertEqual(report["passed"], True)

    def test_rejects_whitespace_key_order_missing_lf_and_trailing_data(self) -> None:
        variants = (
            json.dumps(self.document, indent=2, sort_keys=True).encode("ascii") + b"\n",
            self.payload.rstrip(b"\n"),
            self.payload + b"\n",
        )
        for payload in variants:
            with self.subTest(payload=payload[:40]):
                with self.assertRaises(ValidationFailure):
                    load_predeclaration_bytes(payload)

    def test_rejects_duplicate_unknown_float_null_and_boolean_integer_alias(self) -> None:
        duplicate = self.payload.replace(
            b'{"accessibility":',
            b'{"state":"incomplete","accessibility":',
            1,
        )
        with self.assertRaisesRegex(ValidationFailure, "duplicate"):
            load_predeclaration_bytes(duplicate)
        for value in (1.5, None):
            mutation = copy.deepcopy(self.document)
            mutation["surprise"] = value
            with self.subTest(value=value):
                with self.assertRaises(ValidationFailure):
                    load_predeclaration_bytes(canonical_json_line(mutation))
        unknown = copy.deepcopy(self.document)
        unknown["surprise"] = False
        self.assert_error_contains(unknown, "unknown keys")
        alias = copy.deepcopy(self.document)
        alias["moratoria"]["independent"] = 1
        self.assert_error_contains(alias, "both independent moratoria")

    def test_rejects_size_depth_array_string_and_integer_bounds(self) -> None:
        with self.assertRaises(ValidationFailure):
            load_predeclaration_bytes(b"{" + b" " * MAX_DOCUMENT_BYTES + b"}")
        cases = []
        nested: object = True
        for _ in range(14):
            nested = {"x": nested}
        cases.append(nested)
        cases.append([False] * (MAX_ARRAY_ITEMS + 1))
        cases.append("x" * 4_097)
        cases.append(MAX_INTEGER + 1)
        for value in cases:
            with self.subTest(kind=type(value).__name__):
                mutation = copy.deepcopy(self.document)
                mutation["surprise"] = value
                with self.assertRaises(ValidationFailure):
                    canonical_json_line(mutation)

    def test_rejects_symlink_and_oversized_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            link = root / "link.json"
            link.symlink_to(EXAMPLE)
            oversized = root / "oversized.json"
            oversized.write_bytes(b"x" * (MAX_DOCUMENT_BYTES + 1))
            for candidate in (link, oversized, root):
                with self.subTest(candidate=candidate):
                    with self.assertRaises(ValidationFailure):
                        load_predeclaration(candidate)

    def test_requires_exact_active_independent_moratoria(self) -> None:
        for path, value in (
            (("crypto_economic", "status"), "lifted"),
            (("workload_safety", "status"), "lifted"),
            (("wire_denial",), "crypto_economic"),
            (("independent",), False),
        ):
            mutation = copy.deepcopy(self.document)
            target = mutation["moratoria"]
            for component in path[:-1]:
                target = target[component]
            target[path[-1]] = value
            with self.subTest(path=path):
                self.assert_error_contains(mutation, "both independent moratoria")

    def test_requires_linux_only_stage_exact_order_and_no_probe_artifacts(self) -> None:
        mutations = []
        wrong_stage = copy.deepcopy(self.document)
        wrong_stage["platform"]["measurement_stage"] = "grapheneos_no_google"
        mutations.append((wrong_stage, "only the Linux desktop"))
        wrong_order = copy.deepcopy(self.document)
        wrong_order["platform"]["delivery_order"] = list(reversed(PLATFORM_ORDER))
        mutations.append((wrong_order, "delivery order drift"))
        probe = copy.deepcopy(self.document)
        probe["platform"]["early_probe"] = "graphene"
        mutations.append((probe, "cannot authorize"))
        artifact = copy.deepcopy(self.document)
        artifact["platform"]["later_platform_artifacts"] = ["mobile"]
        mutations.append((artifact, "later-platform artifacts"))
        for mutation, needle in mutations:
            with self.subTest(needle=needle):
                self.assert_error_contains(mutation, needle)

    def test_requires_fixed_nonclaims_and_blocks_claim_laundering(self) -> None:
        for replacement in (NONCLAIMS[:-1], sorted(NONCLAIMS + ["benchmark_result"])):
            mutation = copy.deepcopy(self.document)
            mutation["nonclaims"] = replacement
            self.assert_error_contains(mutation, "nonclaims")

    def test_artifacts_require_safe_paths_hashes_roles_and_sorting(self) -> None:
        base = {
            "artifact_id": "artifact_a",
            "path": "measurements/input.json",
            "role": "harness",
            "sha256": "a" * 64,
            "size_bytes": 1,
        }
        mutations = []
        for field, value, needle in (
            ("path", "/tmp/result.json", "unsafe repository-relative path"),
            ("path", "../result.json", "unsafe repository-relative path"),
            ("sha256", "A" * 64, "lowercase SHA-256"),
            ("role", "mobile_binary", "expected one of"),
            ("size_bytes", 0, "expected integer"),
            (
                "size_bytes",
                MAX_ARTIFACT_BYTES + 1,
                "expected integer",
            ),
        ):
            mutation = copy.deepcopy(self.document)
            artifact = dict(base)
            artifact[field] = value
            mutation["artifacts"] = [artifact]
            mutations.append((mutation, needle))
        duplicate = copy.deepcopy(self.document)
        duplicate["artifacts"] = [dict(base), dict(base)]
        mutations.append((duplicate, "duplicate artifact_id"))
        aggregate = copy.deepcopy(self.document)
        aggregate["artifacts"] = [
            {
                **base,
                "artifact_id": f"artifact_{suffix}",
                "path": f"measurements/input_{suffix}.json",
                "size_bytes": MAX_ARTIFACT_BYTES,
            }
            for suffix in ("a", "b", "c", "d", "e")
        ]
        self.assertGreater(
            sum(item["size_bytes"] for item in aggregate["artifacts"]),
            MAX_TOTAL_ARTIFACT_BYTES,
        )
        mutations.append((aggregate, "aggregate declared size"))
        for mutation, needle in mutations:
            with self.subTest(needle=needle):
                self.assert_error_contains(mutation, needle)

    def test_unpinned_source_and_dirty_tree_cannot_be_collection_ready(self) -> None:
        mutation = copy.deepcopy(self.document)
        mutation["source"] = {
            "dirty": True,
            "object_format": "sha1",
            "status": "recorded",
        }
        self.assert_error_contains(mutation, "recorded clean source", ready=True)
        mutation["source"]["object_format"] = "unknown"
        self.assert_error_contains(mutation, "expected one of")
        embedded = copy.deepcopy(self.document)
        embedded["source"] = {
            "commit": "a" * 40,
            "dirty": False,
            "object_format": "sha1",
            "status": "recorded",
        }
        self.assert_error_contains(embedded, "unknown keys")

    def test_candidate_coverage_does_not_accept_current_preprobe_labels(self) -> None:
        mutation = copy.deepcopy(self.document)
        mutation["candidate_coverage"] = [
            {
                "candidate_id": "pygobject_control",
                "path_id": "gtk4_gtk_rs",
                "status": "active",
            },
            {
                "candidate_id": "sync_qt_preprobe",
                "path_id": "qt_quick_cxx_qt",
                "status": "active",
            },
        ]
        mutation["candidates"] = []
        errors = self.errors_for(mutation, ready=True)
        self.assertTrue(any("active candidate coverage" in error for error in errors))
        self.assertTrue(any("GTK4/gtk-rs" in error for error in errors))
        self.assertTrue(any("three materially different" in error for error in errors))

    def test_scoring_requires_hard_gate_first_fixed_weights_and_pareto_view(self) -> None:
        mutation = copy.deepcopy(self.document)
        mutation["scoring"]["hard_gate_first"] = False
        self.assert_error_contains(mutation, "hard_gate_first")
        mutation = copy.deepcopy(self.document)
        mutation["scoring"]["status"] = "predeclared"
        self.assert_error_contains(mutation, "weights must sum")
        mutation = copy.deepcopy(self.document)
        mutation["scoring"]["later_platform_unknown_policy"] = "penalize_unknown"
        self.assert_error_contains(mutation, "later-platform unknown policy")

    def test_accessibility_cannot_pass_automatically_or_without_manual_protocol(self) -> None:
        mutation = copy.deepcopy(self.document)
        mutation["accessibility"]["automated_only_can_pass"] = True
        self.assert_error_contains(mutation, "automated_only_can_pass")
        mutation = copy.deepcopy(self.document)
        mutation["accessibility"]["manual_disabled_user_sessions_required"] = False
        self.assert_error_contains(mutation, "manual sessions")
        mutation = copy.deepcopy(self.document)
        mutation["accessibility"]["status"] = "predeclared"
        self.assert_error_contains(mutation, "required ADR-0013 coverage")
        self.assert_error_contains(mutation, "positive predeclared")

    def test_privacy_denylist_and_aggregate_reporting_are_mandatory(self) -> None:
        mutations = []
        direct = copy.deepcopy(self.document)
        direct["privacy"]["direct_identifiers_collected"] = True
        mutations.append((direct, "direct_identifiers"))
        no_risk = copy.deepcopy(self.document)
        no_risk["privacy"]["hardware_fingerprinting_risk_acknowledged"] = False
        mutations.append((no_risk, "fingerprinting"))
        raw = copy.deepcopy(self.document)
        raw["privacy"]["participant_reporting"] = "raw_public"
        mutations.append((raw, "aggregate-only"))
        weakened = copy.deepcopy(self.document)
        weakened["privacy"]["forbidden_fields"] = weakened["privacy"]["forbidden_fields"][:-1]
        mutations.append((weakened, "fixed sorted denylist"))
        for mutation, needle in mutations:
            with self.subTest(needle=needle):
                self.assert_error_contains(mutation, needle)

    def test_result_records_must_bind_exact_sha256_predeclaration(self) -> None:
        mutation = copy.deepcopy(self.document)
        mutation["result_binding"]["raw_records_must_bind_digest"] = False
        self.assert_error_contains(mutation, "must bind")
        mutation = copy.deepcopy(self.document)
        mutation["result_binding"]["predeclaration_digest_algorithm"] = "sha1"
        self.assert_error_contains(mutation, "must be sha256")
        self.assert_error_contains(self.document, "digest binding", ready=True)

    def test_failure_policy_cannot_drop_timeout_reject_or_candidate_failure(self) -> None:
        mutation = copy.deepcopy(self.document)
        mutation["trial_plans"] = [
            {
                "candidate_ids": [],
                "coverage_model": "full_cartesian_product",
                "environment_ids": [],
                "exclusion_rules": [],
                "failure_policy": {
                    "candidate_failure": "drop",
                    "environment_failure": "drop",
                    "raw_attempts_retained": False,
                    "rejected_run": "drop",
                    "timeout": "drop",
                },
                "independent_unit": "machine_run",
                "metric_ids": [],
                "order": {"method": "seeded_randomized", "seed_sha256": "a" * 64},
                "statistics": {
                    "confidence_level_bps": 9500,
                    "confidence_method": "analytical",
                    "quantiles_bps": [5000, 9500, 9900],
                    "resamples": 0,
                    "sample_size_rationale_artifact_id": "missing",
                },
                "timeout_ns": 1,
                "trial_count": 2,
                "trial_plan_id": "hostile_plan",
                "warmup_count": 1,
                "workload_ids": [],
            }
        ]
        self.assert_error_contains(mutation, "fail-closed policy drift")

    def test_semantic_validation_is_total_under_systematic_type_mutation(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for the synthetic ready fixture")
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            document, _, _ = _ready_repository(Path(temporary))

            paths: list[tuple[object, ...]] = []

            def visit(value: object, path: tuple[object, ...] = ()) -> None:
                if isinstance(value, dict):
                    for key, item in value.items():
                        child = path + (key,)
                        paths.append(child)
                        visit(item, child)
                elif isinstance(value, list):
                    for index, item in enumerate(value):
                        child = path + (index,)
                        paths.append(child)
                        visit(item, child)

            visit(document)
            replacements: tuple[object, ...] = (
                None,
                [],
                {},
                False,
                0,
                "wrong_type",
            )
            for replacement in replacements:
                for ready in (False, True):
                    errors = validate_predeclaration(
                        replacement, require_collection_ready=ready
                    )
                    self.assertTrue(errors)
                    self.assertFalse(
                        any("failed closed on" in error for error in errors),
                        errors,
                    )
            for path in paths:
                for replacement in replacements:
                    mutation = copy.deepcopy(document)
                    target: object = mutation
                    for component in path[:-1]:
                        target = target[component]
                    original = target[path[-1]]
                    if type(original) is type(replacement) and original == replacement:
                        continue
                    target[path[-1]] = copy.deepcopy(replacement)
                    with self.subTest(path=path, replacement=type(replacement)):
                        errors = validate_predeclaration(
                            mutation, require_collection_ready=True
                        )
                        self.assertIsInstance(errors, list)
                        self.assertTrue(errors)
                        self.assertFalse(
                            any("failed closed on" in error for error in errors),
                            errors,
                        )

    def test_parser_rejects_surrogates_and_extreme_nesting_without_traceback(self) -> None:
        surrogate = self.payload.replace(
            b'"experimental_linux_desktop_measurement_predeclaration"',
            b'"\\ud800"',
            1,
        )
        deeply_nested = b'{"x":' + b"[" * 100_000 + b"0" + b"]" * 100_000 + b"}\n"
        for payload in (surrogate, deeply_nested):
            with self.subTest(length=len(payload)):
                with self.assertRaises(ValidationFailure):
                    load_predeclaration_bytes(payload)
                with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
                    path = Path(temporary) / "hostile.json"
                    path.write_bytes(payload)
                    result = subprocess.run(
                        [sys.executable, str(VALIDATOR), str(path)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn(b"Traceback", result.stderr)

    def test_git_helpers_bound_output_deadline_and_discovery_values(self) -> None:
        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        with self.assertRaisesRegex(ValidationFailure, "timed out"):
            validator._consume_bounded_git_stdout(
                process,
                maximum_bytes=1,
                timeout=0.05,
                consume=lambda _chunk: None,
            )
        self.assertIsNotNone(process.poll())

        for discover, payload in (
            (discover_repository_commit, b"latest\n"),
            (discover_repository_commit, b"a" * 40 + b"\nextra\n"),
            (discover_repository_object_format, b"sha512\n"),
            (discover_repository_object_format, b"sha1"),
        ):
            with self.subTest(discover=discover.__name__, payload=payload):
                with mock.patch.object(
                    validator, "_git_output", return_value=payload
                ):
                    with self.assertRaises(ValidationFailure):
                        discover(Path("/unused"))

        if shutil.which("git") is None:
            return
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            repository = Path(temporary).resolve()
            _ready_repository(repository)
            (repository / "untracked-evidence.txt").write_text(
                "bounded metadata output\n", encoding="ascii"
            )
            with self.assertRaisesRegex(ValidationFailure, "output exceeds"):
                validator._git_output(
                    repository,
                    ["status", "--porcelain=v1", "--untracked-files=all"],
                    maximum_bytes=1,
                )

    def test_hostile_ambient_git_state_cannot_redirect_or_fake_cleanliness(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for repository verification")
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            base = Path(temporary).resolve()
            repository = base / "evidence-repository"
            decoy = base / "ambient-decoy"
            repository.mkdir()
            decoy.mkdir()
            document, _, context = _ready_repository(repository)
            _ready_repository(decoy)
            (decoy / "decoy-only.txt").write_text("decoy\n", encoding="ascii")
            _git(decoy, "add", "decoy-only.txt")
            _git(decoy, "commit", "--quiet", "-m", "distinct decoy HEAD")
            decoy_commit = discover_repository_commit(decoy)
            self.assertNotEqual(decoy_commit, context.repository_commit)

            hostile_config = base / "hostile.gitconfig"
            hostile_config.write_text(
                "[core]\n\tfsmonitor = /nonexistent/ambient-monitor\n"
                "\thooksPath = /nonexistent/ambient-hooks\n",
                encoding="ascii",
            )
            (repository / "untracked-real-evidence.txt").write_text(
                "the real repository is dirty\n", encoding="ascii"
            )
            ambient = {
                "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(decoy / ".git" / "objects"),
                "GIT_COMMON_DIR": str(decoy / ".git"),
                "GIT_CONFIG_COUNT": "1",
                "GIT_CONFIG_GLOBAL": str(hostile_config),
                "GIT_CONFIG_KEY_0": "core.fsmonitor",
                "GIT_CONFIG_NOSYSTEM": "0",
                "GIT_CONFIG_SYSTEM": str(hostile_config),
                "GIT_CONFIG_VALUE_0": "/nonexistent/ambient-monitor",
                "GIT_DIR": str(decoy / ".git"),
                "GIT_INDEX_FILE": str(decoy / ".git" / "index"),
                "GIT_NO_REPLACE_OBJECTS": "0",
                "GIT_OBJECT_DIRECTORY": str(decoy / ".git" / "objects"),
                "GIT_OPTIONAL_LOCKS": "1",
                "GIT_REPLACE_REF_BASE": "refs/ambient-replacements/",
                "GIT_WORK_TREE": str(decoy),
            }
            captured_environments: list[dict[str, str]] = []
            real_popen = subprocess.Popen

            def recording_popen(*args: object, **kwargs: object) -> object:
                captured_environments.append(dict(kwargs["env"]))
                return real_popen(*args, **kwargs)

            with (
                mock.patch.dict(os.environ, ambient, clear=False),
                mock.patch.object(
                    validator.subprocess,
                    "Popen",
                    side_effect=recording_popen,
                ),
            ):
                self.assertEqual(
                    discover_repository_commit(repository),
                    context.repository_commit,
                )
                errors = validate_predeclaration(
                    document,
                    require_collection_ready=True,
                    repository_context=context,
                )
            self.assertTrue(
                any("actually clean repository" in error for error in errors),
                errors,
            )
            self.assertTrue(captured_environments)
            controlled_git_values = {
                "GIT_CONFIG_COUNT": "0",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_SYSTEM": os.devnull,
                "GIT_NO_REPLACE_OBJECTS": "1",
                "GIT_OPTIONAL_LOCKS": "0",
            }
            for environment in captured_environments:
                for key, value in controlled_git_values.items():
                    self.assertEqual(environment[key], value)
                for key in set(ambient) - set(controlled_git_values):
                    self.assertNotIn(key, environment)

    def test_hidden_index_flags_and_dirty_submodules_block_collection(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for repository verification")
        for flag in ("--assume-unchanged", "--skip-worktree"):
            with self.subTest(index_flag=flag):
                with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
                    repository = Path(temporary).resolve()
                    document, _, context = _ready_repository(repository)
                    artifact = next(
                        item
                        for item in document["artifacts"]
                        if item["role"] == "candidate_binary"
                    )
                    _git(repository, "update-index", flag, artifact["path"])
                    (repository / artifact["path"]).write_bytes(
                        b"hidden dirty tracked bytes\n"
                    )
                    self.assertEqual(
                        _git(
                            repository,
                            "status",
                            "--porcelain=v1",
                            "--untracked-files=all",
                        ),
                        "",
                    )
                    errors = validate_predeclaration(
                        document,
                        require_collection_ready=True,
                        repository_context=context,
                    )
                    self.assertTrue(
                        any(
                            "assume-unchanged or skip-worktree" in error
                            for error in errors
                        ),
                        errors,
                    )

        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            base = Path(temporary).resolve()
            repository = base / "evidence-repository"
            submodule_source = base / "submodule-source"
            repository.mkdir()
            submodule_source.mkdir()
            document, _, context = _ready_repository(repository)
            _git(submodule_source, "init", "--quiet")
            _git(submodule_source, "config", "user.name", "Synthetic submodule")
            _git(
                submodule_source,
                "config",
                "user.email",
                "submodule-test@invalid.example",
            )
            (submodule_source / "module-evidence.txt").write_text(
                "clean submodule evidence\n", encoding="ascii"
            )
            _git(submodule_source, "add", "module-evidence.txt")
            _git(
                submodule_source,
                "commit",
                "--quiet",
                "-m",
                "synthetic submodule evidence",
            )
            _git(
                repository,
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "--quiet",
                str(submodule_source),
                "nested-module",
            )
            _git(repository, "add", ".gitmodules", "nested-module")
            _git(
                repository,
                "commit",
                "--quiet",
                "-m",
                "add synthetic submodule",
            )
            context = RepositoryVerificationContext(
                repository_root=context.repository_root,
                repository_commit=discover_repository_commit(repository),
                repository_object_format=context.repository_object_format,
                predeclaration_path=context.predeclaration_path,
                predeclaration_sha256=context.predeclaration_sha256,
            )
            (repository / "nested-module" / "module-evidence.txt").write_text(
                "dirty submodule evidence\n", encoding="ascii"
            )
            self.assertEqual(
                _git(
                    repository,
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                    "--ignore-submodules=all",
                ),
                "",
            )
            self.assertNotEqual(
                _git(
                    repository,
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                    "--ignore-submodules=none",
                ),
                "",
            )
            errors = validate_predeclaration(
                document,
                require_collection_ready=True,
                repository_context=context,
            )
            self.assertTrue(
                any("actually clean repository" in error for error in errors),
                errors,
            )

    def test_repository_paths_are_strictly_normalized_and_control_free(self) -> None:
        base = {
            "artifact_id": "artifact_a",
            "path": "evidence/input.json",
            "role": "harness",
            "sha256": "a" * 64,
            "size_bytes": 1,
        }
        for hostile_path in (
            "./evidence/input.json",
            "evidence/./input.json",
            "evidence/input.json/",
            "evidence/input\x00.json",
            "evidence/input\n.json",
            "evidence/input file.json",
        ):
            mutation = copy.deepcopy(self.document)
            artifact = dict(base)
            artifact["path"] = hostile_path
            mutation["artifacts"] = [artifact]
            with self.subTest(path=repr(hostile_path)):
                errors = self.errors_for(mutation)
                self.assertTrue(any("path" in error for error in errors), errors)

    def test_synthetic_collection_ready_repository_and_raw_record_binding(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for repository verification")
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            document, predeclaration, context = _ready_repository(Path(temporary))
            loaded, digest = load_predeclaration(predeclaration)
            self.assertEqual(loaded, document)
            self.assertEqual(digest, context.predeclaration_sha256)
            self.assertEqual(
                validate_predeclaration(
                    document,
                    require_collection_ready=True,
                    repository_context=context,
                ),
                [],
            )
            self.assertEqual(
                validate_predeclaration(document, require_collection_ready=True),
                [
                    "collection-ready validation requires an explicit repository verification context"
                ],
            )
            self.assertNotIn("commit", document["source"])

            standard_output = io.StringIO()
            standard_error = io.StringIO()
            with (
                mock.patch.object(
                    validator, "FIXED_REPOSITORY_ROOT", context.repository_root
                ),
                contextlib.redirect_stdout(standard_output),
                contextlib.redirect_stderr(standard_error),
            ):
                self.assertEqual(validator.main([str(predeclaration)]), 0)
            self.assertEqual(standard_error.getvalue(), "")
            report = json.loads(standard_output.getvalue())
            self.assertEqual(report["repository_commit"], context.repository_commit)
            self.assertEqual(
                report["repository_object_format"],
                context.repository_object_format,
            )
            self.assertEqual(report["sha256"], context.predeclaration_sha256)

            record = {
                "attempt_status": "succeeded",
                "candidate_id": "candidate_gtk",
                "environment_id": "environment_arch_gnome_wayland",
                "metric_id": "metric_active_resources",
                "predeclaration_sha256": context.predeclaration_sha256,
                "repository_commit": context.repository_commit,
                "trial_index": 0,
                "trial_plan_id": "test_full_cartesian_plan",
                "unit": "test_units",
                "value": 1,
                "workload_id": "workload_active",
            }
            contract = _raw_record_contract()
            lookup = derive_raw_record_lookup(
                document, repository_context=context
            )
            self.assertEqual(
                validate_raw_record_bytes(
                    canonical_json_line(record),
                    contract=contract,
                    lookup=lookup,
                ),
                [],
            )
            wrong_commit = dict(record)
            wrong_commit["repository_commit"] = "0" * len(context.repository_commit)
            self.assertTrue(
                any(
                    "repository commit mismatch" in error
                    for error in validate_raw_record_bytes(
                        canonical_json_line(wrong_commit),
                        contract=contract,
                        lookup=lookup,
                    )
                )
            )
            wrong_digest = dict(record)
            wrong_digest["predeclaration_sha256"] = "0" * 64
            self.assertTrue(
                any(
                    "predeclaration digest mismatch" in error
                    for error in validate_raw_record_bytes(
                        canonical_json_line(wrong_digest),
                        contract=contract,
                        lookup=lookup,
                    )
                )
            )
            forbidden = dict(record)
            forbidden["usernames"] = "forbidden"
            self.assertTrue(
                validate_raw_record_bytes(
                    canonical_json_line(forbidden),
                    contract=contract,
                    lookup=lookup,
                )
            )

            wrong_context = RepositoryVerificationContext(
                repository_root=context.repository_root,
                repository_commit="0" * len(context.repository_commit),
                repository_object_format=context.repository_object_format,
                predeclaration_path=context.predeclaration_path,
                predeclaration_sha256=context.predeclaration_sha256,
            )
            self.assertTrue(
                any(
                    "HEAD differs" in error
                    for error in validate_predeclaration(
                        document,
                        require_collection_ready=True,
                        repository_context=wrong_context,
                    )
                )
            )

    def test_raw_record_membership_units_bounds_and_status_coherence(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for repository verification")
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            document, _, context = _ready_repository(Path(temporary).resolve())
            lookup = derive_raw_record_lookup(
                document, repository_context=context
            )
            contract = _raw_record_contract()
            base = {
                "attempt_status": "succeeded",
                "candidate_id": "candidate_gtk",
                "environment_id": "environment_arch_gnome_wayland",
                "metric_id": "metric_active_resources",
                "predeclaration_sha256": context.predeclaration_sha256,
                "repository_commit": context.repository_commit,
                "trial_index": 0,
                "trial_plan_id": "test_full_cartesian_plan",
                "unit": "test_units",
                "value": 1,
                "workload_id": "workload_active",
            }

            def errors_for(record: dict[str, object]) -> list[str]:
                return validate_raw_record_bytes(
                    canonical_json_line(record),
                    contract=contract,
                    lookup=lookup,
                )

            valid_records: list[dict[str, object]] = [dict(base)]
            for status in ("failed", "timeout"):
                record = dict(base)
                record["attempt_status"] = status
                record.pop("value")
                record["failure_kind"] = "synthetic_failure"
                valid_records.append(record)
            rejected_failure = dict(base)
            rejected_failure["attempt_status"] = "rejected"
            rejected_failure.pop("value")
            rejected_failure["failure_kind"] = "synthetic_rejection"
            valid_records.append(rejected_failure)
            rejected_exclusion = dict(base)
            rejected_exclusion["attempt_status"] = "rejected"
            rejected_exclusion.pop("value")
            rejected_exclusion[
                "exclusion_rule_id"
            ] = "prestart_environment_rejection"
            valid_records.append(rejected_exclusion)
            for record in valid_records:
                with self.subTest(valid_status=record["attempt_status"]):
                    self.assertEqual(errors_for(record), [])

            membership_mutations = (
                ("trial_plan_id", "unknown_plan", "trial_plan_id"),
                ("candidate_id", "unknown_candidate", "candidate_id"),
                ("environment_id", "unknown_environment", "environment_id"),
                ("workload_id", "unknown_workload", "workload_id"),
                ("metric_id", "unknown_metric", "metric_id"),
                ("trial_index", 2, "trial_index"),
                ("unit", "wrong_units", "unit does not match"),
            )
            for field, value, needle in membership_mutations:
                record = dict(base)
                record[field] = value
                with self.subTest(membership=field):
                    errors = errors_for(record)
                    self.assertTrue(
                        any(needle in error for error in errors), errors
                    )

            invalid_coherence: list[tuple[dict[str, object], str]] = []
            succeeded_without_value = dict(base)
            succeeded_without_value.pop("value")
            invalid_coherence.append((succeeded_without_value, "succeeded requires"))
            succeeded_with_failure = dict(base)
            succeeded_with_failure["failure_kind"] = "unexpected_failure"
            invalid_coherence.append((succeeded_with_failure, "succeeded requires"))
            succeeded_with_exclusion = dict(base)
            succeeded_with_exclusion[
                "exclusion_rule_id"
            ] = "prestart_environment_rejection"
            invalid_coherence.append((succeeded_with_exclusion, "succeeded requires"))
            for status in ("failed", "timeout"):
                without_failure = dict(base)
                without_failure["attempt_status"] = status
                without_failure.pop("value")
                invalid_coherence.append(
                    (without_failure, f"{status} requires failure_kind")
                )
                with_value = dict(base)
                with_value["attempt_status"] = status
                with_value["failure_kind"] = "synthetic_failure"
                invalid_coherence.append(
                    (with_value, f"{status} requires failure_kind")
                )
                with_exclusion = dict(base)
                with_exclusion["attempt_status"] = status
                with_exclusion.pop("value")
                with_exclusion["failure_kind"] = "synthetic_failure"
                with_exclusion[
                    "exclusion_rule_id"
                ] = "prestart_environment_rejection"
                invalid_coherence.append(
                    (with_exclusion, f"{status} requires failure_kind")
                )
            rejected_neither = dict(base)
            rejected_neither["attempt_status"] = "rejected"
            rejected_neither.pop("value")
            invalid_coherence.append((rejected_neither, "requires exactly one"))
            rejected_both = dict(rejected_neither)
            rejected_both["failure_kind"] = "synthetic_rejection"
            rejected_both[
                "exclusion_rule_id"
            ] = "prestart_environment_rejection"
            invalid_coherence.append((rejected_both, "requires exactly one"))
            rejected_value = dict(base)
            rejected_value["attempt_status"] = "rejected"
            rejected_value["failure_kind"] = "synthetic_rejection"
            invalid_coherence.append((rejected_value, "requires exactly one"))
            rejected_unknown_exclusion = dict(rejected_neither)
            rejected_unknown_exclusion["exclusion_rule_id"] = "unknown_exclusion"
            invalid_coherence.append(
                (rejected_unknown_exclusion, "not declared by the named trial plan")
            )
            for record, needle in invalid_coherence:
                with self.subTest(invalid_status=record["attempt_status"], needle=needle):
                    errors = errors_for(record)
                    self.assertTrue(
                        any(needle in error for error in errors), errors
                    )

            self.assertEqual(
                validate_raw_record_bytes(
                    canonical_json_line(base),
                    contract=contract,
                    lookup=None,
                ),
                ["raw_record: reviewed predeclaration lookup is required"],
            )
            drifted_contract = copy.deepcopy(contract)
            drifted_contract["attempt_coherence"]["succeeded"]["value"] = "optional"
            self.assertTrue(
                any(
                    "attempt_coherence mismatch" in error
                    for error in validate_raw_record_bytes(
                        canonical_json_line(base),
                        contract=drifted_contract,
                        lookup=lookup,
                    )
                )
            )
            drifted_document = copy.deepcopy(document)
            drifted_document["trial_plans"][0]["trial_count"] = 3
            with self.assertRaisesRegex(ValidationFailure, "verified collection-ready"):
                derive_raw_record_lookup(
                    drifted_document,
                    repository_context=context,
                )

    def test_repository_artifacts_are_bounded_tracked_and_component_safe(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for repository verification")

        for scenario, needle in (
            ("declared_hash", "size or SHA-256 mismatch"),
            ("declared_size", "size or SHA-256 mismatch"),
            ("ignored_regular_file", "not tracked exactly once"),
            ("symlinked_component", "cannot be opened safely"),
        ):
            with self.subTest(scenario=scenario):
                with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
                    repository = Path(temporary).resolve()
                    document, predeclaration, _ = _ready_repository(repository)
                    artifact = next(
                        item
                        for item in document["artifacts"]
                        if item["role"] == "candidate_binary"
                    )

                    if scenario == "declared_hash":
                        artifact["sha256"] = "0" * 64
                    elif scenario == "declared_size":
                        artifact["size_bytes"] += 1
                    else:
                        ignored_name = (
                            "ignored-file.json"
                            if scenario == "ignored_regular_file"
                            else "ignored-alias"
                        )
                        (repository / ".gitignore").write_text(
                            ignored_name + "\n", encoding="ascii"
                        )
                        _git(repository, "add", ".gitignore")
                        _git(
                            repository,
                            "commit",
                            "--quiet",
                            "-m",
                            "ignore synthetic hostile evidence",
                        )
                        original = repository / artifact["path"]
                        if scenario == "ignored_regular_file":
                            (repository / ignored_name).write_bytes(
                                original.read_bytes()
                            )
                            artifact["path"] = ignored_name
                        else:
                            (repository / ignored_name).symlink_to(
                                "evidence", target_is_directory=True
                            )
                            artifact["path"] = (
                                f"{ignored_name}/{original.name}"
                            )

                    context = _commit_ready_document(
                        repository,
                        predeclaration,
                        document,
                        message=f"hostile artifact declaration: {scenario}",
                    )
                    self.assertEqual(
                        _git(
                            repository,
                            "status",
                            "--porcelain=v1",
                            "--untracked-files=all",
                        ),
                        "",
                    )
                    errors = validate_predeclaration(
                        document,
                        require_collection_ready=True,
                        repository_context=context,
                    )
                    self.assertTrue(
                        any(needle in error for error in errors),
                        errors,
                    )

    def test_ready_semantics_reject_empty_gates_scores_and_partial_matrices(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for the synthetic ready fixture")
        with tempfile.TemporaryDirectory(dir="/tmp") as temporary:
            document, _, _ = _ready_repository(Path(temporary))
            mutations: list[tuple[dict[str, object], str]] = []

            gate = copy.deepcopy(document)
            gate["hard_gates"][0]["candidate_ids"] = []
            gate["hard_gates"][0]["evidence_metric_ids"] = []
            mutations.append((gate, "hard gate requires"))

            scoring = copy.deepcopy(document)
            scoring["scoring"]["dimensions"][0]["component_metric_ids"] = []
            mutations.append((scoring, "requires component metrics"))

            trial = copy.deepcopy(document)
            trial["trial_plans"][0]["environment_ids"] = trial["trial_plans"][0][
                "environment_ids"
            ][1:]
            mutations.append((trial, "full Cartesian"))

            environment = copy.deepcopy(document)
            environment["environments"] = environment["environments"][1:]
            environment["trial_plans"][0]["environment_ids"] = sorted(
                entry["environment_id"] for entry in environment["environments"]
            )
            mutations.append((environment, "every distribution/desktop/session"))

            workload = copy.deepcopy(document)
            workload["workloads"] = workload["workloads"][1:]
            workload["trial_plans"][0]["workload_ids"] = sorted(
                entry["workload_id"] for entry in workload["workloads"]
            )
            mutations.append((workload, "workload categories incomplete"))

            coverage = copy.deepcopy(document)
            coverage["candidate_coverage"] = coverage["candidate_coverage"][1:]
            mutations.append((coverage, "every ADR-0013 candidate path"))

            for mutation, needle in mutations:
                with self.subTest(needle=needle):
                    errors = validate_predeclaration(
                        mutation, require_collection_ready=True
                    )
                    self.assertTrue(any(needle in error for error in errors), errors)

    def test_schema_is_offline_structural_projection_with_exact_top_level_keys(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), set(self.document))
        self.assertIn("validate_adr0013_linux_predeclaration.py", schema["$comment"])
        artifact = schema["$defs"]["artifact"]
        self.assertIn("size_bytes", artifact["required"])
        self.assertEqual(
            artifact["properties"]["size_bytes"]["maximum"],
            MAX_ARTIFACT_BYTES,
        )
        recorded_source = schema["$defs"]["source"]["oneOf"][1]
        self.assertEqual(
            set(recorded_source["required"]),
            {"dirty", "object_format", "status"},
        )
        self.assertNotIn("commit", recorded_source["properties"])
        ready_binding = schema["$defs"]["result_binding"]["oneOf"][1]
        self.assertIn(
            "raw_records_must_bind_repository_commit",
            ready_binding["required"],
        )


if __name__ == "__main__":
    unittest.main()
