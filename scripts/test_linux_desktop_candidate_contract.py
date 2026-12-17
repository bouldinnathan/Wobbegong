#!/usr/bin/env python3
"""Hostile-input tests for the Linux desktop candidate contract."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

from validate_linux_desktop_candidate_contract import (  # noqa: E402
    BOUNDARY_INVARIANTS,
    CANDIDATE_PATHS,
    CONTRACT_RELATIVE_PATH,
    EVIDENCE_OUTPUTS,
    EXPECTED_CONTRACT,
    EXPECTED_SHA256,
    MAX_CONTRACT_BYTES,
    PLATFORM_ORDER,
    SECTIONS,
    canonical_contract_bytes,
    parse_contract_bytes,
    validate_candidate_contract,
)


SOURCE = ROOT / CONTRACT_RELATIVE_PATH


@contextmanager
def copied_repository() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as temporary:
        repository = Path(temporary)
        destination = repository / CONTRACT_RELATIVE_PATH
        destination.parent.mkdir(parents=True)
        shutil.copyfile(SOURCE, destination)
        yield repository


def contract_path(repository: Path) -> Path:
    return repository / CONTRACT_RELATIVE_PATH


def read_contract(repository: Path) -> dict[str, Any]:
    return json.loads(contract_path(repository).read_text(encoding="utf-8"))


def write_contract(repository: Path, document: dict[str, Any]) -> None:
    contract_path(repository).write_bytes(canonical_contract_bytes(document))


class LinuxDesktopCandidateContractTests(unittest.TestCase):
    def assert_rejected(
        self, repository: Path, marker: str | None = None
    ) -> list[str]:
        errors = validate_candidate_contract(repository)
        self.assertTrue(errors, "hostile candidate contract was accepted")
        if marker is not None:
            self.assertTrue(
                any(marker in error for error in errors),
                f"expected marker {marker!r}; got {errors!r}",
            )
        return errors

    def test_committed_contract_is_exact_canonical_v1(self) -> None:
        self.assertEqual(validate_candidate_contract(ROOT), [])
        raw = SOURCE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EXPECTED_SHA256)
        self.assertEqual(parse_contract_bytes(raw), EXPECTED_CONTRACT)
        self.assertEqual(raw, canonical_contract_bytes(EXPECTED_CONTRACT))

    def test_frozen_scope_counts_and_order_are_explicit(self) -> None:
        self.assertEqual(len(BOUNDARY_INVARIANTS), 7)
        self.assertEqual(len(CANDIDATE_PATHS), 6)
        self.assertEqual(len(SECTIONS), 6)
        self.assertEqual(len(EVIDENCE_OUTPUTS), 11)
        self.assertEqual(
            [entry["path_id"] for entry in CANDIDATE_PATHS],
            sorted(entry["path_id"] for entry in CANDIDATE_PATHS),
        )
        self.assertEqual(
            [section["section_id"] for section in SECTIONS],
            sorted(section["section_id"] for section in SECTIONS),
        )

    def test_rejects_missing_unknown_and_wrong_typed_fields(self) -> None:
        mutations = (
            (
                "missing",
                lambda value: value.pop("boundary_invariants"),
                "missing key 'boundary_invariants'",
            ),
            (
                "unknown",
                lambda value: value.__setitem__("support", True),
                "unknown key 'support'",
            ),
            (
                "wrong-type",
                lambda value: value.__setitem__("sections", {}),
                "expected list",
            ),
        )
        for label, mutate, marker in mutations:
            with self.subTest(label=label), copied_repository() as repository:
                document = read_contract(repository)
                mutate(document)
                write_contract(repository, document)
                self.assert_rejected(repository, marker)

    def test_rejects_platform_order_or_active_platform_drift(self) -> None:
        mutations = (
            lambda value: value["platform"].__setitem__("active", "android"),
            lambda value: value["platform"].__setitem__(
                "delivery_order", list(reversed(PLATFORM_ORDER))
            ),
            lambda value: value["platform"].__setitem__(
                "later_platform_native_work", "allowed"
            ),
        )
        for mutate in mutations:
            with copied_repository() as repository:
                document = read_contract(repository)
                mutate(document)
                write_contract(repository, document)
                self.assert_rejected(repository, "$.platform")

    def test_rejects_moratorium_laundering(self) -> None:
        mutations = (
            lambda value: value["moratoria"]["crypto-economic"].__setitem__(
                "status", "lifted"
            ),
            lambda value: value["moratoria"]["workload-safety"].__setitem__(
                "required_effect", "RunWork"
            ),
            lambda value: value["input_policy"]["prohibited"].remove(
                "requester_supplied_code"
            ),
        )
        for mutate in mutations:
            with copied_repository() as repository:
                document = read_contract(repository)
                mutate(document)
                write_contract(repository, document)
                self.assert_rejected(repository)

    def test_rejects_candidate_and_completion_rule_laundering(self) -> None:
        mutations = (
            lambda value: value["candidate_paths"].pop(),
            lambda value: value["candidate_paths"][1].__setitem__(
                "role", "serious_candidate_path"
            ),
            lambda value: value["completion_rule"].__setitem__(
                "minimum_materially_different_serious_candidates", 1
            ),
            lambda value: value["completion_rule"].__setitem__(
                "omitted_path_requires", "owner_preference"
            ),
        )
        for mutate in mutations:
            with copied_repository() as repository:
                document = read_contract(repository)
                mutate(document)
                write_contract(repository, document)
                self.assert_rejected(repository)

    def test_rejects_vertical_slice_or_boundary_weakening(self) -> None:
        mutations = (
            lambda value: value["sections"].pop(),
            lambda value: value["sections"][3]["required_capabilities"].remove(
                "large_virtualized_timeline"
            ),
            lambda value: value["boundary_invariants"].remove(
                "no_cross_language_unwind"
            ),
            lambda value: value["evidence_outputs"].remove(
                "accessibility_task_record"
            ),
        )
        for mutate in mutations:
            with copied_repository() as repository:
                document = read_contract(repository)
                mutate(document)
                write_contract(repository, document)
                self.assert_rejected(repository)

    def test_rejects_duplicate_float_nonfinite_and_huge_integer(self) -> None:
        raw = SOURCE.read_text(encoding="utf-8")
        hostile = (
            (
                raw.replace(
                    '  "state": "fixture_contract_only"',
                    '  "state": "fixture_contract_only",\n'
                    '  "state": "fixture_contract_only"',
                ),
                "duplicate JSON object key",
            ),
            (raw.replace('"major": 1', '"major": 1.0'), "floating-point"),
            (raw.replace('"major": 1', '"major": NaN'), "non-standard"),
            (
                raw.replace('"major": 1', '"major": ' + "9" * 129),
                "128-digit",
            ),
        )
        for payload, marker in hostile:
            with copied_repository() as repository:
                contract_path(repository).write_text(payload, encoding="utf-8")
                self.assert_rejected(repository, marker)

    def test_rejects_noncanonical_invalid_utf8_nonobject_and_oversize(self) -> None:
        payloads = (
            (b"{\xff}\n", "not UTF-8"),
            (b"[]\n", "root must be an object"),
            (b" " * (MAX_CONTRACT_BYTES + 1), "size exceeds"),
        )
        for payload, marker in payloads:
            with copied_repository() as repository:
                contract_path(repository).write_bytes(payload)
                self.assert_rejected(repository, marker)

        with copied_repository() as repository:
            document = read_contract(repository)
            contract_path(repository).write_text(
                json.dumps(document, sort_keys=True) + "\n", encoding="utf-8"
            )
            self.assert_rejected(repository, "not canonical")

    def test_rejects_symlink_contract(self) -> None:
        with copied_repository() as repository:
            path = contract_path(repository)
            outside = repository / "outside.json"
            outside.write_bytes(path.read_bytes())
            path.unlink()
            path.symlink_to(outside)
            self.assert_rejected(repository, "symbolic links")


if __name__ == "__main__":
    unittest.main()
