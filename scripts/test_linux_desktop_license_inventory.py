#!/usr/bin/env python3
"""Regression tests for the bounded Linux desktop license inventory gate."""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

from validate_linux_desktop_license_inventory import (  # noqa: E402
    MAX_ARRAY_ITEMS,
    MAX_DEPTH,
    MAX_INPUT_BYTES,
    MAX_STRING_BYTES,
    _repo_path,
    main,
    validate_inventory_bytes,
)


class LinuxDesktopLicenseInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.path = ROOT / "licensing/linux-desktop/inventory.v1.json"
        cls.raw = cls.path.read_bytes()
        cls.data = json.loads(cls.raw)
        errors = validate_inventory_bytes(cls.raw)
        if errors:
            raise AssertionError(f"canonical inventory is invalid: {errors}")

    @staticmethod
    def canonical(data: object) -> bytes:
        return (
            json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")

    def rejected_data(self, mutate, needle: str | None = None) -> None:
        data = copy.deepcopy(self.data)
        mutate(data)
        errors = validate_inventory_bytes(self.canonical(data))
        self.assertTrue(errors)
        if needle is not None:
            self.assertTrue(
                any(needle in error for error in errors),
                f"expected {needle!r} in {errors!r}",
            )

    def test_canonical_inventory_passes(self) -> None:
        self.assertEqual(validate_inventory_bytes(self.raw), [])

    def test_cli_accepts_canonical_default(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([]), 0)
        self.assertIn("inventory: valid", output.getvalue())

    def test_rejects_duplicate_keys_and_numbers(self) -> None:
        duplicate = self.raw.replace(
            b"{\n",
            b'{\n  "schema": "org.wobbegong.linux-desktop-license-inventory/v1",\n',
            1,
        )
        cases = (
            duplicate,
            self.raw.replace(b'"public_release": false', b'"public_release": 1', 1),
            self.raw.replace(b'"public_release": false', b'"public_release": NaN', 1),
        )
        for raw in cases:
            with self.subTest(raw=raw[:60]):
                self.assertTrue(validate_inventory_bytes(raw))

    def test_rejects_noncanonical_encoding(self) -> None:
        for raw in (self.raw + b"\n", b" " + self.raw, self.raw.replace(b"  ", b"    ", 1)):
            with self.subTest(raw=raw[:40]):
                errors = validate_inventory_bytes(raw)
                self.assertTrue(any("canonical" in error for error in errors))

    def test_rejects_top_level_schema_drift(self) -> None:
        self.rejected_data(lambda data: data.update(schema="v2"), "schema")

        def add_field(data: dict[str, object]) -> None:
            data["compatibility"] = "approved"

        self.rejected_data(add_field, "extra")

    def test_rejects_scope_platform_and_nonclaim_drift(self) -> None:
        cases = (
            ("platform", "all-platforms"),
            ("later_platform_work", True),
            ("legal_compatibility_conclusion", True),
            ("package_publication", True),
        )
        for key, value in cases:
            with self.subTest(key=key):
                self.rejected_data(
                    lambda data, key=key, value=value: data["scope"].__setitem__(
                        key, value
                    ),
                    f"scope.{key}",
                )

    def test_rejects_either_moratorium_drift(self) -> None:
        for key in (
            "crypto_economic_moratorium",
            "workload_safety_moratorium",
        ):
            with self.subTest(key=key):
                self.rejected_data(
                    lambda data, key=key: data["scope"].__setitem__(key, "lifted"),
                    key,
                )

    def test_rejects_distribution_and_staging_laundering(self) -> None:
        for field in (
            "distribution_authorized",
            "installable",
            "public_release",
            "signed",
        ):
            with self.subTest(field=field):
                def mutate(data: dict[str, object], field: str = field) -> None:
                    record = next(
                        item
                        for item in data["artifacts"]
                        if item["id"] == "linux-spike-staging"
                    )
                    record[field] = True

                self.rejected_data(mutate, field)

    def test_rejects_policy_gap_omission_or_resolution(self) -> None:
        self.rejected_data(
            lambda data: data["policy_gaps"].pop(), "complete unresolved set"
        )

        def resolve(data: dict[str, object]) -> None:
            data["policy_gaps"][0]["status"] = "resolved"

        self.rejected_data(resolve, "must remain 'unresolved'")

    def test_rejects_unsafe_missing_and_unsorted_evidence(self) -> None:
        def unsafe(data: dict[str, object]) -> None:
            data["artifacts"][0]["evidence"][0] = "/tmp/not-repository-evidence"

        def missing(data: dict[str, object]) -> None:
            data["artifacts"][0]["evidence"][0] = "missing-evidence.txt"

        def unsorted(data: dict[str, object]) -> None:
            record = next(
                item for item in data["artifacts"] if item["id"] == "linux-qt6-qml-spike"
            )
            record["evidence"].reverse()

        for mutate, needle in (
            (unsafe, "normalized repository-relative"),
            (missing, "does not name an existing"),
            (unsorted, "sorted"),
        ):
            with self.subTest(needle=needle):
                self.rejected_data(mutate, needle)

    def test_repo_path_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "real.txt").write_text("evidence", encoding="utf-8")
            os.symlink("real.txt", root / "link.txt")
            errors: list[str] = []
            self.assertIsNone(
                _repo_path(root, "link.txt", "evidence", errors, kind="file")
            )
            self.assertTrue(any("symlink" in error for error in errors))

    def test_rejects_artifact_set_sort_and_shape_drift(self) -> None:
        self.rejected_data(
            lambda data: data["artifacts"].pop(), "complete bounded Linux set"
        )
        self.rejected_data(lambda data: data["artifacts"].reverse(), "sorted")

        def extra(data: dict[str, object]) -> None:
            data["artifacts"][0]["surprise"] = False

        self.rejected_data(extra, "extra")

    def test_rejects_artifact_license_claim_drift(self) -> None:
        def claim_unknown(data: dict[str, object]) -> None:
            record = next(
                item for item in data["artifacts"] if item["id"] == "linux-gtk4-spike"
            )
            record["license"].update(
                expression="MIT", status="declared_in_manifest"
            )

        def change_declared(data: dict[str, object]) -> None:
            data["artifacts"][0]["license"]["expression"] = "MIT"

        self.rejected_data(claim_unknown, "license.status")
        self.rejected_data(change_declared, "source evidence")

    def test_rejects_workspace_package_set_and_publish_drift(self) -> None:
        self.rejected_data(
            lambda data: data["workspace_packages"].pop(),
            "exactly match Cargo.toml members",
        )

        def publish(data: dict[str, object]) -> None:
            data["workspace_packages"][0]["publish"] = True

        self.rejected_data(publish, "publish must remain false")
        self.rejected_data(lambda data: data["workspace_packages"].reverse(), "sorted")

    def test_rejects_workspace_manifest_license_drift(self) -> None:
        def mutate_unknown(data: dict[str, object]) -> None:
            record = next(
                item
                for item in data["workspace_packages"]
                if item["name"] == "wobbegong-protocol"
            )
            record["license"]["expression"] = "MIT"

        def mutate_declared(data: dict[str, object]) -> None:
            record = next(
                item
                for item in data["workspace_packages"]
                if item["name"] == "wobbegong-resource-ledger"
            )
            record["license"]["expression"] = "Apache-2.0"

        for mutate in (mutate_unknown, mutate_declared):
            with self.subTest(mutate=mutate.__name__):
                self.rejected_data(mutate, "source evidence")

    def test_rejects_cargo_dependency_set_and_sort_drift(self) -> None:
        def remove_cargo(data: dict[str, object]) -> None:
            index = next(
                index
                for index, item in enumerate(data["dependencies"])
                if item["id"] == "cargo-zmij"
            )
            data["dependencies"].pop(index)

        self.rejected_data(remove_cargo, "lock closure")
        self.rejected_data(lambda data: data["dependencies"].reverse(), "sorted")

    def test_rejects_cargo_lock_identity_drift(self) -> None:
        for field, value in (
            ("version", "9.9.9"),
            ("source", "registry+https://example.invalid/index"),
            ("checksum", "0" * 64),
        ):
            with self.subTest(field=field):
                def mutate(data: dict[str, object], field: str = field, value: str = value) -> None:
                    data["dependencies"][0][field] = value

                self.rejected_data(mutate, field)

    def test_rejects_external_license_observation_drift(self) -> None:
        for field, value in (
            ("expression", "MIT"),
            ("source", "Cargo.lock"),
            ("status", "verified-compatible"),
        ):
            with self.subTest(field=field):
                def mutate(data: dict[str, object], field: str = field, value: str = value) -> None:
                    data["dependencies"][0]["license"][field] = value

                self.rejected_data(mutate, f"license.{field}")

    def test_rejects_system_observation_and_license_drift(self) -> None:
        def system_record(data: dict[str, object]) -> dict[str, object]:
            return next(
                item for item in data["dependencies"] if item["id"] == "system-python"
            )

        cases = (
            (lambda data: system_record(data).__setitem__("version", "3.99"), "version"),
            (lambda data: system_record(data).__setitem__("checksum", "0" * 64), "checksum"),
            (
                lambda data: system_record(data)["license"].__setitem__(
                    "expression", "PSF-2.0"
                ),
                "source evidence",
            ),
        )
        for mutate, needle in cases:
            with self.subTest(needle=needle):
                self.rejected_data(mutate, needle)

    def test_rejects_bom_utf8_size_depth_and_scalar_bounds(self) -> None:
        cases = (
            b"\xef\xbb\xbf" + self.raw,
            b"\xff",
            b" " * (MAX_INPUT_BYTES + 1),
            b"[" * (MAX_DEPTH + 1) + b"null" + b"]" * (MAX_DEPTH + 1),
            json.dumps({"x": "a" * (MAX_STRING_BYTES + 1)}).encode("utf-8"),
            json.dumps([None] * (MAX_ARRAY_ITEMS + 1)).encode("utf-8"),
            b"true",
        )
        for raw in cases:
            with self.subTest(size=len(raw)):
                self.assertTrue(validate_inventory_bytes(raw))


if __name__ == "__main__":
    unittest.main()
