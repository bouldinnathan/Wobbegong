#!/usr/bin/env python3
"""Regression tests for hostile documentation inventory inputs."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

import check_docs  # noqa: E402
from check_docs import (  # noqa: E402
    GRAPHENE_NO_GOOGLE_RE,
    has_canonical_integration_artifact,
    read_bounded_utf8,
    recurring_later_platform_markers,
    strict_json_loads,
)
from integration_inventory_validation import (  # noqa: E402
    validate_integration_capabilities,
)
from rust_source_evidence import (  # noqa: E402
    discover_public_type_candidates,
    visible_rust_source,
)


class MarkdownTargetTests(unittest.TestCase):
    def test_rustdoc_symbols_and_method_parentheses_are_not_file_links(self):
        source = ROOT / "docs/example.md"
        text = ("[`slint::Window`](i_slint_core::api::Window) "
                "[window()](i_slint_core::api::ComponentHandle::window())")
        targets = [m.group("target") for m in check_docs.INLINE_LINK_RE.finditer(text)]
        self.assertEqual(targets, ["i_slint_core::api::Window",
                                  "i_slint_core::api::ComponentHandle::window()"])
        for target in targets:
            self.assertIsNone(check_docs.local_target(source, target))
        reference = "[window]: i_slint_core::api::ComponentHandle::window()"
        target = check_docs.REFERENCE_LINK_RE.search(reference).group("target")
        self.assertIsNone(check_docs.local_target(source, target))

    def test_parenthesized_files_and_path_like_rust_names_still_require_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "README.md"
            source.touch()
            present = root / "guide(v1).md"
            present.touch()
            with mock.patch.object(check_docs, "ROOT", root):
                text = "[guide](guide(v1).md) [missing](missing(v1).md)"
                targets = [m.group("target") for m in check_docs.INLINE_LINK_RE.finditer(text)]
                self.assertEqual(targets, ["guide(v1).md", "missing(v1).md"])
                self.assertEqual(check_docs.local_target(source, targets[0]), present)
                for target in (targets[1], "CONTRIBUTING.md", "i_slint_core::api::Window.md",
                               "./i_slint_core::api::Window", "i_slint_core::api::",
                               "i_slint_core::api::window("):
                    path = check_docs.local_target(source, target)
                    self.assertIsNotNone(path)
                    self.assertFalse(path.exists())

    def test_rustdoc_recognition_does_not_admit_escaping_file_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "README.md"
            with mock.patch.object(check_docs, "ROOT", root):
                for target in ("../outside", "%2e%2e/outside", "/absolute",
                               "i_slint_core/../../outside"):
                    with self.subTest(target=target), self.assertRaises(ValueError):
                        check_docs.local_target(source, target)


class MarkdownWalkTests(unittest.TestCase):
    def test_prunes_only_top_level_and_preserves_inventory_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            names = ("README.md", "docs/deep/page.md", "docs/target/retained.md",
                     "docs/.git/retained.md", "docs/UPPER.MD", "docs/ignored.txt",
                     "target/large/deep/ignored.md", ".git/objects/ignored.md",
                     ".agents/state/ignored.md", ".codex/state/ignored.md")
            for name in names:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            (root / "docs/directory.md").mkdir()
            (root / "docs/linked").symlink_to(root / "target", target_is_directory=True)
            (root / "docs/link.md").symlink_to(root / "README.md")
            (root / "docs/linked-directory.md").symlink_to(root / "target",
                                                          target_is_directory=True)
            (root / "docs/broken.md").symlink_to(root / "missing")
            expected = sorted(path for path in root.rglob("*.md")
                              if path.relative_to(root).parts[0]
                              not in check_docs.SKIPPED_TOP_LEVEL)
            visited = []
            original_walk = check_docs.os.walk

            def walk(*args, **kwargs):
                for row in original_walk(*args, **kwargs):
                    visited.append(Path(row[0]))
                    yield row

            with mock.patch.object(check_docs, "ROOT", root), \
                    mock.patch.object(check_docs.os, "walk", side_effect=walk):
                self.assertEqual(check_docs.markdown_files(), expected)
            self.assertNotIn(root / "target", visited)
            self.assertNotIn(root / ".git", visited)
            self.assertNotIn(root / ".agents", visited)
            self.assertNotIn(root / ".codex", visited)
            self.assertNotIn(root / "docs/linked", visited)
            self.assertIn(root / "docs/target", visited)


class StrictJsonTests(unittest.TestCase):
    def test_rejects_duplicate_keys_and_nonfinite_numbers(self) -> None:
        for payload in (
            '{"a": 1, "a": 2}',
            '{"a": NaN}',
            '{"a": Infinity}',
            '{"a": -Infinity}',
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    strict_json_loads(payload)

    def test_enforces_nesting_limit_without_counting_string_brackets(self) -> None:
        self.assertEqual(strict_json_loads('{"text": "[[[{{{"}'), {"text": "[[[{{{"})
        strict_json_loads("[" * 64 + "0" + "]" * 64)
        with self.assertRaisesRegex(ValueError, "nesting"):
            strict_json_loads("[" * 65 + "0" + "]" * 65)

    def test_bounded_reader_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input.json"
            path.write_text("1234567890", encoding="utf-8")
            self.assertEqual(read_bounded_utf8(path, 10), "1234567890")
            with self.assertRaisesRegex(ValueError, "limit"):
                read_bounded_utf8(path, 9)

    def test_canonical_integration_artifact_requires_exact_path(self) -> None:
        self.assertTrue(
            has_canonical_integration_artifact(
                {"artifact": "schemas/integration-capabilities.v1.yaml"}
            )
        )
        for entry in (
            None,
            {},
            {"artifact": None},
            {"artifact": "schemas/other.yaml"},
        ):
            with self.subTest(entry=entry):
                self.assertFalse(has_canonical_integration_artifact(entry))

    def test_graphene_stage_requires_no_google_commitment(self) -> None:
        accepted = (
            "Linux desktop, GrapheneOS/no-Google, broader Android, then Apple",
            "Linux desktop, then GrapheneOS without required Google services, "
            "then broader Android, then Apple",
            "A no Google normal path on GrapheneOS follows Linux desktop.",
        )
        rejected = (
            "Linux desktop, GrapheneOS, broader Android, then Apple",
            "Linux desktop and Google services; GrapheneOS follows later",
        )
        for text in accepted:
            with self.subTest(text=text):
                self.assertIsNotNone(GRAPHENE_NO_GOOGLE_RE.search(text))
        for text in rejected:
            with self.subTest(text=text):
                self.assertIsNone(GRAPHENE_NO_GOOGLE_RE.search(text))

    def test_recurring_later_platform_ci_markers_are_detected(self) -> None:
        self.assertEqual(recurring_later_platform_markers("cargo test"), [])
        workflow = "mobile-core aarch64-linux-android aarch64-apple-ios"
        self.assertEqual(
            recurring_later_platform_markers(workflow),
            ["aarch64-linux-android", "aarch64-apple-ios", "mobile-core"],
        )


class IntegrationInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = (ROOT / "schemas/integration-capabilities.v1.yaml").read_text(
            encoding="utf-8"
        )
        baseline_errors = validate_integration_capabilities(cls.source)
        if baseline_errors:
            raise AssertionError(f"canonical inventory is invalid: {baseline_errors}")

    def assert_rejected(self, source: str) -> None:
        self.assertTrue(validate_integration_capabilities(source))

    def test_rejects_alternate_boolean(self) -> None:
        self.assert_rejected(
            self.source.replace(
                "    runtime_supported: false",
                "    runtime_supported: True",
                1,
            )
        )

    def test_rejects_missing_extra_and_renamed_fields(self) -> None:
        cases = (
            self.source.replace("    limitations:\n", "", 1),
            self.source.replace(
                '    name: "IP"\n',
                '    name: "IP"\n    surprise: "value"\n',
                1,
            ),
            self.source.replace(
                "    - runtime_supported\n", "    - runtime_support\n", 1
            ),
        )
        for source in cases:
            with self.subTest(source=source[:80]):
                self.assert_rejected(source)

    def test_rejects_duplicate_field_and_quoted_key_variant(self) -> None:
        for duplicate in ('    name: "IP"', '    "name": "IP"'):
            with self.subTest(duplicate=duplicate):
                self.assert_rejected(
                    self.source.replace(
                        '    name: "IP"\n',
                        f'    name: "IP"\n{duplicate}\n',
                        1,
                    )
                )

    def test_rejects_misplaced_shape_valid_line(self) -> None:
        self.assert_rejected(
            self.source.replace(
                "\n\nrecord_schema:", "\n    - evil\n\nrecord_schema:", 1
            )
        )

    def test_rejects_future_dates(self) -> None:
        self.assert_rejected(self.source.replace("2026-07-26", "9999-12-31"))

    def test_rejects_malformed_quoted_string(self) -> None:
        self.assert_rejected(
            self.source.replace('    name: "IP"', '    name: "\\x"', 1)
        )

    def test_rejects_invalid_enum_and_review_date_drift(self) -> None:
        cases = (
            self.source.replace(
                "    carrier_status: not_a_carrier",
                "    carrier_status: supported",
                1,
            ),
            self.source.replace(
                '    reviewed_at: "2026-07-26"',
                '    reviewed_at: "2026-07-25"',
                1,
            ),
        )
        for source in cases:
            with self.subTest(source=source[-120:]):
                self.assert_rejected(source)


class RustEvidenceTests(unittest.TestCase):
    def test_masks_comment_and_string_spoofs(self) -> None:
        source = """
// pub struct ContributionOffer;
const TEXT: &str = "pub struct ContributionOffer;";
/* pub use hidden::ContributionOffer; */
pub struct RealEvidence;
"""
        visible = visible_rust_source(source)
        self.assertNotIn("ContributionOffer", visible)
        self.assertIn("pub struct RealEvidence", visible)

    def test_discovers_lexical_public_type_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            crates = Path(temporary) / "crates"
            crate = crates / "example/src"
            crate.mkdir(parents=True)
            (crate / "lib.rs").write_text(
                "pub struct ContributionOffer;\n", encoding="utf-8"
            )
            evidence = discover_public_type_candidates(
                crates, {"ContributionOffer"}
            )
            self.assertIn("ContributionOffer", evidence)


if __name__ == "__main__":
    unittest.main()
