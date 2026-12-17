#!/usr/bin/env python3
"""Regression tests for the A1 nested-source-site collision and exact coverage."""

from __future__ import annotations

import ast
import copy
import json
import sys
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))

from a1_schema_access import source_access_manifest, verify_source_access_manifest  # noqa: E402


class SourceAccessTests(unittest.TestCase):
    def test_recorded_nested_start_collision_is_fixed(self):
        source = "intake['chain_hash_resolution']['digest']"
        nodes = [n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Subscript)]
        self.assertEqual(len(nodes), 2)
        self.assertEqual(len({(n.lineno, n.col_offset) for n in nodes}), 1)
        manifest = source_access_manifest(source)
        self.assertEqual(len(manifest["sites"]), 2)
        verify_source_access_manifest(source, manifest)

    def test_nested_get_calls_and_subscripts_are_each_retained(self):
        source = "data['a'].get('b').get('c')"
        sites = source_access_manifest(source)["sites"]
        self.assertEqual([s["expression"] for s in sites],
                         ["data['a']", "data['a'].get('b')", source])
        self.assertEqual([s["kind"] for s in sites], ["subscript", "get", "get"])

    def test_repeated_expression_is_not_one_site(self):
        source = "data['a']; data['a']\ndata['a']"
        sites = source_access_manifest(source)["sites"]
        self.assertEqual(len(sites), 3)
        self.assertEqual(len({s["expression"] for s in sites}), 1)

    def test_multiline_unicode_positions_are_parser_byte_offsets(self):
        source = "résultat = données[\n    'clé'\n]['valeur']"
        manifest = source_access_manifest(source)
        self.assertEqual(len(manifest["sites"]), 2)
        self.assertEqual(manifest["sites"][0]["column"], len("résultat = ".encode()))
        self.assertEqual(manifest["sites"][0]["expression"], "données[\n    'clé'\n]")
        verify_source_access_manifest(source, manifest)

    def test_store_is_excluded_but_its_loaded_parent_is_retained(self):
        sites = source_access_manifest("data['a']['b'] = value")["sites"]
        self.assertEqual([s["expression"] for s in sites], ["data['a']"])

    def test_source_is_parsed_without_execution(self):
        manifest = source_access_manifest("raise RuntimeError('must not execute')\nx['y']")
        self.assertEqual(len(manifest["sites"]), 1)

    def test_syntax_error_is_not_a_successful_empty_inventory(self):
        with self.assertRaises(SyntaxError):
            source_access_manifest("data[")

    def test_json_roundtrip_and_manifest_order_preserve_coverage(self):
        source = "data['a']; data['b']"
        manifest = json.loads(json.dumps(source_access_manifest(source)))
        manifest["sites"].reverse()
        before = copy.deepcopy(manifest)
        verify_source_access_manifest(source, manifest)
        self.assertEqual(manifest, before)

    def test_missing_duplicate_and_extra_sites_are_rejected(self):
        source = "data['a']; data['b']"
        original = source_access_manifest(source)
        missing = copy.deepcopy(original)
        missing["sites"].pop()
        duplicate = copy.deepcopy(original)
        duplicate["sites"].append(copy.deepcopy(duplicate["sites"][0]))
        extra = copy.deepcopy(original)
        extra["sites"].append({**extra["sites"][0], "line": 9, "end_line": 9})
        for label, manifest in (("missing", missing), ("duplicate", duplicate), ("extra", extra)):
            with self.subTest(label=label), self.assertRaises(ValueError):
                verify_source_access_manifest(source, manifest)

    def test_source_change_outside_a_read_still_invalidates_manifest(self):
        source = "data['a']"
        with self.assertRaisesRegex(ValueError, "source_sha256"):
            verify_source_access_manifest(source + " # changed", source_access_manifest(source))

    def test_changed_site_expression_kind_and_span_are_rejected(self):
        source = "data['a']"
        for field, value in (("expression", "data['secret']"), ("kind", "get"),
                             ("end_column", 99), ("end_line", 3)):
            manifest = source_access_manifest(source)
            manifest["sites"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify_source_access_manifest(source, manifest)

    def test_extra_missing_or_wrongly_typed_fields_are_rejected(self):
        source = "data['a']"
        original = source_access_manifest(source)
        variants = []
        for field in ("line", "column", "end_line", "end_column"):
            candidate = copy.deepcopy(original)
            candidate["sites"][0][field] = True
            variants.append(candidate)
        candidate = copy.deepcopy(original)
        candidate["sites"][0]["extra"] = "ignored"
        variants.append(candidate)
        candidate = copy.deepcopy(original)
        del candidate["sites"][0]["end_line"]
        variants.append(candidate)
        candidate = copy.deepcopy(original)
        candidate["extra"] = "ignored"
        variants.append(candidate)
        candidate = copy.deepcopy(original)
        candidate["sites"] = tuple(candidate["sites"])
        variants.append(candidate)
        for index, manifest in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_source_access_manifest(source, manifest)


if __name__ == "__main__":
    unittest.main()
