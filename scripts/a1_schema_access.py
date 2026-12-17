#!/usr/bin/env python3
"""Bind syntactic read sites to source without executing that source.

This is the source-identity part of the A1 preflight, not a JSON field/type
validator or an execution permit. Callers still need the complete input schema,
provenance and admission checks. A Subscript or .get call need not access JSON.
"""

from __future__ import annotations

import ast
import hashlib


SCHEMA = "wobbegong-a1-schema-access-sites-v1"
POSITION_FIELDS = ("line", "column", "end_line", "end_column")
SITE_FIELDS = frozenset((*POSITION_FIELDS, "kind", "expression"))


def _identity(site: dict) -> tuple:
    return (*(site[field] for field in POSITION_FIELDS), site["kind"])


def source_access_manifest(source: str) -> dict:
    """Inventory loaded subscripts and .get calls, retaining nested reads.

    Parser columns are UTF-8 byte offsets. Full expressions and the source hash
    bind positions to these exact bytes; expression text alone is not identity.
    """
    if type(source) is not str:
        raise ValueError("Source must be text")
    sites = []
    for node in ast.walk(ast.parse(source)):
        subscript = isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load)
        get_call = (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get")
        if not (subscript or get_call):
            continue
        sites.append({
            "line": node.lineno,
            "column": node.col_offset,
            "end_line": node.end_lineno,
            "end_column": node.end_col_offset,
            "kind": "subscript" if subscript else "get",
            "expression": ast.get_source_segment(source, node),
        })
    sites.sort(key=_identity)
    if len({_identity(site) for site in sites}) != len(sites):
        raise ValueError("Duplicate read-site identity")
    return {"schema": SCHEMA,
            "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "sites": sites}


def verify_source_access_manifest(source: str, manifest: dict) -> None:
    """Require exact source/site coverage in both directions; order is immaterial."""
    if type(manifest) is not dict or set(manifest) != {"schema", "source_sha256", "sites"}:
        raise ValueError("Unexpected manifest fields")
    expected = source_access_manifest(source)
    for field in ("schema", "source_sha256"):
        if type(manifest[field]) is not str or manifest[field] != expected[field]:
            raise ValueError(f"Manifest {field} does not match source")
    if type(manifest["sites"]) is not list:
        raise ValueError("Manifest sites must be a list")
    actual = {}
    for site in manifest["sites"]:
        if type(site) is not dict or set(site) != SITE_FIELDS:
            raise ValueError("Unexpected site fields")
        if any(type(site[field]) is not int for field in POSITION_FIELDS):
            raise ValueError("Site positions must be integers")
        if type(site["kind"]) is not str or type(site["expression"]) is not str:
            raise ValueError("Site kind and expression must be text")
        identity = _identity(site)
        if identity in actual:
            raise ValueError("Duplicate manifest site")
        actual[identity] = site
    wanted = {_identity(site): site for site in expected["sites"]}
    if actual != wanted:
        raise ValueError("Manifest does not exactly cover source read sites")
