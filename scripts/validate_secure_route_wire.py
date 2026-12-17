#!/usr/bin/env python3
"""Bounded structural oracle for route schemas 9/32; never route authorization."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

try:
    from scripts.validate_secure_bootstrap_wire import FlatReader, Invalid, validate_bytes as bootstrap
except ModuleNotFoundError:
    from validate_secure_bootstrap_wire import FlatReader, Invalid, validate_bytes as bootstrap

LIMITS = {9: (8704, 7), 32: (1024, 14)}
MAX_SOURCE = 1024 * 1024
MAX_U64 = (1 << 64) - 1


def validate_bytes(data: bytes, schema: int) -> list[str]:
    if type(data) is not bytes or type(schema) is not int or schema not in LIMITS:
        return ["E_INPUT"]
    limit, count = LIMITS[schema]
    if len(data) > limit:
        return ["E_BOUND"]
    try:
        r = FlatReader(data)
        if r.head(5) != count:
            raise Invalid("E_SHAPE")
        for key in range(count):
            if r.head(0) != key:
                raise Invalid("E_KEY")
            if key == 0:
                r.field(("uint", schema, schema))
            elif key == 1:
                profile = 1 if schema == 9 else 4
                r.field(("uint", profile, profile))
            elif schema == 9:
                if key == 2:
                    r.field(("bytes", 32, False))
                elif key in (3, 5):
                    r.field(("uint", 1, MAX_U64))
                elif key == 4:
                    r.field(("uint", 0, 1))
                else:
                    size = r.head(2)
                    if not 1 <= size <= 8192:
                        raise Invalid("E_LENGTH")
                    r.take(size)
            elif key in (4, 8):
                r.field(("uint", 1, MAX_U64))
            elif key == 11:
                r.field(("uint", 0, 0))
            elif key == 12:
                size = r.head(2)
                if size > 512:
                    raise Invalid("E_LENGTH")
                prekey = bytes(r.take(size))
                if prekey and bootstrap(prekey, 29):
                    raise Invalid("E_PREKEY")
            else:
                r.field(("bytes", 64 if key == 13 else 32, key not in (2, 6)))
        if r.offset != len(data):
            raise Invalid("E_TRAILING")
    except Invalid as error:
        return [str(error)]
    return []


def read_json(path: Path):
    with path.open("rb") as stream:
        data = stream.read(MAX_SOURCE + 1)
    if len(data) > MAX_SOURCE:
        raise Invalid("E_SOURCE_BOUND")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Invalid("E_DUPLICATE")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)


def validate_package(root: Path) -> int:
    registry = read_json(root / "registry.v1.json")
    if registry.get("package_version") != "1.8.0-foundation" or any(
        registry.get(key) is not False for key in
        ("production_enabled", "independent_codec_verified", "independent_security_review_complete")
    ):
        raise Invalid("E_REGISTRY")
    for sid, name, limit, items in [(9, "encrypted-route-bundle-v1", 8704, 15), (32, "signed-route-payload-v1", 1024, 29)]:
        matches = [x for x in registry["schemas"] if x["id"] == sid]
        if len(matches) != 1 or any(type(matches[0].get(key)) is not type(value) or matches[0].get(key) != value for key, value in
            {"name": name, "cddl_rule": name, "max_bytes": limit, "max_depth": 1,
             "max_decoded_items": items, "implementation": "wobbegong-secure-endpoint",
             "lifecycle": "foundation", "visibility": "endpoint-encrypted" if sid == 9 else "route-hpke-encrypted"}.items()):
            raise Invalid("E_REGISTRY")
    with (root / "secure-text-v1.cddl").open("rb") as stream:
        raw = stream.read(MAX_SOURCE + 1)
    if len(raw) > MAX_SOURCE:
        raise Invalid("E_SOURCE_BOUND")
    clean = re.sub(r";[^\n]*", "", raw.decode())
    declarations = list(re.finditer(r"(?m)^([a-z][a-z0-9_-]*)\s*=", clean))
    actual_rules = {}
    for index, match in enumerate(declarations):
        if match[1] in actual_rules:
            raise Invalid("E_CDDL_DUPLICATE")
        end = declarations[index + 1].start() if index + 1 < len(declarations) else len(clean)
        actual_rules[match[1]] = re.sub(r"\s+", "", clean[match.end():end])
    rules = [
        "schema-signed-route-payload=32",
        "encrypted-route-bundle-v1={0:schema-encrypted-route-bundle,1:profile-path-hpke-base-x25519-hkdf-sha256-aes128gcm,2:b32,3:nonzero-generation,4:0..1,5:expiry-bucket,6:bstr.size(1..8192)}",
        "signed-route-payload-v1={0:schema-signed-route-payload,1:profile-ed25519-v1,2:b32,3:nonzero-b32,4:nonzero-generation,5:nonzero-b32,6:b32,7:nonzero-b32,8:nonzero-generation,9:nonzero-b32,10:nonzero-b32,11:0,12:bstr.size(0..512),13:b64}",
    ]
    if any(actual_rules.get(rule.split("=", 1)[0]) != rule.split("=", 1)[1] for rule in rules):
        raise Invalid("E_CDDL")
    vectors = read_json(root / "vectors/route-bundle-v1.json")
    if vectors.get("format") != "wobbegong-route-bundle-vectors-v1":
        raise Invalid("E_VECTORS")
    ids = set()
    for row in vectors["cases"]:
        if row["id"] in ids or type(row["accept"]) is not bool or not re.fullmatch(r"(?:[0-9a-f]{2}){1,9000}", row["hex"]):
            raise Invalid("E_VECTOR")
        ids.add(row["id"])
        if (not validate_bytes(bytes.fromhex(row["hex"]), row["schema"])) != row["accept"]:
            raise Invalid("E_VECTOR_RESULT")
    if not ids:
        raise Invalid("E_VECTORS")
    return len(ids)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1")
    args = parser.parse_args()
    try:
        count = validate_package(args.root)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("ROUTE_WIRE_REJECTED")
        return 1
    print(f"ROUTE_WIRE_OK vectors={count}; structural only")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
