from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_secure_identity_wire import (
    ACTIVE_CDDL_RULES,
    SCHEMA_DECLARATIONS,
    SCHEMAS,
    SHARED_CDDL_RULES,
    WITHDRAWN_CDDL_RULES,
    decode_canonical,
    expand_vector,
    validate,
    validate_bytes,
)


def cbor(value: object) -> bytes:
    if isinstance(value, int):
        if value < 0:
            raise ValueError(value)
        if value < 24:
            return bytes([value])
        if value <= 0xFF:
            return b"\x18" + value.to_bytes(1, "big")
        if value <= 0xFFFF:
            return b"\x19" + value.to_bytes(2, "big")
        if value <= 0xFFFFFFFF:
            return b"\x1a" + value.to_bytes(4, "big")
        return b"\x1b" + value.to_bytes(8, "big")
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(key) + cbor(item) for key, item in sorted(value.items()))
    raise TypeError(type(value))


def head(major: int, length: int) -> bytes:
    if length < 24:
        return bytes([(major << 5) | length])
    if length <= 0xFF:
        return bytes([(major << 5) | 24, length])
    if length <= 0xFFFF:
        return bytes([(major << 5) | 25]) + length.to_bytes(2, "big")
    if length <= 0xFFFFFFFF:
        return bytes([(major << 5) | 26]) + length.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + length.to_bytes(8, "big")


def role_credential(seed: int = 1) -> dict[int, object]:
    return {0: 15, 1: 4, 2: bytes([seed]) * 32, **{index: bytes([seed + index]) * 32 for index in range(3, 8)}, 8: bytes([seed + 8]) * 64}


def genesis(seed: int = 1) -> dict[int, object]:
    return {0: 16, 1: 4, 2: bytes([seed + 20]) * 32, 3: bytes([seed + 21]) * 32, 4: 1, 5: role_credential(seed), 6: bytes([seed + 22]) * 64}


def transition(root: bytes, predecessor: int = 1, seed: int = 30) -> dict[int, object]:
    return {
        0: 17,
        1: 4,
        2: root,
        3: predecessor,
        4: bytes([seed]) * 32,
        5: predecessor + 1,
        6: bytes([seed + 1]) * 32,
        7: {0: 2, 1: bytes([seed + 2]) * 32},
        8: bytes([seed + 3]) * 64,
    }


class SecureIdentityWireTests(unittest.TestCase):
    def test_all_four_schemas_accept(self) -> None:
        credential = cbor(role_credential())
        self.assertEqual(validate_bytes(credential, 15), [])
        root = genesis()[2]
        self.assertEqual(validate_bytes(cbor(genesis()), 16), [])
        first = transition(root)
        self.assertEqual(validate_bytes(cbor(first), 17), [])
        history = {0: 18, 1: 4, 2: genesis(), 3: [first], 4: 2, 5: bytes([90]) * 32}
        self.assertEqual(validate_bytes(cbor(history), 18), [])

    def test_history_enroll_action_stays_within_container_depth_five(self) -> None:
        root = genesis()[2]
        enrolled = transition(root)
        enrolled[7] = {0: 1, 1: role_credential(50)}
        history = {
            0: 18,
            1: 4,
            2: genesis(),
            3: [enrolled],
            4: 2,
            5: bytes([90]) * 32,
        }
        self.assertEqual(validate_bytes(cbor(history), 18), [])

    def test_cbor_integer_minimal_boundaries(self) -> None:
        for value in (24, 255, 256, 65535, 65536, 0xFFFFFFFF, 0x100000000):
            self.assertEqual(decode_canonical(cbor(value)).value, value)
        for encoded in (b"\x18\x00", b"\x19\x00\xff", b"\x1a\x00\x00\xff\xff", b"\x1b\x00\x00\x00\x00\xff\xff\xff\xff"):
            with self.assertRaises(Exception):
                decode_canonical(encoded)

    def test_role_key_reuse_is_rejected(self) -> None:
        value = role_credential()
        value[3] = value[4]
        self.assertTrue(any("E_ROLE_REUSE" in error for error in validate_bytes(cbor(value))))

    def test_zero_identifiers_and_proof_are_rejected(self) -> None:
        value = role_credential()
        value[2] = b"\0" * 32
        value[8] = b"\0" * 64
        errors = validate_bytes(cbor(value))
        self.assertGreaterEqual(sum("E_ZERO" in error for error in errors), 2)

    def test_action_variants_are_checked(self) -> None:
        root = genesis()[2]
        for action in ({0: 1, 1: role_credential(50)}, {0: 2, 1: b"x" * 32}, {0: 3, 1: b"y" * 32, 2: 1}):
            value = transition(root)
            value[7] = action
            self.assertEqual(validate_bytes(cbor(value), 17), [])
        invalid = transition(root)
        invalid[7] = {0: 9}
        self.assertTrue(validate_bytes(cbor(invalid)))
        legacy = transition(root)
        legacy[7] = {0: 0, 1: role_credential(60)}
        self.assertTrue(validate_bytes(cbor(legacy)))

    def test_generation_chain_and_root_are_exact(self) -> None:
        root = genesis()[2]
        first = transition(root)
        second = transition(root, predecessor=3, seed=40)
        bad_gap = {0: 18, 1: 4, 2: genesis(), 3: [first, second], 4: 4, 5: b"z" * 32}
        self.assertTrue(any("E_GENERATION_GAP" in error for error in validate_bytes(cbor(bad_gap))))
        wrong_root = transition(b"q" * 32, seed=40)
        bad_root = {0: 18, 1: 4, 2: genesis(), 3: [wrong_root], 4: 2, 5: b"z" * 32}
        self.assertTrue(any("E_CHAIN_ROOT" in error for error in validate_bytes(cbor(bad_root))))

    def test_identity_authorities_cannot_reuse_each_other_or_role_keys(self) -> None:
        for authority, replacement in (
            (2, genesis()[3]),
            (2, genesis()[5][3]),
            (3, genesis()[5][4]),
        ):
            value = genesis()
            value[authority] = replacement
            self.assertTrue(
                any("E_ROLE_REUSE" in error for error in validate_bytes(cbor(value)))
            )

    def test_canonical_and_type_mutations_are_rejected(self) -> None:
        encoded = cbor(role_credential())
        mutations = (b"\xbf" + encoded[1:], encoded + b"\x00", b"\xc0" + encoded[1:], b"\xf9" + encoded[1:], b"\x20")
        for mutation in mutations:
            self.assertTrue(validate_bytes(mutation), mutation.hex())
        nonminimal = bytearray(encoded)
        # schema value 15 is encoded at offset 2; encode it with uint8.
        nonminimal[2:3] = b"\x18\x0f"
        self.assertTrue(validate_bytes(bytes(nonminimal)))

    def test_duplicate_reordered_unknown_keys_are_rejected(self) -> None:
        value = role_credential()
        # A duplicate key is noncanonical before schema dispatch.
        duplicate = b"\xa9" + cbor(0) + cbor(15) + cbor(0) + cbor(15) + b"".join(cbor(k) + cbor(value[k]) for k in range(1, 8)) + cbor(8) + cbor(value[8])
        self.assertTrue(any("E_UNEXPECTED_KEY" in error for error in validate_bytes(duplicate)))
        reordered = b"\xa9" + b"".join(cbor(k) + cbor(value[k]) for k in list(range(1, 9)) + [0])
        self.assertTrue(any("E_UNEXPECTED_KEY" in error for error in validate_bytes(reordered)))
        unknown = dict(value)
        unknown[9] = b"x"
        self.assertTrue(validate_bytes(cbor(unknown)))

    def test_withdrawn_ids_and_oversize_are_rejected(self) -> None:
        for schema_id in (4, 5):
            self.assertTrue(any("E_SCHEMA_WITHDRAWN" in error for error in validate_bytes(cbor({0: schema_id}))))
        self.assertTrue(any("E_BUFFER_LIMIT" in error for error in validate_bytes(b"\x5a\x00\x02\x00\x00" + b"x" * 131072)))

    def test_caller_item_and_byte_limits_fail_before_decode(self) -> None:
        encoded = cbor(role_credential())
        self.assertTrue(any("E_ITEM_LIMIT" in error for error in validate_bytes(encoded, max_items=3)))
        self.assertTrue(any("E_BUFFER_LIMIT" in error for error in validate_bytes(encoded, max_bytes=len(encoded) - 1)))

    def test_nested_depth_over_five_is_rejected(self) -> None:
        value: object = 0
        for _ in range(6):
            value = {0: value}
        self.assertTrue(any("E_DEPTH_LIMIT" in error for error in validate_bytes(cbor(value))))

    def test_vector_expansion_supports_bounded_refs(self) -> None:
        known = {"A": b"\x01\x02"}
        self.assertEqual(expand_vector({"segments": "HEX(00),REPEAT(ff,2),REF(A)"}, known), b"\0\xff\xff\x01\x02")
        with self.assertRaises(ValueError):
            expand_vector({"segments": "REF(UNKNOWN)"}, known)
        with self.assertRaises(ValueError):
            expand_vector({"segments": "REPEAT(ff,131073)"}, known)

    def test_repository_artifacts_and_vectors_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema_root = root / "docs/schemas/secure-v1"
            vectors = schema_root / "vectors"
            vectors.mkdir(parents=True)
            entries = [
                {"id": 4, "name": "device-credential-v1", "cddl_rule": "device-credential-v1", "max_bytes": 1024, "lifecycle": "withdrawn-preproduction"},
                {"id": 5, "name": "device-transition-v1", "cddl_rule": "device-transition-v1", "max_bytes": 1024, "lifecycle": "withdrawn-preproduction"},
            ]
            entries.extend({"id": number, "name": name, "cddl_rule": name, "max_bytes": maximum, "lifecycle": "foundation", **({"max_depth": 5, "max_decoded_items": 16384} if number == 18 else {})} for number, (name, maximum) in SCHEMAS.items())
            (schema_root / "registry.v1.json").write_text(
                json.dumps(
                    {
                        "schemas": entries,
                        "production_enabled": False,
                        "independent_codec_verified": False,
                        "independent_security_review_complete": False,
                    }
                ),
                encoding="utf-8",
            )
            cddl_lines = [
                f"{SCHEMA_DECLARATIONS[number]} = {number}" for number in SCHEMAS
            ]
            cddl_lines += [
                "schema-device-credential = 4 ; withdrawn-preproduction",
                "schema-device-transition = 5 ; withdrawn-preproduction",
            ]
            cddl_lines += [SHARED_CDDL_RULES]
            cddl_lines += list(WITHDRAWN_CDDL_RULES.values())
            cddl_lines += list(ACTIVE_CDDL_RULES.values())
            (schema_root / "secure-text-v1.cddl").write_text("\n".join(cddl_lines), encoding="utf-8")
            records = []
            credential = cbor(role_credential())
            root_bytes = genesis()[2]
            values = [credential, cbor(genesis()), cbor(transition(root_bytes)), cbor({0: 18, 1: 4, 2: genesis(), 3: [], 4: 1, 5: b"z" * 32})]
            for index, (number, (name, _)) in enumerate(SCHEMAS.items()):
                records += [f"vector=TEST-{number}", f"schema={name}", "expect=accept", f"segments=HEX({values[index].hex()})", ""]
            (vectors / "positive-v1.txt").write_text("\n".join(records), encoding="utf-8")
            (vectors / "negative-v1.txt").write_text("format=x\nvector=NEG\nexpect=reject:E_NONCANONICAL\nmutation=synthetic\n", encoding="utf-8")
            self.assertEqual(validate(root), [])

            registry_path = schema_root / "registry.v1.json"
            original_registry = registry_path.read_text(encoding="utf-8")
            registry_path.write_text(
                original_registry.replace('"name": "device-credential-v1"', '"name": "changed"', 1),
                encoding="utf-8",
            )
            self.assertTrue(any("must remain" in error for error in validate(root)))
            registry_path.write_text(original_registry, encoding="utf-8")

            for flag in (
                "production_enabled",
                "independent_codec_verified",
                "independent_security_review_complete",
            ):
                registry = json.loads(original_registry)
                del registry[flag]
                registry_path.write_text(json.dumps(registry), encoding="utf-8")
                self.assertTrue(
                    any(f"{flag} must remain false" in error for error in validate(root))
                )
            registry_path.write_text(original_registry, encoding="utf-8")

            cddl_path = schema_root / "secure-text-v1.cddl"
            original_cddl = cddl_path.read_text(encoding="utf-8")
            cddl_path.write_text(
                original_cddl.replace("  9: expiry-bucket,", "  9: b32,", 1),
                encoding="utf-8",
            )
            self.assertTrue(
                any(
                    "device-credential-v1" in error and "changed" in error
                    for error in validate(root)
                )
            )
            cddl_path.write_text(original_cddl, encoding="utf-8")

            cddl_path.write_text(
                original_cddl.replace(
                    "nonzero-b32 = bstr .size 32",
                    "nonzero-b32 = bstr .size 1",
                    1,
                )
                + "\n; nonzero-b32 = bstr .size 32\n",
                encoding="utf-8",
            )
            self.assertTrue(
                any("nonzero-b32" in error and "changed" in error for error in validate(root))
            )
            cddl_path.write_text(original_cddl, encoding="utf-8")

            cddl_path.write_text(
                original_cddl.replace(
                    "profile-ed25519-v1 = 4",
                    "profile-ed25519-v1 = 5",
                    1,
                )
                + "\n; profile-ed25519-v1 = 4\n",
                encoding="utf-8",
            )
            self.assertTrue(
                any(
                    "profile-ed25519-v1" in error and "changed" in error
                    for error in validate(root)
                )
            )
            cddl_path.write_text(original_cddl, encoding="utf-8")

            cddl_path.write_text(
                original_cddl + "\nprofile-ed25519-v1 = 4\n",
                encoding="utf-8",
            )
            self.assertTrue(
                any("profile-ed25519-v1" in error and "exactly once" in error for error in validate(root))
            )
            cddl_path.write_text(original_cddl, encoding="utf-8")

            positive_path = vectors / "positive-v1.txt"
            original_positive = positive_path.read_text(encoding="utf-8")
            positive_path.write_text(
                original_positive.replace("schema=device-role-credential-v1", "schema=unknown", 1),
                encoding="utf-8",
            )
            self.assertTrue(any("unknown schema" in error for error in validate(root)))
            positive_path.write_text(
                original_positive.replace("expect=accept", "expect=accept:typo", 1),
                encoding="utf-8",
            )
            self.assertTrue(any("exact expect=accept" in error for error in validate(root)))
            positive_path.write_text(original_positive, encoding="utf-8")

            (vectors / "negative-v1.txt").write_text(
                "format=x\nvector=FALSE-NEGATIVE\n"
                "schema=device-role-credential-v1\n"
                "expect=reject:E_NONCANONICAL\n"
                f"segments=HEX({credential.hex()})\n"
                "mutation=none\n",
                encoding="utf-8",
            )
            self.assertTrue(any("expected E_NONCANONICAL" in error for error in validate(root)))


if __name__ == "__main__":
    unittest.main()
