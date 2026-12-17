from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from scripts.validate_secure_recovery_wire import (
    CHUNK_PLAINTEXT,
    EXPECTED_CDDL,
    SCHEMAS,
    validate,
    validate_bytes,
)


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


def cbor(value: object) -> bytes:
    if isinstance(value, int):
        if value < 0:
            raise ValueError(value)
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(cbor(key) + cbor(value[key]) for key in sorted(value))
    raise TypeError(type(value))


def credential(seed: int = 1) -> dict[int, object]:
    return {0: 15, 1: 4, 2: bytes([seed]) * 32, **{key: bytes([seed + key]) * 32 for key in range(3, 8)}, 8: bytes([seed + 8]) * 64}


def identity_history(seed: int = 1) -> dict[int, object]:
    root = bytes([seed + 20]) * 32
    genesis = {0: 16, 1: 4, 2: root, 3: bytes([seed + 21]) * 32, 4: 1, 5: credential(seed), 6: bytes([seed + 22]) * 64}
    return {0: 18, 1: 4, 2: genesis, 3: [], 4: 1, 5: bytes([seed + 23]) * 32}


def offer() -> dict[int, object]:
    return {0: 19, 1: 5, 2: cbor(credential()), 3: b"r" * 32, 4: b"c" * 32, 5: b"t" * 32, 6: 9, 7: b"s" * 64}


def selection() -> dict[int, object]:
    return {0: 20, 1: 5, 2: b"q" * 32, 3: [b"a" * 32, b"b" * 32], 4: 3, 5: 8}


def live_item() -> dict[int, object]:
    event = b"e" * 32
    conversation = b"a" * 32
    dm = {
        0: 10,
        1: 2,
        2: event,
        3: bytes([21]) * 32,
        4: b"d" * 32,
        5: conversation,
        6: 1,
        7: "hi",
        8: b"s" * 64,
    }
    return {
        0: 1,
        1: b"h" * 32,
        2: 4,
        3: conversation,
        4: event,
        5: cbor(dm),
        6: b"k" * 32,
    }


def tombstone_item() -> dict[int, object]:
    return {
        0: 2,
        1: b"i" * 32,
        2: 5,
        3: b"b" * 32,
        4: b"e" * 32,
        5: bytes([21]) * 32,
        6: b"d" * 32,
        7: b"k" * 32,
        8: b"o" * 32,
    }


def payload(items: list[dict[int, object]] | None = None, contacts: list[bytes] | None = None) -> dict[int, object]:
    return {0: 22, 1: 5, 2: b"q" * 32, 3: cbor(selection()), 4: cbor(identity_history()), 5: b"a" * 32, 6: contacts or [], 7: items or [live_item()], 8: b"z" * 64}


class SecureRecoveryWireTests(unittest.TestCase):
    def test_offer_selection_payload_and_chunk(self) -> None:
        encoded_offer = cbor(offer())
        self.assertEqual(validate_bytes(encoded_offer, 19), [])
        self.assertEqual(validate_bytes(cbor(selection()), 20), [])
        self.assertEqual(validate_bytes(cbor(payload()), 22), [])
        chunk = {0: 21, 1: 5, 2: b"q" * 32, 3: 0, 4: 1, 5: 1, 6: b"d" * 32, 7: offer()[3], 8: offer()[4], 9: offer()[5], 10: offer()[6], 11: b"k" * 32, 12: b"x" * 17}
        self.assertEqual(validate_bytes(cbor(chunk), 21, offer=encoded_offer), [])

    def test_payload_variants_and_membership(self) -> None:
        self.assertEqual(validate_bytes(cbor(payload([tombstone_item()])), 22), [])
        remote = tombstone_item()
        remote[5] = bytes([22]) * 32
        remote[8] = b""
        remote_history = cbor(identity_history(2))
        self.assertEqual(
            validate_bytes(cbor(payload([remote], [remote_history])), 22), []
        )
        remote[8] = b"o" * 32
        self.assertTrue(
            any(
                "E_CAPABILITY_MISMATCH" in error
                for error in validate_bytes(
                    cbor(payload([remote], [remote_history])), 22
                )
            )
        )
        wrong_claim = payload()
        wrong_claim[2] = b"w" * 32
        self.assertTrue(
            any(
                "E_CLAIM_MISMATCH" in error
                for error in validate_bytes(cbor(wrong_claim), 22)
            )
        )
        outside = live_item()
        outside[3] = b"x" * 32
        self.assertTrue(any("E_SELECTION_MISMATCH" in error for error in validate_bytes(cbor(payload([outside])))))
        second = live_item()
        second[1] = b"j" * 32
        duplicate = [live_item(), second]
        self.assertTrue(any("E_DUPLICATE_VALUE" in error for error in validate_bytes(cbor(payload(duplicate)))))

        duplicate_delete = tombstone_item()
        duplicate_delete[6] = duplicate_delete[4]
        self.assertTrue(
            any(
                "E_DUPLICATE_VALUE" in error
                for error in validate_bytes(cbor(payload([duplicate_delete])), 22)
            )
        )

        cross_kind = tombstone_item()
        cross_kind[6] = live_item()[4]
        self.assertTrue(
            any(
                "E_DUPLICATE_VALUE" in error
                for error in validate_bytes(cbor(payload([live_item(), cross_kind])), 22)
            )
        )

    def test_identifiers_capabilities_and_ranges(self) -> None:
        bad_offer = offer()
        bad_offer[3] = b"\0" * 32
        self.assertTrue(validate_bytes(cbor(bad_offer), 19))
        bad_selection = selection()
        bad_selection[3] = [b"b" * 32, b"a" * 32]
        self.assertTrue(validate_bytes(cbor(bad_selection), 20))
        bad_item = live_item()
        bad_item[6] = b"\0" * 32
        self.assertTrue(validate_bytes(cbor(payload([bad_item])), 22))

        missing_owned = live_item()
        missing_owned[6] = b""
        self.assertTrue(
            any(
                "E_CAPABILITY_MISMATCH" in error
                for error in validate_bytes(cbor(payload([missing_owned])), 22)
            )
        )

        unknown_author = tombstone_item()
        unknown_author[5] = b"u" * 32
        unknown_author[8] = b""
        self.assertTrue(
            any(
                "E_HISTORY_MISMATCH" in error
                for error in validate_bytes(cbor(payload([unknown_author])), 22)
            )
        )

        malformed_dm = live_item()
        malformed_dm[5] = b"opaque-dm"
        self.assertTrue(
            any(
                "E_DM_REJECTED" in error
                for error in validate_bytes(cbor(payload([malformed_dm])), 22)
            )
        )

        mismatched_dm = live_item()
        mismatched_dm[4] = b"x" * 32
        self.assertTrue(
            any(
                "E_DM_REJECTED" in error
                for error in validate_bytes(cbor(payload([mismatched_dm])), 22)
            )
        )

    def test_chunk_split_and_offer_binding(self) -> None:
        base = {0: 21, 1: 5, 2: b"q" * 32, 3: 1, 4: 2, 5: CHUNK_PLAINTEXT + 1, 6: b"d" * 32, 7: offer()[3], 8: offer()[4], 9: offer()[5], 10: offer()[6], 11: b"k" * 32, 12: b"x" * 18}
        self.assertTrue(any("E_CHUNK_MISMATCH" in error for error in validate_bytes(cbor(base), 21)))
        bound = dict(base)
        bound.update({3: 0, 4: 1, 5: 1, 7: b"z" * 32, 12: b"x" * 17})
        self.assertTrue(any("E_CLAIM_MISMATCH" in error for error in validate_bytes(cbor(bound), 21, offer=cbor(offer()))))

    def test_canonical_cbor_and_caller_limits(self) -> None:
        encoded = cbor(offer())
        self.assertTrue(validate_bytes(b"\xbf" + encoded[1:]))
        self.assertTrue(validate_bytes(encoded + b"\0"))
        self.assertTrue(validate_bytes(encoded, max_items=2))
        self.assertTrue(validate_bytes(encoded, max_bytes=len(encoded) - 1))
        nonminimal = bytearray(encoded)
        nonminimal[2:3] = b"\x18\x13"
        self.assertTrue(validate_bytes(bytes(nonminimal)))

    def test_registry_cddl_and_temp_fixture(self) -> None:
        self.assertEqual(validate(Path(__file__).resolve().parents[1]), [])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema_root = root / "docs/schemas/secure-v1"
            schema_root.mkdir(parents=True)
            source = json.loads((Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1/registry.v1.json").read_text())
            (schema_root / "registry.v1.json").write_text(json.dumps(source))
            cddl = (Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1/secure-text-v1.cddl").read_text()
            (schema_root / "secure-text-v1.cddl").write_text(cddl)
            self.assertEqual(validate(root), [])
            vectors = schema_root / "vectors"
            vectors.mkdir()
            (vectors / "positive-v1.txt").write_text(
                "vector=UNRELATED\nschema=identity-root-v1\n"
                "expect=accept\nsegments=HEX(a0)\n",
                encoding="utf-8",
            )
            self.assertTrue(
                any("E_RECOVERY_VECTORS_MISSING" in error for error in validate(root))
            )
            (vectors / "positive-v1.txt").unlink()
            altered = json.loads(json.dumps(source))
            altered["wire_profiles"][4]["status"] = "enabled"
            (schema_root / "registry.v1.json").write_text(json.dumps(altered))
            self.assertTrue(any("E_PROFILE_REGISTRY" in error for error in validate(root)))

    def test_registry_contains_exact_recovery_bounds(self) -> None:
        registry = json.loads((Path(__file__).resolve().parents[1] / "docs/schemas/secure-v1/registry.v1.json").read_text())
        entries = {entry["id"]: entry for entry in registry["schemas"]}
        for schema_id, (_, maximum, depth, items) in SCHEMAS.items():
            self.assertEqual(entries[schema_id]["max_bytes"], maximum)
            self.assertEqual(entries[schema_id]["max_depth"], depth)
            self.assertEqual(entries[schema_id]["max_decoded_items"], items)
        self.assertTrue(EXPECTED_CDDL)

    def test_target_store_commitment_fixture_is_independently_bound(self) -> None:
        source_root = Path(__file__).resolve().parents[1]
        schema_relative = Path("docs/schemas/secure-v1")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            schema_root = root / schema_relative
            vectors = schema_root / "vectors"
            vectors.mkdir(parents=True)
            for filename in ("registry.v1.json", "secure-text-v1.cddl"):
                (schema_root / filename).write_text(
                    (source_root / schema_relative / filename).read_text(encoding="utf-8"),
                    encoding="utf-8",
                )
            for filename in (
                "carrier-envelope-v1.txt",
                "negative-v1.txt",
                "positive-v1.txt",
            ):
                source = (source_root / schema_relative / "vectors" / filename).read_text(
                    encoding="utf-8"
                )
                if filename == "positive-v1.txt":
                    source = source.replace(
                        "target_store_writer_epoch=HEX(02020202020202020202020202020202)",
                        "target_store_writer_epoch=HEX(03030303030303030303030303030303)",
                        1,
                    )
                (vectors / filename).write_text(source, encoding="utf-8")
            self.assertTrue(
                any("E_COMMITMENT_FIXTURE" in error for error in validate(root))
            )


if __name__ == "__main__":
    unittest.main()
