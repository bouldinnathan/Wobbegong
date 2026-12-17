#!/usr/bin/env python3
"""Offline interoperability of fixed public schema-25/26 identity fixtures.

Reuses the Python structural oracle and the legacy checker's OpenSSL backend,
not Rust signing/projection code. Not a general verifier, migration decision,
external review, or production authorization. All signing seeds are public.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

if __package__:
    from . import validate_device_bound_identity_wire as wire
    from . import verify_secure_identity_crypto as legacy
else:
    import validate_device_bound_identity_wire as wire
    import verify_secure_identity_crypto as legacy


VECTOR_PATH = Path(__file__).resolve().parent.parent / "docs/schemas/secure-v1/vectors/device-bound-positive-v1.txt"
MAX_SOURCE_BYTES = 64 * 1024
MAX_WIRE_BYTES = 4096  # This fixed three-transition scenario, not the protocol maximum.
VECTOR_IDS = ("DB-HISTORY-GENESIS-001", "DB-ENROLL-001", "DB-GRANT-001",
              "DB-REVOKE-001", "DB-HISTORY-FULL-001")
FIRST, SECOND = bytes([7]) * 32, bytes([8]) * 32
RECOVERY_DOMAIN = b"wobbegong.secure-v1.device-transition-v3.recovery\0"
AUTHOR_DOMAIN = b"wobbegong.secure-v1.device-transition-v3.author\0"
CONTEXT = b"\0\x19\0\x06"
SignatureCase = legacy.SignatureCase
CryptoBackendUnavailable = legacy.CryptoBackendUnavailable
_load_backend = legacy._load_backend
FIXED_AUXILIARY_KEYS = {
    22: bytes.fromhex("511c34a1a2cb521df16bb246b8de8e7997ce235c7e76b22a3d7503a24819dd8a"),
    23: bytes.fromhex("31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc"),
    32: bytes.fromhex("4ed32f63bf35f0eeefcb25f28a2e1fbdc873ae2835671b0c9460f5f12e4556a8"),
    33: bytes.fromhex("884b8857f4eaa1613c61504db34d4beaf346517a0e31de3cddd4d9b4201d9d0b"),
}


class CryptoInteropError(Exception):
    def __init__(self) -> None:
        super().__init__("device-bound identity crypto interoperability refused")


@dataclass(frozen=True)
class PreparedVectors:
    signatures: tuple[SignatureCase, ...] = field(repr=False)
    manifest_preimages: tuple[bytes, ...] = field(repr=False)
    source_sha256: str


def _require(condition: bool) -> None:
    if not condition:
        raise CryptoInteropError()


def _hex(value: str) -> bytes:
    _require(len(value) <= 2 * MAX_WIRE_BYTES + 5
             and re.fullmatch(r"HEX\((?:[0-9a-f]{2})+\)", value) is not None)
    return bytes.fromhex(value[4:-1])


def _records(blob: bytes) -> dict[str, dict[str, str]]:
    _require(type(blob) is bytes and 0 < len(blob) <= MAX_SOURCE_BYTES)
    lines = blob.decode("ascii").splitlines()
    _require(len(lines) <= 128)
    records: dict[str, dict[str, str]] = {}
    current = None
    for line in lines:
        _require(len(line) <= 2 * MAX_WIRE_BYTES + 128)
        if not line or line.startswith("#"):
            continue
        _require("=" in line)
        key, value = line.split("=", 1)
        if key == "vector":
            _require(value in VECTOR_IDS and value not in records)
            current = {"vector": value}
            records[value] = current
        else:
            _require(current is not None and key not in current and len(current) < 6)
            current[key] = value
    _require(tuple(records) == VECTOR_IDS)
    for index, name in enumerate(VECTOR_IDS):
        row = records[name]
        expected = {"vector", "schema", "expect", "segments"}
        if index == 1:
            expected |= {"recovery_preimage", "author_preimage"}
        _require(set(row) == expected and row["expect"] == "accept")
        _require(row["schema"] == ("identity-history-v2" if index in (0, 4)
                                   else "device-transition-v3"))
    return records


def _credential(node) -> bytes:
    # Structural admission already established the exact legacy credential map.
    return b"".join(node.value[index].value for index in range(2, 9))


def _manifest(generation: int, predecessor: bytes | None, genesis,
              devices: dict[bytes, tuple[bytes, bool, bool]]) -> bytes:
    return (b"wobbegong.secure-v1.device-manifest\0" + generation.to_bytes(8, "big")
            + (b"\0" if predecessor is None else b"\1" + predecessor)
            + genesis[2].value + genesis[3].value + FIRST + genesis[6].value
            + len(devices).to_bytes(4, "big")
            + b"".join(device + credential + bytes([recovery, revoked])
                       for device, (credential, recovery, revoked) in sorted(devices.items())))


def _prepare(blob: bytes) -> PreparedVectors:
    metadata = _records(blob)
    raw = [_hex(metadata[name]["segments"]) for name in VECTOR_IDS]
    for index, data in enumerate(raw):
        _require(not wire.validate_bytes(data, 26 if index in (0, 4) else 25))
    nodes = [wire.decode_canonical(data).value for data in raw]
    initial, enroll, grant, revoke, history = nodes
    genesis = history[2].value
    credential = genesis[5].value
    transitions = history[3].value
    _require(len(initial[3].value) == 0 and initial[4].value == 1
             and len(transitions) == 3 and history[4].value == 4)
    _require(raw[0][initial[2].start:initial[2].end]
             == raw[4][history[2].start:history[2].end])
    _require(all(raw[index + 1] == raw[4][node.start:node.end]
                 for index, node in enumerate(transitions)))
    _require(enroll[7].value[0].value == 1)
    second_node = enroll[7].value[1]
    second = second_node.value
    _require(credential[2].value == FIRST and second[2].value == SECOND)
    for item, seed in ((credential, 20), (second, 30)):
        _require(item[4].value == bytes([seed + 1]) * 32
                 and item[7].value == bytes([seed + 4]) * 32
                 and item[5].value == FIXED_AUXILIARY_KEYS[seed + 2]
                 and item[6].value == FIXED_AUXILIARY_KEYS[seed + 3])
    roles = [genesis[2].value, genesis[3].value]
    roles += [item[index].value for item in (credential, second) for index in range(3, 8)]
    _require(len(set(roles)) == len(roles))

    first_record, second_record = _credential(genesis[5]), _credential(second_node)
    cases = [SignatureCase("credential-07", 20, credential[3].value,
                           b"wobbegong.secure-v1.device-credential\0" + first_record[:-64],
                           credential[8].value),
             SignatureCase("credential-08", 30, second[3].value,
                           b"wobbegong.secure-v1.device-credential\0" + second_record[:-64],
                           second[8].value),
             SignatureCase("genesis", 1, genesis[2].value,
                           b"wobbegong.secure-v1.identity-genesis\0" + genesis[3].value
                           + first_record + b"\1", genesis[6].value)]
    devices = {FIRST: (first_record, True, False)}
    manifests = [_manifest(1, None, genesis, devices)]
    _require(hashlib.sha256(manifests[0]).digest() == initial[5].value)
    # A fixed enroll/grant/second-device-revoke trace, not arbitrary policy replay.
    for index, (transition, label, author, seed) in enumerate(
            ((enroll, "enroll", FIRST, 20), (grant, "grant", FIRST, 20),
             (revoke, "revoke", SECOND, 30)), 1):
        predecessor = hashlib.sha256(manifests[-1]).digest()
        _require(transition[2].value == genesis[2].value
                 and transition[3].value == index and transition[5].value == index + 1
                 and transition[4].value == predecessor and transition[6].value == author)
        _require(devices[author][1:] == (True, False))
        author_key = devices[author][0][32:64]  # predecessor credential, not enrollment authority
        action = transition[7].value
        if index == 1:
            _require(action[0].value == 1 and _credential(action[1]) == second_record)
            action_message = b"\1" + second_record
            devices[SECOND] = (second_record, False, False)
        elif index == 2:
            _require(action[0].value == 3 and action[1].value == SECOND and action[2].value == 1)
            action_message = b"\3" + SECOND + b"\1"
            devices[SECOND] = (second_record, True, False)
        else:
            _require(action[0].value == 2 and action[1].value == FIRST)
            action_message = b"\2" + FIRST
            devices[FIRST] = (first_record, False, True)
        fields = (genesis[2].value + (index + 1).to_bytes(8, "big")
                  + predecessor + author + action_message)
        recovery_message = RECOVERY_DOMAIN + CONTEXT + fields
        author_message = AUTHOR_DOMAIN + CONTEXT + fields + transition[8].value
        cases += [SignatureCase(label + "-recovery", 2, genesis[3].value,
                                recovery_message, transition[8].value),
                  SignatureCase(label + "-author", seed, author_key,
                                author_message, transition[9].value)]
        if index == 1:
            _require(_hex(metadata[VECTOR_IDS[1]]["recovery_preimage"]) == recovery_message
                     and _hex(metadata[VECTOR_IDS[1]]["author_preimage"]) == author_message)
        manifests.append(_manifest(index + 1, predecessor, genesis, devices))
    _require(hashlib.sha256(manifests[-1]).digest() == history[5].value)
    return PreparedVectors(tuple(cases), tuple(manifests), hashlib.sha256(blob).hexdigest())


def prepare_vectors(blob: bytes) -> PreparedVectors:
    """Bound and project the fixed fixture; preparation does not authenticate it."""
    try:
        return _prepare(blob)
    except CryptoInteropError:
        raise
    except Exception:
        raise CryptoInteropError() from None


def _verify(prepared: PreparedVectors, backend) -> dict:
    # RFC 8032 section 7.1 TEST 1; public known-answer control, no generated keys.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
                              "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    _require(backend.reproduce(seed, b"") == (public, signature)
             and backend.verify(public, b"", signature))
    # Pin the other public Ed25519 role keys to the published fixture too.
    # This is fixed-seed derivation, not a general public-key acceptance oracle.
    for role_seed, role_public in FIXED_AUXILIARY_KEYS.items():
        _require(backend.reproduce(bytes([role_seed]) * 32, b"")[0] == role_public)
    counts = {"signatures_verified": 0, "signatures_reproduced": 0,
              "message_mutations_rejected": 0, "signature_mutations_rejected": 0,
              "key_mutations_rejected": 0, "extra_negative_controls": 0,
              "dual_proof_controls": 0}
    for case in prepared.signatures:
        _require(backend.verify(case.public, case.message, case.signature))
        counts["signatures_verified"] += 1
        _require(backend.reproduce(bytes([case.seed]) * 32, case.message) == (case.public, case.signature))
        counts["signatures_reproduced"] += 1
        for source, name in ((case.message, "message"), (case.signature, "signature"),
                             (case.public, "key")):
            for value in legacy._mutations(source):
                candidate = {"public": case.public, "message": case.message, "signature": case.signature}
                candidate["public" if name == "key" else name] = value
                _require(not backend.verify(**candidate))
                counts[name + "_mutations_rejected"] += 1
        scalar = int.from_bytes(case.signature[32:], "little")
        _require(scalar < legacy.ED25519_ORDER)
        noncanonical = case.signature[:32] + (scalar + legacy.ED25519_ORDER).to_bytes(32, "little")
        for proof, message in ((case.signature[:-1], case.message),
                               (case.signature + b"\0", case.message),
                               (noncanonical, case.message),
                               (case.signature, hashlib.sha512(case.message).digest()),
                               (case.signature, case.message.split(b"\0", 1)[1])):
            _require(not backend.verify(case.public, message, proof))
            counts["extra_negative_controls"] += 1
    for index in (3, 5, 7):
        recovery, author = prepared.signatures[index:index + 2]
        # Swapped signatures, recovery-key impersonation, missing chained proof,
        # and the other fixture device's valid signature over the author text.
        wrong_seed = 30 if author.seed == 20 else 20
        _, forged = backend.reproduce(bytes([wrong_seed]) * 32, author.message)
        _, recovery_forged = backend.reproduce(bytes([2]) * 32, author.message)
        for public, message, proof in (
                (recovery.public, recovery.message, author.signature),
                (author.public, author.message, recovery.signature),
                (recovery.public, author.message, author.signature),
                (author.public, author.message[:-64], author.signature),
                (author.public, author.message, forged),
                (author.public, author.message, recovery_forged)):
            _require(not backend.verify(public, message, proof))
            counts["dual_proof_controls"] += 1
    for version in (backend.cryptography_version, backend.openssl_version):
        _require(type(version) is str and re.fullmatch(r"[A-Za-z0-9 .+_()/-]{1,100}", version) is not None)
    return {"schema": "wobbegong-device-bound-identity-crypto-interop-v1",
            "scope": "published-device-bound-identity-fixtures-only",
            "source_sha256": prepared.source_sha256, "signature_cases": 9,
            "manifest_generations": 4, "rfc8032_controls": 1, "auxiliary_role_keys_reproduced": 4,
            "cryptography_version": backend.cryptography_version,
            "openssl_version": backend.openssl_version, **counts,
            "production_enabled": False, "independent_review_complete": False}


def verify_vectors(blob: bytes) -> dict:
    prepared = prepare_vectors(blob)
    try:
        return _verify(prepared, _load_backend())
    except (CryptoInteropError, CryptoBackendUnavailable):
        raise
    except Exception:
        raise CryptoInteropError() from None


def _read_source() -> bytes:
    descriptor = os.open(VECTOR_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_SOURCE_BYTES)
        data = os.read(descriptor, MAX_SOURCE_BYTES + 1)
        after = os.fstat(descriptor)
        _require((before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                 == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                 and len(data) == before.st_size)
        return data
    finally:
        os.close(descriptor)


def main(argv: list[str] | None = None) -> int:
    try:
        _require(not (sys.argv[1:] if argv is None else argv))
        report = verify_vectors(_read_source())
    except CryptoBackendUnavailable:
        print(json.dumps({"ok": False, "error": "BackendUnavailable"}, sort_keys=True))
        return 3
    except Exception:
        print(json.dumps({"ok": False, "error": "InteropRefused"}, sort_keys=True))
        return 2
    print(json.dumps({"ok": True, **report}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
