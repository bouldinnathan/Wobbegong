#!/usr/bin/env python3
"""Offline, fixture-only identity interoperability; never a production verifier.

Reuses the Python structural CBOR oracle, not Rust identity/signing code. Public
test seeds only. No caller-selected file, key, network or authorization action.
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
    from . import validate_secure_identity_wire as wire
else:
    import validate_secure_identity_wire as wire


MAX_SOURCE_BYTES = 512 * 1024
MAX_WIRE_BYTES = 131072
VECTOR_PATH = Path(__file__).resolve().parent.parent / "docs/schemas/secure-v1/vectors/positive-v1.txt"
VECTOR_IDS = (
    "DEVICE-ROLE-CREDENTIAL-POSITIVE-001",
    "IDENTITY-GENESIS-POSITIVE-001",
    "DEVICE-TRANSITION-V2-POSITIVE-001",
    "IDENTITY-HISTORY-POSITIVE-001",
)
DOMAINS = {name: f"wobbegong.secure-v1.{name}\0".encode("ascii") for name in (
    "device-credential", "identity-genesis", "device-transition", "device-manifest",
)}
FIRST, SECOND = bytes([7]) * 32, bytes([8]) * 32
ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493


class CryptoInteropError(Exception):
    def __init__(self) -> None:
        super().__init__("identity crypto interoperability refused")


class CryptoBackendUnavailable(Exception):
    def __init__(self) -> None:
        super().__init__("identity crypto backend unavailable")


@dataclass(frozen=True)
class SignatureCase:
    label: str
    seed: int = field(repr=False)
    public: bytes = field(repr=False)
    message: bytes = field(repr=False)
    signature: bytes = field(repr=False)


@dataclass(frozen=True)
class PreparedVectors:
    signatures: tuple[SignatureCase, ...] = field(repr=False)
    manifest_preimages: tuple[bytes, ...] = field(repr=False)
    source_sha256: str


def _require(condition: bool) -> None:
    if not condition:
        raise CryptoInteropError()


def _records(blob: bytes) -> dict[str, dict[str, str]]:
    _require(type(blob) is bytes and 0 < len(blob) <= MAX_SOURCE_BYTES)
    lines = blob.decode("ascii").splitlines()
    _require(len(lines) <= 2048)
    _require(lines[:2] == [
        "format=org.wobbegong.secure-text.vector-segments/v1",
        "all_values=synthetic; identity signatures and public keys are deterministic test fixtures",
    ])
    records: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for raw in lines[2:]:
        _require(len(raw) <= 2 * MAX_WIRE_BYTES + 128)
        line = raw.strip()
        if not line or line.startswith("#"):
            if current:
                records.append(current)
                current = {}
        else:
            _require("=" in line)
            key, value = line.split("=", 1)
            if key == "vector" and current:
                records.append(current)
                current = {}
            _require(key not in current and len(current) < 32)
            _require(key == "vector" or "vector" in current)
            current[key] = value
        _require(len(records) <= 64)
    if current:
        records.append(current)
    _require(len(records) <= 64)
    selected = [record for record in records if record.get("vector") in VECTOR_IDS]
    _require(len(selected) == 4 and {record["vector"] for record in selected} == set(VECTOR_IDS))
    result = {record["vector"]: record for record in selected}
    common = {"vector", "schema", "expect", "segments"}
    for identity, schema in zip(VECTOR_IDS, range(15, 19)):
        record = result[identity]
        extra = ({"manifest_preimage", "current_manifest_hash", "transition_count", "current_generation"}
                 if schema == 18 else {"signature_preimage"})
        _require(set(record) == common | extra)
        _require(record["schema"] == wire.SCHEMAS[schema][0] and record["expect"] == "accept")
    return result


def _hex(value: str, maximum: int = MAX_WIRE_BYTES) -> bytes:
    _require(len(value) <= 2 * maximum + 5)
    _require(re.fullmatch(r"HEX\((?:[0-9a-f]{2})*\)", value) is not None)
    return bytes.fromhex(value[4:-1])


def _map(node: wire.Node) -> dict[int, wire.Node]:
    _require(node.kind == "map" and node.value[1].value == 4)
    return node.value


def _credential(node: wire.Node) -> bytes:
    fields = _map(node)
    return b"".join(fields[index].value for index in range(2, 9))


def _manifest(generation: int, predecessor: bytes | None, genesis: dict[int, wire.Node],
              records: dict[bytes, tuple[bytes, bool, bool]]) -> bytes:
    # The device ID deliberately appears both as record key and credential field.
    return (DOMAINS["device-manifest"] + generation.to_bytes(8, "big")
            + (b"\0" if predecessor is None else b"\1" + predecessor)
            + genesis[2].value + genesis[3].value + FIRST + genesis[6].value
            + len(records).to_bytes(4, "big")
            + b"".join(device + credential + bytes([recovery, revoked])
                       for device, (credential, recovery, revoked) in sorted(records.items())))


def _prepare(blob: bytes) -> PreparedVectors:
    metadata = _records(blob)
    raw = [_hex(metadata[name]["segments"], wire.SCHEMAS[schema][1])
           for name, schema in zip(VECTOR_IDS, range(15, 19))]
    # All complete objects must pass structural admission before projection work.
    for data, schema in zip(raw, range(15, 19)):
        _require(not wire.validate_bytes(data, schema))
    nodes = [wire.decode_canonical(data) for data in raw]
    credential, genesis, enroll, history = [_map(node) for node in nodes]
    transitions = history[3].value
    _require(len(transitions) == 3 and history[4].value == 4)
    _require(metadata[VECTOR_IDS[3]]["transition_count"] == "3"
             and metadata[VECTOR_IDS[3]]["current_generation"] == "4")
    _require(raw[0] == raw[1][genesis[5].start:genesis[5].end])
    _require(raw[1] == raw[3][history[2].start:history[2].end])
    _require(raw[2] == raw[3][transitions[0].start:transitions[0].end])
    _require(enroll[7].value[0].value == 1)
    second_node = enroll[7].value[1]
    second = _map(second_node)
    _require(credential[2].value == FIRST and second[2].value == SECOND)
    for item, seed in ((credential, 20), (second, 30)):
        _require(item[4].value == bytes([seed + 1]) * 32
                 and item[7].value == bytes([seed + 4]) * 32)
    roles = [genesis[2].value, genesis[3].value]
    roles += [item[index].value for item in (credential, second) for index in range(3, 8)]
    _require(len(set(roles)) == len(roles))

    first_record, second_record = _credential(nodes[0]), _credential(second_node)
    credential_message = DOMAINS["device-credential"] + first_record[:-64]
    second_message = DOMAINS["device-credential"] + second_record[:-64]
    genesis_message = DOMAINS["identity-genesis"] + genesis[3].value + first_record + b"\1"
    cases = [SignatureCase("credential-07", 20, credential[3].value, credential_message, credential[8].value),
             SignatureCase("credential-08", 30, second[3].value, second_message, second[8].value),
             SignatureCase("genesis", 1, genesis[2].value, genesis_message, genesis[6].value)]
    records = {FIRST: (first_record, True, False)}
    manifests = [_manifest(1, None, genesis, records)]
    for index, (node, label) in enumerate(zip(transitions, ("enroll", "grant", "revoke")), 1):
        transition = _map(node)
        predecessor = hashlib.sha256(manifests[-1]).digest()
        _require(transition[2].value == genesis[2].value
                 and transition[3].value == index and transition[5].value == index + 1
                 and transition[4].value == predecessor and transition[6].value == FIRST)
        _require(records[FIRST][1:] == (True, False))
        action = transition[7].value
        if index == 1:
            _require(action[0].value == 1 and _credential(action[1]) == second_record)
            action_message = b"\1" + second_record
            records[SECOND] = (second_record, False, False)
        elif index == 2:
            _require(action[0].value == 3 and action[1].value == SECOND and action[2].value == 1)
            action_message = b"\3" + SECOND + b"\1"
            records[SECOND] = (second_record, True, False)
        else:
            _require(action[0].value == 2 and action[1].value == FIRST
                     and records[SECOND][1:] == (True, False))
            action_message = b"\2" + FIRST
            records[FIRST] = (first_record, False, True)
        message = (DOMAINS["device-transition"] + genesis[2].value
                   + (index + 1).to_bytes(8, "big") + predecessor + FIRST + action_message)
        cases.append(SignatureCase(label, 2, genesis[3].value, message, transition[8].value))
        manifests.append(_manifest(index + 1, predecessor, genesis, records))

    for identity, message in zip(VECTOR_IDS[:3], (credential_message, genesis_message, cases[3].message)):
        _require(_hex(metadata[identity]["signature_preimage"]) == message)
    final = metadata[VECTOR_IDS[3]]
    _require(_hex(final["manifest_preimage"]) == manifests[-1])
    _require(_hex(final["current_manifest_hash"], 32) == history[5].value
             == hashlib.sha256(manifests[-1]).digest())
    return PreparedVectors(tuple(cases), tuple(manifests), hashlib.sha256(blob).hexdigest())


def prepare_vectors(blob: bytes) -> PreparedVectors:
    """Admit only the published fixture scenario; this does NOT authenticate it."""
    try:
        return _prepare(blob)
    except CryptoInteropError:
        raise
    except Exception:
        raise CryptoInteropError() from None


def _load_backend():
    # No optional imports until all wire bounds/projections have passed admission.
    try:
        import cryptography
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.backends.openssl.backend import backend
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except (ImportError, OSError):
        raise CryptoBackendUnavailable() from None

    class _Backend:
        cryptography_version = cryptography.__version__
        openssl_version = backend.openssl_version_text()

        def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
            try:
                Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
                return True
            except (InvalidSignature, ValueError):
                return False
            except UnsupportedAlgorithm:
                raise CryptoBackendUnavailable() from None

        def reproduce(self, seed: bytes, message: bytes) -> tuple[bytes, bytes]:
            try:
                key = Ed25519PrivateKey.from_private_bytes(seed)
                return (key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
                        key.sign(message))
            except UnsupportedAlgorithm:
                raise CryptoBackendUnavailable() from None

    return _Backend()


def _mutations(data: bytes):
    # One fixed bit flipped at EACH byte offset; not all bits/values or fuzzing.
    for index, byte in enumerate(data):
        yield data[:index] + bytes([byte ^ 1]) + data[index + 1:]


def _verify(prepared: PreparedVectors, backend) -> dict:
    # RFC 8032 section 7.1 TEST 1, public known-answer control (empty message).
    rfc_seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    rfc_public = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    rfc_signature = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
                                  "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    _require(backend.reproduce(rfc_seed, b"") == (rfc_public, rfc_signature))
    _require(backend.verify(rfc_public, b"", rfc_signature))
    counts = {"signatures_verified": 0, "signatures_reproduced": 0,
              "message_mutations_rejected": 0, "signature_mutations_rejected": 0,
              "key_mutations_rejected": 0, "extra_negative_controls": 0}
    for case in prepared.signatures:
        _require(backend.verify(case.public, case.message, case.signature))
        counts["signatures_verified"] += 1
        _require(backend.reproduce(bytes([case.seed]) * 32, case.message) == (case.public, case.signature))
        counts["signatures_reproduced"] += 1
        for value in _mutations(case.message):
            _require(not backend.verify(case.public, value, case.signature))
            counts["message_mutations_rejected"] += 1
        for value in _mutations(case.signature):
            _require(not backend.verify(case.public, case.message, value))
            counts["signature_mutations_rejected"] += 1
        for value in _mutations(case.public):
            _require(not backend.verify(value, case.message, case.signature))
            counts["key_mutations_rejected"] += 1
        scalar = int.from_bytes(case.signature[32:], "little")
        _require(scalar < ED25519_ORDER)
        noncanonical = case.signature[:32] + (scalar + ED25519_ORDER).to_bytes(32, "little")
        for signature, message in ((case.signature[:-1], case.message),
                                   (case.signature + b"\0", case.message),
                                   (noncanonical, case.message),
                                   (case.signature, hashlib.sha512(case.message).digest()),
                                   (case.signature, case.message.split(b"\0", 1)[1])):
            _require(not backend.verify(case.public, message, signature))
            counts["extra_negative_controls"] += 1
    for version in (backend.cryptography_version, backend.openssl_version):
        _require(type(version) is str and re.fullmatch(r"[A-Za-z0-9 .+_()/-]{1,100}", version) is not None)
    return {"schema": "wobbegong-identity-crypto-interop-v1", "scope": "published-identity-fixtures-only",
            "source_sha256": prepared.source_sha256, "signature_cases": 6, "manifest_generations": 4,
            "rfc8032_controls": 1, "cryptography_version": backend.cryptography_version,
            "openssl_version": backend.openssl_version, **counts,
            "production_enabled": False, "independent_review_complete": False}


def verify_vectors(blob: bytes) -> dict:
    """Verify/re-sign public fixture seeds with OpenSSL; no authorization effect."""
    prepared = prepare_vectors(blob)
    try:
        return _verify(prepared, _load_backend())
    except (CryptoInteropError, CryptoBackendUnavailable):
        raise
    except Exception:
        raise CryptoInteropError() from None


def _read_source() -> bytes:
    # Fail closed where no-follow/nonblocking file admission is unavailable.
    # Ancestor directories remain trusted; this is not a hostile same-UID sandbox.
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
