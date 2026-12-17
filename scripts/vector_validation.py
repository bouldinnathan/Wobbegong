#!/usr/bin/env python3
"""Strict offline validation for quarantined language-neutral vector fixtures.

This module checks the committed artifact bytes and independently implements the
legacy M0 recycling-command codec used by the first vector set.  It does not
validate JSON Schema or CDDL and it does not make any protocol-stability claim.
"""

from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path, PurePosixPath


ROOT = Path(__file__).resolve().parents[1]
VECTOR_ROOT = Path("test-vectors")
VECTOR_REGISTRY = VECTOR_ROOT / "registry.v1.json"
SCHEMA_REGISTRY = Path("schemas/registry.v1.json")

MAX_JSON_DEPTH = 64
MAX_REGISTRY_BYTES = 512 * 1024
MAX_VECTOR_SET_BYTES = 20 * 1024 * 1024
MAX_RUST_EVIDENCE_BYTES = 512 * 1024
MAX_VECTOR_SETS = 32
MAX_CASES_PER_SET = 512
MAX_TOTAL_DECODED_BYTES = 16 * 1024 * 1024

# These are deliberately repeated rather than imported from Rust.  A change to
# the implementation must make the independent model and its evidence move in
# the same reviewed change.
COMMAND_VERSION = 1
HARD_MAX_COMMAND_BYTES = 8 * 1024 * 1024
HARD_MAX_EVIDENCE_BYTES = 65_536
HARD_MAX_RANDOM_WORDS = 524_288
FIXED_ID_BYTES = 32

REGISTRY_FORMAT = "org.wobbegong.test-vector-registry.v1"
VECTOR_SET_FORMAT = "org.wobbegong.test-vector-set.v1"
TARGET_REQUIREMENT = "legacy-m0-federation-recycling-command-codec"
VECTOR_SET_ID = (
    "org.wobbegong.test-vectors.legacy-m0."
    "federation-recycling.recycling-command.v1"
)
VECTOR_ARTIFACT = (
    "test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json"
)
RUST_CROSS_CHECK = (
    "crates/federation-recycling/tests/language_neutral_vectors.rs"
)
REGISTRY_PURPOSE = (
    "Non-protocol evidence inventory for quarantined language-neutral "
    "test-vector sets."
)
EXPECTED_SCHEMA_COUNTS = {
    "published_schema": 1,
    "rust_only_unstable": 9,
    "absent": 97,
}
EXPECTED_PUBLISHED_SCHEMA_NAMES = {"Integration capability records"}
EXPECTED_RUST_ONLY_NAMES = {
    "Protocol schema",
    "InstallationResourceLedger",
    "RelayOffer",
    "RelayReservation",
    "StorageEvidence",
    "StorageMatchAccount",
    "StorageMatchReservation",
    "StorageSlashRecord",
    "WorkUnitManifest",
}

ASCII_ID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,190}[a-z0-9])?$")
ASCII_ENUM_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
LOWER_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})*$")
DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")

REGISTRY_KEYS = {
    "registry_format",
    "purpose",
    "version",
    "reviewed_at",
    "normative_protocol",
    "schema_registry_effect",
    "vector_set_count",
    "sets",
}
REGISTRY_SET_KEYS = {
    "id",
    "version",
    "target_requirement",
    "artifact",
    "artifact_sha256",
    "evidence_level",
    "cross_check",
    "legacy_fixture",
    "synthetic_only",
    "normative_protocol",
    "crypto_economic_moratorium",
    "workload_safety_moratorium",
    "value_bearing",
    "promotion_allowed",
}
VECTOR_SET_KEYS = {
    "vector_set_format",
    "id",
    "version",
    "target_requirement",
    "scope",
    "encoding",
    "maturity",
    "normative_protocol",
    "synthetic_only",
    "legacy_fixture",
    "value_bearing",
    "promotion_allowed",
    "schema_registry_effect",
    "moratoria",
    "implementation",
    "cases",
}
MORATORIUM_KEYS = {"crypto_economic", "workload_safety"}
IMPLEMENTATION_KEYS = {"crate", "source", "public_type", "cross_check"}
POSITIVE_EXPECTED_KEYS = {"decode", "reencode_identical"}
NEGATIVE_EXPECTED_KEYS = {"decode", "error_code", "rust_error", "detail_decimal"}
MUTATION_KEYS = {"offset", "delete_length", "insert_hex"}


@dataclass(frozen=True)
class ValidationSummary:
    vector_sets: int = 0
    cases: int = 0
    positive_cases: int = 0
    negative_cases: int = 0


class CodecFailure(ValueError):
    """The independent decoder's typed rejection."""

    def __init__(self, code: str, rust_error: str, detail: str | None = None):
        super().__init__(code)
        self.code = code
        self.rust_error = rust_error
        self.detail = detail


def strict_json_loads(text: str) -> object:
    """Parse this contract's JSON subset with duplicate and resource limits."""

    depth = 0
    in_string = False
    escaped = False
    for character in text:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(
                    f"JSON nesting exceeds the {MAX_JSON_DEPTH}-level limit"
                )
        elif character in "]}":
            depth -= 1

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> object:
        raise ValueError(f"non-standard JSON numeric constant {value!r}")

    def bounded_integer(value: str) -> int:
        if len(value.lstrip("-")) > 20:
            raise ValueError("JSON integer exceeds the 20-digit contract limit")
        return int(value)

    def reject_float(value: str) -> object:
        raise ValueError(f"floating-point JSON number is not allowed: {value!r}")

    return json.loads(
        text,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
        parse_int=bounded_integer,
        parse_float=reject_float,
    )


def _bounded_regular_file(
    workspace: Path,
    base: Path,
    raw_path: object,
    maximum_bytes: int,
    label: str,
) -> tuple[Path | None, bytes | None, list[str]]:
    errors: list[str] = []
    if not isinstance(raw_path, str) or not raw_path:
        return None, None, [f"{label} must be a nonempty POSIX path string"]
    if not raw_path.isascii() or "\\" in raw_path or "\x00" in raw_path:
        return None, None, [f"{label} must be an ASCII POSIX path"]
    pure = PurePosixPath(raw_path)
    if (
        pure.is_absolute()
        or raw_path != pure.as_posix()
        or any(part in {"", ".", ".."} for part in pure.parts)
    ):
        return None, None, [f"{label} is not a canonical relative path: {raw_path!r}"]

    workspace_resolved = workspace.resolve()
    base_resolved = base.resolve()
    try:
        base_resolved.relative_to(workspace_resolved)
    except ValueError:
        return None, None, [f"{label} base escapes the workspace"]

    candidate = base_resolved.joinpath(*pure.parts)
    current = base_resolved
    try:
        for part in pure.parts:
            current = current / part
            if current.is_symlink():
                errors.append(f"{label} must not traverse a symbolic link")
                return None, None, errors
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(workspace_resolved)
        mode = resolved.stat().st_mode
        if not stat.S_ISREG(mode):
            return None, None, [f"{label} must identify a regular file"]
        with resolved.open("rb") as handle:
            data = handle.read(maximum_bytes + 1)
    except (OSError, RuntimeError, ValueError) as error:
        return None, None, [f"{label} cannot be read safely: {error}"]
    if len(data) > maximum_bytes:
        return None, None, [
            f"{label} has more than the {maximum_bytes}-byte limit"
        ]
    return resolved, data, []


def _load_json_bytes(data: bytes, label: str) -> tuple[object | None, list[str]]:
    try:
        text = data.decode("utf-8")
        return strict_json_loads(text), []
    except (UnicodeError, ValueError, RecursionError) as error:
        return None, [f"{label} is not strict bounded JSON: {error}"]


def _exact_keys(value: object, keys: set[str], label: str) -> list[str]:
    if not isinstance(value, dict):
        return [f"{label} must be an object"]
    actual = set(value)
    if actual == keys:
        return []
    return [
        f"{label} keys differ from the contract "
        f"(missing={sorted(keys - actual)}, extra={sorted(actual - keys)})"
    ]


def _literal(value: object, expected: object, label: str) -> list[str]:
    if type(value) is not type(expected) or value != expected:
        return [f"{label} must be exactly {expected!r}"]
    return []


def _ascii_pattern(value: object, pattern: re.Pattern[str], label: str) -> list[str]:
    if not isinstance(value, str) or not value.isascii() or pattern.fullmatch(value) is None:
        return [f"{label} is not a canonical ASCII value: {value!r}"]
    return []


def _canonical_decimal(
    value: object,
    label: str,
    maximum: int = (1 << 64) - 1,
) -> tuple[int | None, list[str]]:
    if (
        not isinstance(value, str)
        or not value.isascii()
        or DECIMAL_RE.fullmatch(value) is None
    ):
        return None, [f"{label} must be a canonical unsigned decimal string"]
    parsed = int(value)
    if parsed > maximum:
        return None, [f"{label} exceeds {maximum}"]
    return parsed, []


def _hex_bytes(
    value: object,
    label: str,
    *,
    exact_bytes: int | None = None,
    maximum_bytes: int = HARD_MAX_COMMAND_BYTES,
) -> tuple[bytes | None, list[str]]:
    if (
        not isinstance(value, str)
        or not value.isascii()
        or LOWER_HEX_RE.fullmatch(value) is None
    ):
        return None, [f"{label} must be lowercase, even-length hexadecimal"]
    decoded_length = len(value) // 2
    if exact_bytes is not None and decoded_length != exact_bytes:
        return None, [f"{label} must contain exactly {exact_bytes} bytes"]
    if decoded_length > maximum_bytes:
        return None, [f"{label} exceeds the {maximum_bytes}-byte limit"]
    return bytes.fromhex(value), []


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_review_date(value: object, label: str) -> list[str]:
    try:
        parsed = date.fromisoformat(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return [f"{label} must be an ISO YYYY-MM-DD date"]
    errors: list[str] = []
    if parsed.isoformat() != value:
        errors.append(f"{label} must use canonical ISO YYYY-MM-DD form")
    if parsed > date.today():
        errors.append(f"{label} cannot be in the future")
    return errors


def _validate_schema_registry_baseline(workspace: Path) -> list[str]:
    label = SCHEMA_REGISTRY.as_posix()
    path, data, errors = _bounded_regular_file(
        workspace,
        workspace,
        label,
        MAX_REGISTRY_BYTES,
        label,
    )
    if errors or path is None or data is None:
        return errors
    value, parse_errors = _load_json_bytes(data, label)
    errors.extend(parse_errors)
    if not isinstance(value, dict):
        return errors or [f"{label} root must be an object"]
    entries = value.get("entries")
    if not isinstance(entries, list):
        return errors + [f"{label}.entries must be an array"]
    if (
        len(entries) != 107
        or type(value.get("entry_count")) is not int
        or value.get("entry_count") != 107
    ):
        errors.append(f"{label} must retain exactly 107 schema entries")
    names: set[str] = set()
    by_status: dict[str, set[str]] = {
        status: set() for status in EXPECTED_SCHEMA_COUNTS
    }
    for index, entry in enumerate(entries):
        entry_label = f"{label}.entries[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{entry_label} must be an object")
            continue
        name = entry.get("name")
        status_value = entry.get("status")
        if not isinstance(name, str) or not name:
            errors.append(f"{entry_label}.name must be a nonempty string")
            continue
        if name in names:
            errors.append(f"{label} has duplicate entry name {name!r}")
        names.add(name)
        if status_value not in by_status:
            errors.append(f"{entry_label}.status is not a v1 schema status")
            continue
        by_status[status_value].add(name)
        if any(
            isinstance(item, str) and item.startswith("test-vectors/")
            for item in entry.values()
        ):
            errors.append(f"{entry_label} must not register vector artifacts")

    counts = {status_name: len(found) for status_name, found in by_status.items()}
    declared_counts = value.get("counts")
    counts_are_exact_integers = (
        isinstance(declared_counts, dict)
        and set(declared_counts) == set(EXPECTED_SCHEMA_COUNTS)
        and all(type(declared_counts[key]) is int for key in EXPECTED_SCHEMA_COUNTS)
    )
    if (
        counts != EXPECTED_SCHEMA_COUNTS
        or not counts_are_exact_integers
        or declared_counts != EXPECTED_SCHEMA_COUNTS
    ):
        errors.append(
            f"{label} schema statuses changed while adding vector evidence "
            f"(expected {EXPECTED_SCHEMA_COUNTS}, found {counts})"
        )
    if by_status["published_schema"] != EXPECTED_PUBLISHED_SCHEMA_NAMES:
        errors.append(f"{label} published-schema status set changed")
    if by_status["rust_only_unstable"] != EXPECTED_RUST_ONLY_NAMES:
        errors.append(f"{label} Rust-only status set changed")
    return errors


def _take(data: bytes, position: int, length: int) -> tuple[bytes, int]:
    end = position + length
    if end > len(data):
        raise CodecFailure("truncated", "Truncated")
    return data[position:end], end


def _read_u8(data: bytes, position: int) -> tuple[int, int]:
    raw, position = _take(data, position, 1)
    return raw[0], position


def _read_uint(data: bytes, position: int, length: int) -> tuple[int, int]:
    raw, position = _take(data, position, length)
    return int.from_bytes(raw, "big"), position


def _read_id(data: bytes, position: int) -> tuple[str, int]:
    raw, position = _take(data, position, FIXED_ID_BYTES)
    return raw.hex(), position


def _read_evidence(data: bytes, position: int) -> tuple[str, int]:
    length, position = _read_uint(data, position, 4)
    if length > HARD_MAX_EVIDENCE_BYTES:
        raise CodecFailure("length_limit", "LengthLimit", str(length))
    raw, position = _take(data, position, length)
    return raw.hex(), position


def _read_state(data: bytes, position: int) -> tuple[dict[str, str], int]:
    revision, position = _read_uint(data, position, 8)
    root, position = _read_id(data, position)
    return {"revision_decimal": str(revision), "root_hex": root}, position


def decode_recycling_command(data: bytes) -> dict[str, object]:
    """Decode one M0 command independently and return its normalized source."""

    if len(data) > HARD_MAX_COMMAND_BYTES:
        raise CodecFailure(
            "payload_too_large", "PayloadTooLarge", str(len(data))
        )
    version, position = _read_uint(data, 0, 2)
    if version != COMMAND_VERSION:
        raise CodecFailure("unknown_version", "UnknownVersion", str(version))
    kind, position = _read_u8(data, position)
    if kind == 1:
        source, position = _decode_reward(data, position)
    elif kind == 2:
        source, position = _decode_transfer(data, position)
    elif kind == 3:
        source, position = _decode_lock(data, position)
    elif kind == 4:
        source, position = _decode_release(data, position)
    else:
        raise CodecFailure("unknown_kind", "UnknownKind", str(kind))
    if position != len(data):
        raise CodecFailure("trailing_bytes", "TrailingBytes")
    if encode_recycling_command(source) != data:
        raise CodecFailure("non_canonical", "NonCanonical")
    return source


def _decode_reward(data: bytes, position: int) -> tuple[dict[str, object], int]:
    source_id, position = _read_id(data, position)
    compensation_source_id, position = _read_id(data, position)
    resource_class, position = _read_id(data, position)
    units, position = _read_uint(data, position, 8)
    output_position_id, position = _read_id(data, position)
    beneficiary, position = _read_id(data, position)
    authorization_commitment, position = _read_id(data, position)
    verification_evidence, position = _read_evidence(data, position)
    randomness_tag, position = _read_u8(data, position)
    randomness: dict[str, object] | None
    if randomness_tag == 0:
        randomness = None
    elif randomness_tag == 1:
        randomness_id, position = _read_id(data, position)
        epoch, position = _read_uint(data, position, 8)
        word_count, position = _read_uint(data, position, 4)
        if word_count > HARD_MAX_RANDOM_WORDS:
            raise CodecFailure("length_limit", "LengthLimit", str(word_count))
        words: list[str] = []
        for _ in range(word_count):
            word, position = _read_uint(data, position, 8)
            words.append(str(word))
        evidence, position = _read_evidence(data, position)
        randomness = {
            "randomness_id_hex": randomness_id,
            "reclamation_epoch_decimal": str(epoch),
            "words_decimal": words,
            "evidence_hex": evidence,
        }
    else:
        raise CodecFailure("non_canonical", "NonCanonical")
    expected_state, position = _read_state(data, position)
    next_state_root, position = _read_id(data, position)
    return {
        "kind": "reward",
        "source_id_hex": source_id,
        "compensation_source_id_hex": compensation_source_id,
        "resource_class_hex": resource_class,
        "units_decimal": str(units),
        "output_position_id_hex": output_position_id,
        "beneficiary_hex": beneficiary,
        "authorization_commitment_hex": authorization_commitment,
        "verification_evidence_hex": verification_evidence,
        "randomness": randomness,
        "expected_state": expected_state,
        "next_state_root_hex": next_state_root,
    }, position


def _decode_transfer(data: bytes, position: int) -> tuple[dict[str, object], int]:
    transfer_id, position = _read_id(data, position)
    purpose_tag, position = _read_u8(data, position)
    if purpose_tag == 0:
        purpose: dict[str, object] = {"kind": "ordinary"}
    elif purpose_tag == 1:
        source_id, position = _read_id(data, position)
        purpose = {
            "kind": "direct_service",
            "compensation_source_id_hex": source_id,
        }
    else:
        raise CodecFailure("non_canonical", "NonCanonical")
    resource_class, position = _read_id(data, position)
    input_position_id, position = _read_id(data, position)
    output_position_id, position = _read_id(data, position)
    beneficiary, position = _read_id(data, position)
    gross_units, position = _read_uint(data, position, 8)
    evidence, position = _read_evidence(data, position)
    expected_state, position = _read_state(data, position)
    next_state_root, position = _read_id(data, position)
    return {
        "kind": "transfer",
        "transfer_id_hex": transfer_id,
        "purpose": purpose,
        "resource_class_hex": resource_class,
        "input_position_id_hex": input_position_id,
        "output_position_id_hex": output_position_id,
        "beneficiary_hex": beneficiary,
        "gross_units_decimal": str(gross_units),
        "authorization_evidence_hex": evidence,
        "expected_state": expected_state,
        "next_state_root_hex": next_state_root,
    }, position


def _decode_lock(data: bytes, position: int) -> tuple[dict[str, object], int]:
    lock_id, position = _read_id(data, position)
    obligation_id, position = _read_id(data, position)
    purpose_commitment, position = _read_id(data, position)
    terminal_epoch, position = _read_uint(data, position, 8)
    resource_class, position = _read_id(data, position)
    position_id, position = _read_id(data, position)
    units, position = _read_uint(data, position, 8)
    evidence, position = _read_evidence(data, position)
    expected_state, position = _read_state(data, position)
    next_state_root, position = _read_id(data, position)
    return {
        "kind": "lock",
        "lock_id_hex": lock_id,
        "obligation_id_hex": obligation_id,
        "purpose_commitment_hex": purpose_commitment,
        "terminal_epoch_decimal": str(terminal_epoch),
        "resource_class_hex": resource_class,
        "position_id_hex": position_id,
        "units_decimal": str(units),
        "authorization_evidence_hex": evidence,
        "expected_state": expected_state,
        "next_state_root_hex": next_state_root,
    }, position


def _decode_release(data: bytes, position: int) -> tuple[dict[str, object], int]:
    release_id, position = _read_id(data, position)
    lock_id, position = _read_id(data, position)
    evidence, position = _read_evidence(data, position)
    expected_state, position = _read_state(data, position)
    next_state_root, position = _read_id(data, position)
    return {
        "kind": "release",
        "release_id_hex": release_id,
        "lock_id_hex": lock_id,
        "authorization_evidence_hex": evidence,
        "expected_state": expected_state,
        "next_state_root_hex": next_state_root,
    }, position


def _put_uint(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


def _source_hex(source: dict[str, object], key: str, length: int | None = None) -> bytes:
    value, errors = _hex_bytes(
        source.get(key),
        f"source.{key}",
        exact_bytes=length,
        maximum_bytes=HARD_MAX_EVIDENCE_BYTES if length is None else length,
    )
    if errors or value is None:
        raise ValueError(errors[0])
    return value


def _source_decimal(source: dict[str, object], key: str) -> int:
    value, errors = _canonical_decimal(source.get(key), f"source.{key}")
    if errors or value is None:
        raise ValueError(errors[0])
    return value


def _encode_evidence(value: bytes) -> bytes:
    if len(value) > HARD_MAX_EVIDENCE_BYTES:
        raise ValueError("source evidence exceeds the codec limit")
    return _put_uint(len(value), 4) + value


def _encode_state(value: object) -> bytes:
    errors = _exact_keys(value, {"revision_decimal", "root_hex"}, "source state")
    if errors or not isinstance(value, dict):
        raise ValueError(errors[0])
    revision = _source_decimal(value, "revision_decimal")
    root = _source_hex(value, "root_hex", FIXED_ID_BYTES)
    return _put_uint(revision, 8) + root


def encode_recycling_command(source: dict[str, object]) -> bytes:
    """Manually encode one normalized source record using explicit v1 layout."""

    kind = source.get("kind")
    output = bytearray(_put_uint(COMMAND_VERSION, 2))
    if kind == "reward":
        _require_source_keys(source, "reward")
        output.append(1)
        for key in (
            "source_id_hex",
            "compensation_source_id_hex",
            "resource_class_hex",
        ):
            output.extend(_source_hex(source, key, FIXED_ID_BYTES))
        output.extend(_put_uint(_source_decimal(source, "units_decimal"), 8))
        for key in (
            "output_position_id_hex",
            "beneficiary_hex",
            "authorization_commitment_hex",
        ):
            output.extend(_source_hex(source, key, FIXED_ID_BYTES))
        output.extend(
            _encode_evidence(_source_hex(source, "verification_evidence_hex"))
        )
        randomness = source["randomness"]
        if randomness is None:
            output.append(0)
        elif isinstance(randomness, dict):
            errors = _exact_keys(
                randomness,
                {
                    "randomness_id_hex",
                    "reclamation_epoch_decimal",
                    "words_decimal",
                    "evidence_hex",
                },
                "source.randomness",
            )
            if errors:
                raise ValueError(errors[0])
            output.append(1)
            output.extend(_source_hex(randomness, "randomness_id_hex", FIXED_ID_BYTES))
            output.extend(
                _put_uint(_source_decimal(randomness, "reclamation_epoch_decimal"), 8)
            )
            words = randomness.get("words_decimal")
            if not isinstance(words, list) or len(words) > HARD_MAX_RANDOM_WORDS:
                raise ValueError("source.randomness.words_decimal is invalid")
            output.extend(_put_uint(len(words), 4))
            for index, raw_word in enumerate(words):
                word, word_errors = _canonical_decimal(
                    raw_word, f"source.randomness.words_decimal[{index}]"
                )
                if word_errors or word is None:
                    raise ValueError(word_errors[0])
                output.extend(_put_uint(word, 8))
            output.extend(
                _encode_evidence(_source_hex(randomness, "evidence_hex"))
            )
        else:
            raise ValueError("source.randomness must be null or an object")
    elif kind == "transfer":
        _require_source_keys(source, "transfer")
        output.append(2)
        output.extend(_source_hex(source, "transfer_id_hex", FIXED_ID_BYTES))
        purpose = source["purpose"]
        if not isinstance(purpose, dict):
            raise ValueError("source.purpose must be an object")
        if purpose.get("kind") == "ordinary":
            errors = _exact_keys(purpose, {"kind"}, "source.purpose")
            if errors:
                raise ValueError(errors[0])
            output.append(0)
        elif purpose.get("kind") == "direct_service":
            errors = _exact_keys(
                purpose,
                {"kind", "compensation_source_id_hex"},
                "source.purpose",
            )
            if errors:
                raise ValueError(errors[0])
            output.append(1)
            output.extend(
                _source_hex(purpose, "compensation_source_id_hex", FIXED_ID_BYTES)
            )
        else:
            raise ValueError("source.purpose.kind is invalid")
        for key in (
            "resource_class_hex",
            "input_position_id_hex",
            "output_position_id_hex",
            "beneficiary_hex",
        ):
            output.extend(_source_hex(source, key, FIXED_ID_BYTES))
        output.extend(_put_uint(_source_decimal(source, "gross_units_decimal"), 8))
        output.extend(
            _encode_evidence(_source_hex(source, "authorization_evidence_hex"))
        )
    elif kind == "lock":
        _require_source_keys(source, "lock")
        output.append(3)
        for key in ("lock_id_hex", "obligation_id_hex", "purpose_commitment_hex"):
            output.extend(_source_hex(source, key, FIXED_ID_BYTES))
        output.extend(_put_uint(_source_decimal(source, "terminal_epoch_decimal"), 8))
        for key in ("resource_class_hex", "position_id_hex"):
            output.extend(_source_hex(source, key, FIXED_ID_BYTES))
        output.extend(_put_uint(_source_decimal(source, "units_decimal"), 8))
        output.extend(
            _encode_evidence(_source_hex(source, "authorization_evidence_hex"))
        )
    elif kind == "release":
        _require_source_keys(source, "release")
        output.append(4)
        for key in ("release_id_hex", "lock_id_hex"):
            output.extend(_source_hex(source, key, FIXED_ID_BYTES))
        output.extend(
            _encode_evidence(_source_hex(source, "authorization_evidence_hex"))
        )
    else:
        raise ValueError(f"source.kind is invalid: {kind!r}")
    output.extend(_encode_state(source["expected_state"]))
    output.extend(_source_hex(source, "next_state_root_hex", FIXED_ID_BYTES))
    if len(output) > HARD_MAX_COMMAND_BYTES:
        raise ValueError("encoded source exceeds the command limit")
    return bytes(output)


SOURCE_KEYS = {
    "reward": {
        "kind",
        "source_id_hex",
        "compensation_source_id_hex",
        "resource_class_hex",
        "units_decimal",
        "output_position_id_hex",
        "beneficiary_hex",
        "authorization_commitment_hex",
        "verification_evidence_hex",
        "randomness",
        "expected_state",
        "next_state_root_hex",
    },
    "transfer": {
        "kind",
        "transfer_id_hex",
        "purpose",
        "resource_class_hex",
        "input_position_id_hex",
        "output_position_id_hex",
        "beneficiary_hex",
        "gross_units_decimal",
        "authorization_evidence_hex",
        "expected_state",
        "next_state_root_hex",
    },
    "lock": {
        "kind",
        "lock_id_hex",
        "obligation_id_hex",
        "purpose_commitment_hex",
        "terminal_epoch_decimal",
        "resource_class_hex",
        "position_id_hex",
        "units_decimal",
        "authorization_evidence_hex",
        "expected_state",
        "next_state_root_hex",
    },
    "release": {
        "kind",
        "release_id_hex",
        "lock_id_hex",
        "authorization_evidence_hex",
        "expected_state",
        "next_state_root_hex",
    },
}


def _require_source_keys(source: dict[str, object], kind: str) -> None:
    errors = _exact_keys(source, SOURCE_KEYS[kind], f"{kind} source")
    if errors:
        raise ValueError(errors[0])


def _validate_distinct_fixed_source_fields(
    source: dict[str, object], label: str
) -> list[str]:
    """Reject equal sentinels that could hide a fixed-field ordering swap."""

    kind = source.get("kind")
    field_paths: list[tuple[str, object]] = []
    direct_keys = {
        "reward": (
            "source_id_hex",
            "compensation_source_id_hex",
            "resource_class_hex",
            "output_position_id_hex",
            "beneficiary_hex",
            "authorization_commitment_hex",
            "next_state_root_hex",
        ),
        "transfer": (
            "transfer_id_hex",
            "resource_class_hex",
            "input_position_id_hex",
            "output_position_id_hex",
            "beneficiary_hex",
            "next_state_root_hex",
        ),
        "lock": (
            "lock_id_hex",
            "obligation_id_hex",
            "purpose_commitment_hex",
            "resource_class_hex",
            "position_id_hex",
            "next_state_root_hex",
        ),
        "release": (
            "release_id_hex",
            "lock_id_hex",
            "next_state_root_hex",
        ),
    }
    if not isinstance(kind, str) or kind not in direct_keys:
        return [f"{label}.kind is invalid: {kind!r}"]
    field_paths.extend((key, source.get(key)) for key in direct_keys[kind])

    expected_state = source.get("expected_state")
    if isinstance(expected_state, dict):
        field_paths.append(("expected_state.root_hex", expected_state.get("root_hex")))
    if kind == "reward":
        randomness = source.get("randomness")
        if isinstance(randomness, dict):
            field_paths.append(
                ("randomness.randomness_id_hex", randomness.get("randomness_id_hex"))
            )
    if kind == "transfer":
        purpose = source.get("purpose")
        if isinstance(purpose, dict) and purpose.get("kind") == "direct_service":
            field_paths.append(
                (
                    "purpose.compensation_source_id_hex",
                    purpose.get("compensation_source_id_hex"),
                )
            )

    errors: list[str] = []
    by_value: dict[bytes, list[str]] = {}
    for path, raw_value in field_paths:
        decoded, field_errors = _hex_bytes(
            raw_value,
            f"{label}.{path}",
            exact_bytes=FIXED_ID_BYTES,
            maximum_bytes=FIXED_ID_BYTES,
        )
        errors.extend(field_errors)
        if decoded is not None:
            by_value.setdefault(decoded, []).append(path)
    duplicates = [paths for paths in by_value.values() if len(paths) > 1]
    if duplicates:
        errors.append(
            f"{label} fixed 32-byte source fields must be pairwise distinct; "
            f"equal groups={duplicates}"
        )
    return errors


def _validate_cross_check(
    workspace: Path,
    raw_path: object,
    artifact_workspace_path: str,
    label: str,
) -> list[str]:
    path, data, errors = _bounded_regular_file(
        workspace,
        workspace,
        raw_path,
        MAX_RUST_EVIDENCE_BYTES,
        label,
    )
    if errors or path is None or data is None:
        return errors
    relative = path.relative_to(workspace.resolve())
    parts = relative.parts
    if (
        len(parts) != 4
        or parts[0] != "crates"
        or parts[2] != "tests"
        or path.suffix != ".rs"
    ):
        errors.append(
            f"{label} must be a Rust integration test under crates/<crate>/tests"
        )
    try:
        source = data.decode("utf-8")
    except UnicodeError as error:
        return errors + [f"{label} is not UTF-8: {error}"]
    # Comment and literal masking stops dead text from impersonating executable
    # Rust evidence. The full workspace test remains the compiler authority.
    from rust_source_evidence import visible_rust_source

    visible = visible_rust_source(source)
    required_patterns = {
        "positive #[test]": (
            r"#\s*\[\s*test\s*\]\s*fn\s+"
            r"positive_language_neutral_vectors_match_the_public_codec\b"
        ),
        "negative #[test]": (
            r"#\s*\[\s*test\s*\]\s*fn\s+"
            r"negative_language_neutral_vectors_match_typed_errors_and_mutations\b"
        ),
        "decode_canonical call": r"\bdecode_canonical\s*\(",
        "encode_canonical call": r"\bencode_canonical\s*\(",
    }
    missing = [
        description
        for description, pattern in required_patterns.items()
        if re.search(pattern, visible) is None
    ]
    if missing:
        errors.append(
            f"{label} is not an executable artifact-bound Rust cross-check; "
            f"missing markers {missing}"
        )
    include_targets: list[Path] = []
    include_prefix = re.compile(r"\binclude_str!\s*\(\s*")
    for include_match in include_prefix.finditer(visible):
        raw_match = re.match(
            r'include_str!\s*\(\s*"(?P<path>[^"\r\n]+)"\s*\)',
            source[include_match.start() :],
        )
        if raw_match is None:
            continue
        raw_include = raw_match.group("path")
        if "\\" in raw_include or "\x00" in raw_include:
            continue
        try:
            include_targets.append((path.parent / raw_include).resolve(strict=True))
        except (OSError, RuntimeError):
            continue
    expected_artifact = (workspace / artifact_workspace_path).resolve()
    if expected_artifact not in include_targets:
        errors.append(
            f"{label} must include the exact registered vector artifact"
        )
    return errors


def _validate_encoding(value: object, label: str) -> list[str]:
    # Filled with exact literals by the vector format; this function is kept
    # separate so a codec-layout change cannot be hidden in generic JSON logic.
    expected = {
        "name": "recycling-command-v1",
        "codec_version": COMMAND_VERSION,
        "integer_encoding": "unsigned-fixed-width-big-endian",
        "identifier_encoding": "raw-32-byte",
        "byte_length_encoding": "u32-big-endian",
        "collection_length_encoding": "u32-big-endian",
        "command_kind_encoding": "u8",
        "maximum_command_bytes": HARD_MAX_COMMAND_BYTES,
        "maximum_evidence_bytes": HARD_MAX_EVIDENCE_BYTES,
        "maximum_random_words": HARD_MAX_RANDOM_WORDS,
        "unknown_versions": "reject",
        "unknown_kinds": "reject",
        "trailing_bytes": "reject",
    }
    errors = _exact_keys(value, set(expected), label)
    if not isinstance(value, dict):
        return errors
    for key, expected_value in expected.items():
        errors.extend(_literal(value.get(key), expected_value, f"{label}.{key}"))
    return errors


def _validate_vector_set(
    workspace: Path,
    registry_entry: dict[str, object],
    artifact_path: Path,
    artifact_data: bytes,
    label: str,
) -> tuple[list[str], ValidationSummary]:
    errors: list[str] = []
    value, parse_errors = _load_json_bytes(artifact_data, label)
    errors.extend(parse_errors)
    errors.extend(_exact_keys(value, VECTOR_SET_KEYS, label))
    if not isinstance(value, dict):
        return errors, ValidationSummary()

    literals = {
        "vector_set_format": VECTOR_SET_FORMAT,
        "id": VECTOR_SET_ID,
        "version": registry_entry.get("version"),
        "target_requirement": registry_entry.get("target_requirement"),
        "scope": "codec-only",
        "maturity": "legacy-fixture",
        "normative_protocol": False,
        "synthetic_only": True,
        "legacy_fixture": True,
        "value_bearing": False,
        "promotion_allowed": False,
        "schema_registry_effect": "none",
    }
    for key, expected in literals.items():
        errors.extend(_literal(value.get(key), expected, f"{label}.{key}"))
    errors.extend(_validate_encoding(value.get("encoding"), f"{label}.encoding"))

    moratoria = value.get("moratoria")
    errors.extend(_exact_keys(moratoria, MORATORIUM_KEYS, f"{label}.moratoria"))
    if isinstance(moratoria, dict):
        for key in MORATORIUM_KEYS:
            errors.extend(_literal(moratoria.get(key), True, f"{label}.moratoria.{key}"))

    implementation = value.get("implementation")
    errors.extend(
        _exact_keys(implementation, IMPLEMENTATION_KEYS, f"{label}.implementation")
    )
    if isinstance(implementation, dict):
        expected_implementation = {
            "crate": "wobbegong-federation-recycling",
            "source": "crates/federation-recycling/src/codec.rs",
            "public_type": "RecyclingCommand",
            "cross_check": registry_entry.get("cross_check"),
        }
        for key, expected in expected_implementation.items():
            errors.extend(
                _literal(
                    implementation.get(key),
                    expected,
                    f"{label}.implementation.{key}",
                )
            )
        source_path, _, source_errors = _bounded_regular_file(
            workspace,
            workspace,
            implementation.get("source"),
            MAX_RUST_EVIDENCE_BYTES,
            f"{label}.implementation.source",
        )
        errors.extend(source_errors)
        if source_path is None:
            pass

    cases = value.get("cases")
    if not isinstance(cases, list) or not cases or len(cases) > MAX_CASES_PER_SET:
        errors.append(
            f"{label}.cases must contain 1..{MAX_CASES_PER_SET} objects"
        )
        return errors, ValidationSummary(vector_sets=1)

    case_ids: set[str] = set()
    positive_bytes: dict[str, bytes] = {}
    positives = 0
    negatives = 0
    total_decoded = 0
    deferred_negative: list[tuple[int, dict[str, object], bytes]] = []
    for index, case in enumerate(cases):
        case_label = f"{label}.cases[{index}]"
        if not isinstance(case, dict):
            errors.append(f"{case_label} must be an object")
            continue
        case_type = case.get("case_type")
        expected_keys = {
            "id",
            "case_type",
            "input_hex",
            "input_length",
            "input_sha256",
            "expected",
        }
        if case_type == "positive":
            expected_keys.add("source")
        elif case_type == "negative":
            expected_keys.update({"base_id", "mutation"})
        else:
            errors.append(f"{case_label}.case_type is invalid: {case_type!r}")
        errors.extend(_exact_keys(case, expected_keys, case_label))
        case_id = case.get("id")
        id_errors = _ascii_pattern(case_id, ASCII_ID_RE, f"{case_label}.id")
        errors.extend(id_errors)
        if isinstance(case_id, str):
            if case_id in case_ids:
                errors.append(f"{case_label}.id is duplicated: {case_id!r}")
            case_ids.add(case_id)

        input_bytes, hex_errors = _hex_bytes(
            case.get("input_hex"), f"{case_label}.input_hex"
        )
        errors.extend(hex_errors)
        if input_bytes is None:
            continue
        total_decoded += len(input_bytes)
        if total_decoded > MAX_TOTAL_DECODED_BYTES:
            errors.append(
                f"{label} decoded inputs exceed the {MAX_TOTAL_DECODED_BYTES}-byte total"
            )
        input_length = case.get("input_length")
        if type(input_length) is not int or input_length < 0:
            errors.append(f"{case_label}.input_length must be a nonnegative integer")
        elif input_length != len(input_bytes):
            errors.append(
                f"{case_label}.input_length {input_length} does not match "
                f"{len(input_bytes)} bytes"
            )
        input_sha256 = case.get("input_sha256")
        errors.extend(
            _ascii_pattern(input_sha256, SHA256_RE, f"{case_label}.input_sha256")
        )
        if isinstance(input_sha256, str) and input_sha256 != _sha256(input_bytes):
            errors.append(f"{case_label}.input_sha256 does not match input_hex")

        if case_type == "positive":
            positives += 1
            expected = case.get("expected")
            errors.extend(
                _exact_keys(expected, POSITIVE_EXPECTED_KEYS, f"{case_label}.expected")
            )
            if isinstance(expected, dict):
                errors.extend(
                    _literal(expected.get("decode"), "accept", f"{case_label}.expected.decode")
                )
                errors.extend(
                    _literal(
                        expected.get("reencode_identical"),
                        True,
                        f"{case_label}.expected.reencode_identical",
                    )
                )
            source = case.get("source")
            if not isinstance(source, dict):
                errors.append(f"{case_label}.source must be an object")
            else:
                errors.extend(
                    _validate_distinct_fixed_source_fields(
                        source, f"{case_label}.source"
                    )
                )
                try:
                    encoded = encode_recycling_command(source)
                except (KeyError, OverflowError, TypeError, ValueError) as error:
                    errors.append(f"{case_label}.source cannot be encoded: {error}")
                else:
                    if encoded != input_bytes:
                        errors.append(
                            f"{case_label}.source does not independently encode to input_hex"
                        )
                try:
                    decoded = decode_recycling_command(input_bytes)
                except CodecFailure as error:
                    errors.append(
                        f"{case_label}.input_hex independently rejects as {error.code}"
                    )
                else:
                    if decoded != source:
                        errors.append(
                            f"{case_label}.input_hex decodes to a different source record"
                        )
            if isinstance(case_id, str):
                positive_bytes[case_id] = input_bytes
        elif case_type == "negative":
            negatives += 1
            deferred_negative.append((index, case, input_bytes))

    for index, case, input_bytes in deferred_negative:
        case_label = f"{label}.cases[{index}]"
        base_id = case.get("base_id")
        errors.extend(_ascii_pattern(base_id, ASCII_ID_RE, f"{case_label}.base_id"))
        base = positive_bytes.get(base_id) if isinstance(base_id, str) else None
        if base is None:
            errors.append(f"{case_label}.base_id must name a positive case")
        mutation = case.get("mutation")
        errors.extend(_exact_keys(mutation, MUTATION_KEYS, f"{case_label}.mutation"))
        if isinstance(mutation, dict) and base is not None:
            offset = mutation.get("offset")
            delete_length = mutation.get("delete_length")
            insert, insert_errors = _hex_bytes(
                mutation.get("insert_hex"),
                f"{case_label}.mutation.insert_hex",
            )
            errors.extend(insert_errors)
            if type(offset) is not int or offset < 0 or offset > len(base):
                errors.append(f"{case_label}.mutation.offset is outside the base")
            if (
                type(delete_length) is not int
                or delete_length < 0
                or type(offset) is not int
                or offset < 0
                or offset + delete_length > len(base)
            ):
                errors.append(
                    f"{case_label}.mutation.delete_length is outside the base"
                )
            if (
                type(offset) is int
                and type(delete_length) is int
                and 0 <= offset <= len(base)
                and 0 <= delete_length <= len(base) - offset
                and insert is not None
            ):
                reconstructed = (
                    base[:offset] + insert + base[offset + delete_length :]
                )
                if reconstructed != input_bytes:
                    errors.append(
                        f"{case_label}.mutation does not reconstruct input_hex"
                    )

        expected = case.get("expected")
        errors.extend(
            _exact_keys(expected, NEGATIVE_EXPECTED_KEYS, f"{case_label}.expected")
        )
        if not isinstance(expected, dict):
            continue
        errors.extend(
            _literal(expected.get("decode"), "reject", f"{case_label}.expected.decode")
        )
        errors.extend(
            _ascii_pattern(
                expected.get("error_code"),
                ASCII_ENUM_RE,
                f"{case_label}.expected.error_code",
            )
        )
        rust_error = expected.get("rust_error")
        if not isinstance(rust_error, str) or not rust_error.isascii() or not rust_error:
            errors.append(f"{case_label}.expected.rust_error must be nonempty ASCII")
        detail = expected.get("detail_decimal")
        if detail is not None:
            _, detail_errors = _canonical_decimal(
                detail, f"{case_label}.expected.detail_decimal"
            )
            errors.extend(detail_errors)
        try:
            decode_recycling_command(input_bytes)
        except CodecFailure as failure:
            if expected.get("error_code") != failure.code:
                errors.append(
                    f"{case_label} declared {expected.get('error_code')!r} but "
                    f"independently classified as {failure.code!r}"
                )
            if expected.get("rust_error") != failure.rust_error:
                errors.append(
                    f"{case_label} declared Rust error {expected.get('rust_error')!r} "
                    f"but independent mapping is {failure.rust_error!r}"
                )
            if detail != failure.detail:
                errors.append(
                    f"{case_label} declared detail {detail!r} but independent "
                    f"classification has {failure.detail!r}"
                )
        else:
            errors.append(f"{case_label}.input_hex unexpectedly decodes successfully")

    if positives == 0 or negatives == 0:
        errors.append(f"{label} must contain positive and negative cases")
    summary = ValidationSummary(
        vector_sets=1,
        cases=len(cases),
        positive_cases=positives,
        negative_cases=negatives,
    )
    return errors, summary


def validate_repository_vectors(workspace: Path = ROOT) -> tuple[list[str], ValidationSummary]:
    """Validate vector registries, bytes, quarantine, and independent model."""

    workspace = workspace.resolve()
    errors = _validate_schema_registry_baseline(workspace)
    registry_label = VECTOR_REGISTRY.as_posix()
    _, registry_data, file_errors = _bounded_regular_file(
        workspace,
        workspace,
        registry_label,
        MAX_REGISTRY_BYTES,
        registry_label,
    )
    errors.extend(file_errors)
    if registry_data is None:
        return sorted(set(errors)), ValidationSummary()
    registry, parse_errors = _load_json_bytes(registry_data, registry_label)
    errors.extend(parse_errors)
    errors.extend(_exact_keys(registry, REGISTRY_KEYS, registry_label))
    if not isinstance(registry, dict):
        return sorted(set(errors)), ValidationSummary()

    errors.extend(
        _literal(
            registry.get("registry_format"),
            REGISTRY_FORMAT,
            f"{registry_label}.registry_format",
        )
    )
    errors.extend(
        _literal(
            registry.get("purpose"),
            REGISTRY_PURPOSE,
            f"{registry_label}.purpose",
        )
    )
    errors.extend(_literal(registry.get("version"), 1, f"{registry_label}.version"))
    errors.extend(
        _literal(
            registry.get("normative_protocol"),
            False,
            f"{registry_label}.normative_protocol",
        )
    )
    errors.extend(
        _literal(
            registry.get("schema_registry_effect"),
            "none",
            f"{registry_label}.schema_registry_effect",
        )
    )
    errors.extend(
        _validate_review_date(
            registry.get("reviewed_at"), f"{registry_label}.reviewed_at"
        )
    )

    sets = registry.get("sets")
    if not isinstance(sets, list) or not sets or len(sets) > MAX_VECTOR_SETS:
        errors.append(f"{registry_label}.sets must contain 1..{MAX_VECTOR_SETS} objects")
        return sorted(set(errors)), ValidationSummary()
    declared_count = registry.get("vector_set_count")
    if type(declared_count) is not int or declared_count != len(sets):
        errors.append(f"{registry_label}.vector_set_count must equal {len(sets)}")

    seen_ids: set[str] = set()
    registered_files = {registry_label}
    total = ValidationSummary()
    for index, entry in enumerate(sets):
        label = f"{registry_label}.sets[{index}]"
        errors.extend(_exact_keys(entry, REGISTRY_SET_KEYS, label))
        if not isinstance(entry, dict):
            continue
        set_id = entry.get("id")
        errors.extend(_ascii_pattern(set_id, ASCII_ID_RE, f"{label}.id"))
        errors.extend(_literal(set_id, VECTOR_SET_ID, f"{label}.id"))
        if isinstance(set_id, str):
            if set_id in seen_ids:
                errors.append(f"{label}.id is duplicated: {set_id!r}")
            seen_ids.add(set_id)
        errors.extend(_literal(entry.get("version"), 1, f"{label}.version"))
        errors.extend(
            _literal(
                entry.get("target_requirement"),
                TARGET_REQUIREMENT,
                f"{label}.target_requirement",
            )
        )
        evidence_level = entry.get("evidence_level")
        errors.extend(
            _literal(evidence_level, "reference-model", f"{label}.evidence_level")
        )
        flag_literals = {
            "legacy_fixture": True,
            "synthetic_only": True,
            "normative_protocol": False,
            "crypto_economic_moratorium": True,
            "workload_safety_moratorium": True,
            "value_bearing": False,
            "promotion_allowed": False,
        }
        for key, expected in flag_literals.items():
            errors.extend(_literal(entry.get(key), expected, f"{label}.{key}"))
        errors.extend(
            _literal(entry.get("artifact"), VECTOR_ARTIFACT, f"{label}.artifact")
        )
        errors.extend(
            _literal(
                entry.get("cross_check"),
                RUST_CROSS_CHECK,
                f"{label}.cross_check",
            )
        )
        errors.extend(
            _ascii_pattern(entry.get("artifact_sha256"), SHA256_RE, f"{label}.artifact_sha256")
        )
        artifact_path, artifact_data, artifact_errors = _bounded_regular_file(
            workspace,
            workspace,
            entry.get("artifact"),
            MAX_VECTOR_SET_BYTES,
            f"{label}.artifact",
        )
        errors.extend(artifact_errors)
        if isinstance(entry.get("artifact"), str):
            if not entry["artifact"].startswith("test-vectors/"):
                errors.append(f"{label}.artifact must remain under test-vectors/")
            registered_files.add(entry["artifact"])
        if artifact_path is None or artifact_data is None:
            continue
        if entry.get("artifact_sha256") != _sha256(artifact_data):
            errors.append(f"{label}.artifact_sha256 does not match committed bytes")
        artifact_workspace_path = artifact_path.relative_to(workspace).as_posix()
        if evidence_level == "reference-model" and isinstance(set_id, str):
            errors.extend(
                _validate_cross_check(
                    workspace,
                    entry.get("cross_check"),
                    artifact_workspace_path,
                    f"{label}.cross_check",
                )
            )
        set_errors, summary = _validate_vector_set(
            workspace, entry, artifact_path, artifact_data, artifact_workspace_path
        )
        errors.extend(set_errors)
        total = ValidationSummary(
            vector_sets=total.vector_sets + summary.vector_sets,
            cases=total.cases + summary.cases,
            positive_cases=total.positive_cases + summary.positive_cases,
            negative_cases=total.negative_cases + summary.negative_cases,
        )

    vector_root = workspace / VECTOR_ROOT
    if vector_root.is_dir():
        actual_files: set[str] = set()
        for path in vector_root.rglob("*"):
            if path.is_symlink():
                errors.append(
                    f"{path.relative_to(workspace).as_posix()} must not be a symbolic link"
                )
            elif path.is_file():
                actual_files.add(path.relative_to(workspace).as_posix())
        support_files = {"test-vectors/README.md"}
        unregistered = sorted(actual_files - registered_files - support_files)
        if unregistered:
            errors.append(f"test-vectors contains unregistered files: {unregistered}")

    return sorted(set(errors)), total


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments not in ([], ["--check"]):
        print("usage: vector_validation.py [--check]", file=sys.stderr)
        return 2
    errors, summary = validate_repository_vectors(ROOT)
    if errors:
        print("Vector integrity/reference-model validation failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(
        "Vector integrity/reference-model validation passed: "
        f"{summary.vector_sets} set(s), {summary.positive_cases} positive and "
        f"{summary.negative_cases} negative cases. No JSON Schema/CDDL or "
        "stable protocol conformance is claimed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
