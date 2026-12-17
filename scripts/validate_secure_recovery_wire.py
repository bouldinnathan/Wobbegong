#!/usr/bin/env python3
"""Independent structural oracle for the unpromoted recovery wire.

This module deliberately checks deterministic-CBOR structure and registered
field relationships only.  It does not verify Ed25519, HPKE, source prefixes,
or recovered DM signatures; those checks belong to the Rust implementation.
It does reproduce the public target-store SHA-256 fixture transcript. Error
output contains categories and field names only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from scripts.validate_secure_identity_wire import (
        SCHEMA_BY_NAME as IDENTITY_SCHEMA_BY_NAME,
        decode_canonical as decode_identity_canonical,
        validate_bytes as validate_identity_bytes,
    )
except ModuleNotFoundError:  # direct ``python scripts/...`` invocation
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.validate_secure_identity_wire import (
        SCHEMA_BY_NAME as IDENTITY_SCHEMA_BY_NAME,
        decode_canonical as decode_identity_canonical,
        validate_bytes as validate_identity_bytes,
    )

MAX_DEPTH = 5
MAX_ITEMS = 32768
MAX_BUFFER = 1_000_000
MAX_OFFER = 512
MAX_SELECTION = 1152
MAX_PAYLOAD = 1_000_000
MAX_CHUNK = 65423
MAX_CONVERSATIONS = 32
MAX_CONTACT_HISTORIES = 32
MAX_PAYLOAD_ITEMS = 96
MAX_CHUNKS = 16
CHUNK_PLAINTEXT = 65160
CHUNK_TAG = 16
MAX_CIPHERTEXT = CHUNK_PLAINTEXT + CHUNK_TAG
MIN_CIPHERTEXT = 17
MAX_DM = 8704
MAX_DM_BODY = 8192
PROFILE = 5
DM_PROFILE = 2

SCHEMAS = {
    19: ("recovery-offer-v1", MAX_OFFER, 1, 17),
    20: ("recovery-selection-v1", MAX_SELECTION, 2, 45),
    21: ("recovery-transfer-chunk-v1", MAX_CHUNK, 1, 27),
    22: ("recovery-payload-v1", MAX_PAYLOAD, 4, MAX_ITEMS),
}
SCHEMA_BY_NAME = {name: number for number, (name, *_rest) in SCHEMAS.items()}
SCHEMA_KEYS = {19: list(range(8)), 20: list(range(6)), 21: list(range(13)), 22: list(range(9))}

EXPECTED_PROFILE_NAME = "recovery-hpke-base-x25519-hkdf-sha256-aes128gcm"
EXPECTED_CDDL = {
    "schema-recovery-offer": "schema-recovery-offer = 19",
    "schema-recovery-selection": "schema-recovery-selection = 20",
    "schema-recovery-transfer-chunk": "schema-recovery-transfer-chunk = 21",
    "schema-recovery-payload": "schema-recovery-payload = 22",
    "profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm":
        "profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm = 5",
    "canonical-device-role-credential-v1": "canonical-device-role-credential-v1 = bstr .size (1..282)",
    "canonical-identity-history-v1": "canonical-identity-history-v1 = bstr .size (1..131072)",
    "optional-owned-deletion-capability": "optional-owned-deletion-capability = bstr .size 0 / nonzero-b32",
    "recovery-live-item-v1": "recovery-live-item-v1 = { 0: 1, 1: nonzero-b32, 2: nonzero-u64, 3: nonzero-b32, 4: nonzero-b32, 5: bstr .size (1..8704), 6: optional-owned-deletion-capability }",
    "recovery-tombstone-item-v1": "recovery-tombstone-item-v1 = { 0: 2, 1: nonzero-b32, 2: nonzero-u64, 3: nonzero-b32, 4: nonzero-b32, 5: nonzero-b32, 6: nonzero-b32, 7: nonzero-b32, 8: optional-owned-deletion-capability }",
    "recovery-payload-item-v1": "recovery-payload-item-v1 = recovery-live-item-v1 / recovery-tombstone-item-v1",
}


class DecodeError(Exception):
    """Bounded structural failure with no data-dependent detail."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Node:
    kind: str
    value: Any
    start: int
    end: int


class Decoder:
    def __init__(self, data: bytes, max_items: int, max_bytes: int, max_depth: int):
        self.data = data
        self.pos = 0
        self.items = 0
        self.max_items = min(max_items, MAX_ITEMS)
        self.max_bytes = min(max_bytes, MAX_BUFFER)
        self.max_depth = min(max_depth, MAX_DEPTH)
        if len(data) > self.max_bytes or len(data) > MAX_BUFFER:
            raise DecodeError("E_BUFFER_LIMIT")

    def read(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise DecodeError("E_TRUNCATED")
        value = self.data[self.pos:self.pos + count]
        self.pos += count
        return value

    def argument(self, additional: int) -> int:
        if additional < 24:
            return additional
        width = {24: 1, 25: 2, 26: 4, 27: 8}.get(additional)
        if width is None:
            raise DecodeError("E_NONCANONICAL")
        raw = self.read(width)
        value = int.from_bytes(raw, "big")
        if value < {1: 24, 2: 256, 4: 65536, 8: 4294967296}[width]:
            raise DecodeError("E_NONCANONICAL")
        return value

    def item(self, depth: int = 1) -> Node:
        self.items += 1
        if self.items > self.max_items:
            raise DecodeError("E_ITEM_LIMIT")
        start = self.pos
        major, additional = divmod(self.read(1)[0], 32)
        if major == 0:
            return Node("uint", self.argument(additional), start, self.pos)
        if major == 1:
            raise DecodeError("E_UNEXPECTED_TYPE")
        if major in (2, 3):
            length = self.argument(additional)
            if length > self.max_bytes:
                raise DecodeError("E_BUFFER_LIMIT")
            raw = self.read(length)
            if major == 3:
                try:
                    value = raw.decode("utf-8")
                except UnicodeDecodeError as error:
                    raise DecodeError("E_UNEXPECTED_TYPE") from error
                return Node("text", value, start, self.pos)
            return Node("bytes", raw, start, self.pos)
        if major not in (4, 5):
            raise DecodeError("E_UNEXPECTED_TYPE")
        if depth > self.max_depth:
            raise DecodeError("E_DEPTH_LIMIT")
        count = self.argument(additional)
        if count > self.max_items:
            raise DecodeError("E_ITEM_LIMIT")
        if major == 4:
            return Node("array", tuple(self.item(depth + 1) for _ in range(count)), start, self.pos)
        entries: dict[int, Node] = {}
        previous = None
        for _ in range(count):
            key = self.item(depth + 1)
            if key.kind != "uint" or (previous is not None and key.value <= previous):
                raise DecodeError("E_UNEXPECTED_KEY")
            previous = key.value
            entries[key.value] = self.item(depth + 1)
        return Node("map", entries, start, self.pos)

    def decode(self) -> Node:
        root = self.item()
        if self.pos != len(self.data):
            raise DecodeError("E_TRAILING_BYTES")
        return root


def decode_canonical(data: bytes, *, max_items: int = MAX_ITEMS, max_bytes: int = MAX_BUFFER,
                     max_depth: int = MAX_DEPTH) -> Node:
    """Decode one complete deterministic-CBOR item under bounded ceilings."""
    return Decoder(data, max_items, max_bytes, max_depth).decode()


def _map(node: Node, keys: list[int], errors: list[str], label: str) -> bool:
    if node.kind != "map":
        errors.append(f"{label}: E_INVALID_MAP")
        return False
    if list(node.value) != keys:
        errors.append(f"{label}: E_UNEXPECTED_KEY")
        return False
    return True


def _uint(node: Node, errors: list[str], label: str, *, minimum: int | None = None,
          maximum: int | None = None) -> int | None:
    if node.kind != "uint":
        errors.append(f"{label}: E_UNEXPECTED_TYPE")
        return None
    if minimum is not None and node.value < minimum or maximum is not None and node.value > maximum:
        errors.append(f"{label}: E_RANGE")
    return node.value


def _bytes(node: Node, errors: list[str], label: str, *, exact: int | None = None,
           minimum: int | None = None, maximum: int | None = None,
           nonzero: bool = False) -> bytes | None:
    if node.kind != "bytes":
        errors.append(f"{label}: E_UNEXPECTED_TYPE")
        return None
    size = len(node.value)
    if exact is not None and size != exact or minimum is not None and size < minimum or maximum is not None and size > maximum:
        errors.append(f"{label}: E_FIELD_LIMIT")
        return None
    if nonzero and not any(node.value):
        errors.append(f"{label}: E_ZERO_VALUE")
    return node.value


def _text(
    node: Node,
    errors: list[str],
    label: str,
    *,
    minimum: int,
    maximum: int,
) -> str | None:
    if node.kind != "text":
        errors.append(f"{label}: E_UNEXPECTED_TYPE")
        return None
    size = len(node.value.encode("utf-8"))
    if size < minimum or size > maximum:
        errors.append(f"{label}: E_FIELD_LIMIT")
        return None
    return node.value


def _identity(data: bytes, expected: int, errors: list[str], label: str, maximum: int) -> Node | None:
    if not 0 < len(data) <= maximum:
        errors.append(f"{label}: E_IDENTITY_REJECTED")
        return None
    result = validate_identity_bytes(data, expected, max_bytes=maximum)
    if result:
        errors.append(f"{label}: E_IDENTITY_REJECTED")
        return None
    try:
        return decode_identity_canonical(data, max_bytes=maximum)
    except Exception:
        errors.append(f"{label}: E_IDENTITY_REJECTED")
        return None


def _root_from_history(data: bytes, errors: list[str], label: str) -> bytes | None:
    node = _identity(data, 18, errors, label, 131072)
    try:
        return node.value[2].value[2].value
    except (AttributeError, KeyError, TypeError):
        errors.append(f"{label}: E_IDENTITY_REJECTED")
        return None


def _validate_offer(node: Node, errors: list[str], label: str = "schema19") -> None:
    if not _map(node, SCHEMA_KEYS[19], errors, label):
        return
    _uint(node.value[0], errors, f"{label}.schema", minimum=19, maximum=19)
    _uint(node.value[1], errors, f"{label}.profile", minimum=PROFILE, maximum=PROFILE)
    credential = _bytes(node.value[2], errors, f"{label}.credential", minimum=1, maximum=282)
    if credential is not None:
        _identity(credential, 15, errors, f"{label}.credential", 282)
    for key, name in ((3, "recipient"), (4, "challenge"), (5, "target_commitment")):
        _bytes(node.value[key], errors, f"{label}.{name}", exact=32, nonzero=True)
    _uint(node.value[6], errors, f"{label}.expiry", minimum=1)
    _bytes(node.value[7], errors, f"{label}.signature", exact=64)


def _selection_fields(node: Node, errors: list[str], label: str = "schema20") -> tuple[set[bytes], int | None, int | None] | None:
    if not _map(node, SCHEMA_KEYS[20], errors, label):
        return None
    _uint(node.value[0], errors, f"{label}.schema", minimum=20, maximum=20)
    _uint(node.value[1], errors, f"{label}.profile", minimum=PROFILE, maximum=PROFILE)
    _bytes(node.value[2], errors, f"{label}.claim", exact=32, nonzero=True)
    conversations = node.value[3]
    if conversations.kind != "array" or not 1 <= len(conversations.value) <= MAX_CONVERSATIONS:
        errors.append(f"{label}.conversations: E_CONVERSATION_LIMIT")
        values: list[bytes] = []
    else:
        values = []
        previous = None
        for index, item in enumerate(conversations.value):
            value = _bytes(item, errors, f"{label}.conversation[{index}]", exact=32, nonzero=True)
            if value is not None:
                if previous is not None and value <= previous:
                    errors.append(f"{label}.conversations: E_NONCANONICAL")
                previous = value
                values.append(value)
    first = _uint(node.value[4], errors, f"{label}.first_bucket", minimum=1)
    last = _uint(node.value[5], errors, f"{label}.last_bucket", minimum=1)
    if first is not None and last is not None and first > last:
        errors.append(f"{label}.range: E_RANGE")
    return set(values), first, last


def _validate_selection(node: Node, errors: list[str]) -> None:
    _selection_fields(node, errors)


def _offer_fields(offer: bytes | Node | None, errors: list[str]) -> dict[int, Any] | None:
    if offer is None:
        return None
    node = offer if isinstance(offer, Node) else None
    if node is None:
        try:
            node = decode_canonical(offer, max_bytes=MAX_OFFER)
        except DecodeError:
            errors.append("offer: E_INVALID")
            return None
    local: list[str] = []
    _validate_offer(node, local, "offer")
    if local:
        errors.extend(local)
        return None
    return node.value


def _validate_chunk(node: Node, errors: list[str], offer: bytes | Node | None = None) -> None:
    if not _map(node, SCHEMA_KEYS[21], errors, "schema21"):
        return
    _uint(node.value[0], errors, "schema21.schema", minimum=21, maximum=21)
    _uint(node.value[1], errors, "schema21.profile", minimum=PROFILE, maximum=PROFILE)
    claim = _bytes(node.value[2], errors, "schema21.claim", exact=32, nonzero=True)
    index = _uint(node.value[3], errors, "schema21.index", minimum=0, maximum=15)
    count = _uint(node.value[4], errors, "schema21.count", minimum=1, maximum=MAX_CHUNKS)
    complete = _uint(node.value[5], errors, "schema21.complete_length", minimum=1, maximum=1_000_000)
    _bytes(node.value[6], errors, "schema21.complete_digest", exact=32, nonzero=True)
    repeated = {}
    for key, name in ((7, "recipient"), (8, "challenge"), (9, "target_commitment")):
        repeated[key] = _bytes(node.value[key], errors, f"schema21.{name}", exact=32, nonzero=True)
    expiry = _uint(node.value[10], errors, "schema21.expiry", minimum=1)
    _bytes(node.value[11], errors, "schema21.encapsulated", exact=32, nonzero=True)
    ciphertext = _bytes(node.value[12], errors, "schema21.ciphertext", minimum=MIN_CIPHERTEXT, maximum=MAX_CIPHERTEXT)
    if count is not None and index is not None and index >= count:
        errors.append("schema21.index: E_RANGE")
    if complete is not None and count is not None and index is not None and index < count:
        expected_count = (complete + CHUNK_PLAINTEXT - 1) // CHUNK_PLAINTEXT
        if count != expected_count:
            errors.append("schema21.count: E_CHUNK_MISMATCH")
        start = index * CHUNK_PLAINTEXT
        expected_plaintext = min(CHUNK_PLAINTEXT, complete - start)
        if ciphertext is not None and len(ciphertext) != expected_plaintext + CHUNK_TAG:
            errors.append("schema21.ciphertext: E_CHUNK_MISMATCH")
    fields = _offer_fields(offer, errors)
    if fields is not None:
        for key in (7, 8, 9, 10):
            if node.value[key].value != fields[key - 4].value:
                errors.append("schema21: E_CLAIM_MISMATCH")
        # Claim/hash comparison is intentionally unavailable in this oracle.
        _ = claim


def _optional_capability(node: Node, errors: list[str], label: str) -> bool | None:
    value = _bytes(node, errors, label, minimum=0, maximum=32)
    if value is not None and len(value) not in (0, 32):
        errors.append(f"{label}: E_FIELD_LIMIT")
        return None
    if value is not None and len(value) == 32 and not any(value):
        errors.append(f"{label}: E_ZERO_VALUE")
        return None
    return None if value is None else len(value) == 32


def _dm_fields(
    data: bytes, errors: list[str], label: str
) -> tuple[bytes | None, bytes | None, bytes | None]:
    try:
        dm = decode_canonical(data, max_items=19, max_bytes=MAX_DM, max_depth=1)
    except DecodeError:
        errors.append(f"{label}: E_DM_REJECTED")
        return None, None, None
    local: list[str] = []
    if not _map(dm, list(range(9)), local, label):
        errors.append(f"{label}: E_DM_REJECTED")
        return None, None, None
    _uint(dm.value[0], local, f"{label}.schema", minimum=10, maximum=10)
    _uint(dm.value[1], local, f"{label}.profile", minimum=DM_PROFILE, maximum=DM_PROFILE)
    event = _bytes(dm.value[2], local, f"{label}.event", exact=32, nonzero=True)
    author = _bytes(dm.value[3], local, f"{label}.author", exact=32, nonzero=True)
    _bytes(dm.value[4], local, f"{label}.device", exact=32, nonzero=True)
    conversation = _bytes(
        dm.value[5], local, f"{label}.conversation", exact=32, nonzero=True
    )
    _uint(dm.value[6], local, f"{label}.generation", minimum=1)
    _text(
        dm.value[7],
        local,
        f"{label}.body",
        minimum=1,
        maximum=MAX_DM_BODY,
    )
    _bytes(dm.value[8], local, f"{label}.signature", exact=64)
    if local:
        errors.append(f"{label}: E_DM_REJECTED")
        return None, None, None
    return event, conversation, author


def _item(
    node: Node, errors: list[str], label: str
) -> tuple[
    bytes | None,
    bytes | None,
    int | None,
    tuple[bytes, ...],
    bytes | None,
    bool | None,
]:
    if node.kind != "map" or 0 not in node.value:
        errors.append(f"{label}: E_INVALID_MAP")
        return None, None, None, (), None, None
    kind = _uint(node.value[0], errors, f"{label}.kind")
    expected = {1: list(range(7)), 2: list(range(9))}.get(kind)
    if expected is None:
        errors.append(f"{label}.kind: E_RANGE")
        return None, None, None, (), None, None
    if not _map(node, expected, errors, label):
        return None, None, None, (), None, None
    handle = _bytes(node.value[1], errors, f"{label}.handle", exact=32, nonzero=True)
    bucket = _uint(node.value[2], errors, f"{label}.bucket", minimum=1)
    conversation = _bytes(node.value[3], errors, f"{label}.conversation", exact=32, nonzero=True)
    event = _bytes(node.value[4], errors, f"{label}.event", exact=32, nonzero=True)
    if kind == 1:
        dm_bytes = _bytes(node.value[5], errors, f"{label}.dm", minimum=1, maximum=MAX_DM)
        dm_event = dm_conversation = author = None
        if dm_bytes is not None:
            dm_event, dm_conversation, author = _dm_fields(
                dm_bytes, errors, f"{label}.dm"
            )
        if event is not None and dm_event is not None and event != dm_event:
            errors.append(f"{label}.dm: E_DM_REJECTED")
        if (
            conversation is not None
            and dm_conversation is not None
            and conversation != dm_conversation
        ):
            errors.append(f"{label}.dm: E_DM_REJECTED")
        capability = _optional_capability(
            node.value[6], errors, f"{label}.capability"
        )
        event_ids = () if event is None else (event,)
    else:
        author = _bytes(
            node.value[5], errors, f"{label}.author_identity", exact=32, nonzero=True
        )
        delete_event = _bytes(
            node.value[6], errors, f"{label}.delete_event", exact=32, nonzero=True
        )
        _bytes(
            node.value[7],
            errors,
            f"{label}.capability_commitment",
            exact=32,
            nonzero=True,
        )
        capability = _optional_capability(
            node.value[8], errors, f"{label}.capability"
        )
        event_ids = tuple(value for value in (event, delete_event) if value is not None)
    return handle, conversation, bucket, event_ids, author, capability


def _validate_payload(node: Node, errors: list[str], offer: bytes | Node | None = None) -> None:
    if not _map(node, SCHEMA_KEYS[22], errors, "schema22"):
        return
    _uint(node.value[0], errors, "schema22.schema", minimum=22, maximum=22)
    _uint(node.value[1], errors, "schema22.profile", minimum=PROFILE, maximum=PROFILE)
    payload_claim = _bytes(
        node.value[2], errors, "schema22.claim", exact=32, nonzero=True
    )
    selection_bytes = _bytes(node.value[3], errors, "schema22.selection", minimum=1, maximum=MAX_SELECTION)
    selected: tuple[set[bytes], int | None, int | None] | None = None
    if selection_bytes is not None:
        try:
            selection = decode_canonical(selection_bytes, max_bytes=MAX_SELECTION, max_depth=2)
            local: list[str] = []
            selected = _selection_fields(selection, local, "schema22.selection")
            if local:
                errors.append("schema22.selection: E_SELECTION_MISMATCH")
            elif payload_claim is not None and selection.value[2].value != payload_claim:
                errors.append("schema22.selection: E_CLAIM_MISMATCH")
        except DecodeError:
            errors.append("schema22.selection: E_SELECTION_MISMATCH")
    history = _bytes(node.value[4], errors, "schema22.successor_history", minimum=1, maximum=131072)
    if history is not None:
        _identity(history, 18, errors, "schema22.successor_history", 131072)
    _bytes(node.value[5], errors, "schema22.source_device", exact=32, nonzero=True)
    contacts = node.value[6]
    roots: list[bytes] = []
    if contacts.kind != "array" or len(contacts.value) > MAX_CONTACT_HISTORIES:
        errors.append("schema22.contacts: E_CONTACT_HISTORY_LIMIT")
    else:
        for index, item in enumerate(contacts.value):
            raw = _bytes(item, errors, f"schema22.contact[{index}]", minimum=1, maximum=131072)
            if raw is None:
                continue
            root = _root_from_history(raw, errors, f"schema22.contact[{index}]")
            if root is not None:
                if roots and root <= roots[-1]:
                    errors.append("schema22.contacts: E_NONCANONICAL")
                roots.append(root)
    recovering_root = _root_from_history(history, errors, "schema22.successor_history") if history is not None else None
    if recovering_root is not None and recovering_root in roots:
        errors.append("schema22.contacts: E_HISTORY_MISMATCH")
    items = node.value[7]
    handles: set[bytes] = set()
    events: set[bytes] = set()
    if items.kind != "array" or not 1 <= len(items.value) <= MAX_PAYLOAD_ITEMS:
        errors.append("schema22.items: E_PAYLOAD_ITEM_LIMIT")
    else:
        for index, item in enumerate(items.value):
            handle, conversation, bucket, event_ids, author, capability = _item(
                item, errors, f"schema22.item[{index}]"
            )
            if handle is not None and handle in handles:
                errors.append("schema22.items: E_DUPLICATE_VALUE")
            if handle is not None:
                handles.add(handle)
            for event in event_ids:
                if event in events:
                    errors.append("schema22.items: E_DUPLICATE_VALUE")
                events.add(event)
            if author is not None and recovering_root is not None:
                authored_here = author == recovering_root
                if not authored_here and author not in roots:
                    errors.append("schema22.item: E_HISTORY_MISMATCH")
                if capability is not None and capability != authored_here:
                    errors.append("schema22.item: E_CAPABILITY_MISMATCH")
            if selected is not None and conversation is not None and bucket is not None:
                choices, first, last = selected
                if conversation not in choices or first is None or last is None or not first <= bucket <= last:
                    errors.append("schema22.item: E_SELECTION_MISMATCH")
    _bytes(node.value[8], errors, "schema22.signature", exact=64)
    _ = offer  # payload offer claim cannot be recomputed without SHA-256.


def validate_bytes(data: bytes, expected_schema: int | None = None, *, offer: bytes | Node | None = None,
                   max_items: int = MAX_ITEMS, max_bytes: int = MAX_BUFFER, max_depth: int = MAX_DEPTH) -> list[str]:
    """Return redacted structural errors for one complete recovery object."""
    errors: list[str] = []
    if max_items <= 0 or max_bytes <= 0 or max_depth <= 0:
        return ["E_LIMITS_INVALID"]
    try:
        root = decode_canonical(data, max_items=max_items, max_bytes=max_bytes, max_depth=max_depth)
    except DecodeError as error:
        return [error.code]
    if root.kind != "map" or 0 not in root.value:
        return ["E_INVALID_MAP"]
    schema = root.value[0]
    schema_id = schema.value if schema.kind == "uint" else None
    if expected_schema is not None and schema_id != expected_schema:
        return ["E_SCHEMA_MISMATCH"]
    if schema_id not in SCHEMAS:
        return ["E_SCHEMA_UNSUPPORTED"]
    maximum = SCHEMAS[schema_id][1]
    if len(data) > maximum:
        return ["E_OBJECT_LIMIT"]
    if schema_id == 19:
        _validate_offer(root, errors)
    elif schema_id == 20:
        _validate_selection(root, errors)
    elif schema_id == 21:
        _validate_chunk(root, errors, offer)
    else:
        _validate_payload(root, errors, offer)
    return errors


def _load_json(path: Path, errors: list[str]) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        errors.append(f"{path}: E_INVALID_JSON")
        return None
    if not isinstance(value, dict):
        errors.append(f"{path}: E_INVALID_JSON")
        return None
    return value


def _cddl_definitions(text: str) -> dict[str, list[str]]:
    definitions: dict[str, list[str]] = {}
    current: str | None = None
    lines: list[str] = []
    def finish() -> None:
        nonlocal current, lines
        if current is not None:
            definitions.setdefault(current, []).append(" ".join(" ".join(lines).split()))
        current, lines = None, []
    for raw in text.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"^([A-Za-z][A-Za-z0-9_-]*)\s*=", line)
        if match:
            finish()
            current = match.group(1)
        if current is not None:
            lines.append(line)
    finish()
    return definitions


def _validate_artifacts(root: Path, errors: list[str]) -> bool:
    schema_root = root / "docs/schemas/secure-v1"
    registry_path = schema_root / "registry.v1.json"
    registry = _load_json(registry_path, errors) if registry_path.exists() else None
    if registry is not None:
        if registry.get("package_version") != "1.8.0-foundation":
            errors.append(f"{registry_path}: E_PACKAGE_VERSION")
        profiles = {item.get("id"): item for item in registry.get("wire_profiles", []) if isinstance(item, dict)}
        profile = profiles.get(PROFILE)
        if not isinstance(profile, dict) or profile.get("name") != EXPECTED_PROFILE_NAME or profile.get("status") != "foundation":
            errors.append(f"{registry_path}: E_PROFILE_REGISTRY")
        entries = {item.get("id"): item for item in registry.get("schemas", []) if isinstance(item, dict)}
        for number, (name, maximum, depth, items) in SCHEMAS.items():
            entry = entries.get(number)
            expected = {"name": name, "cddl_rule": name, "max_bytes": maximum, "max_depth": depth,
                        "max_decoded_items": items, "lifecycle": "foundation",
                        "implementation": "wobbegong-secure-recovery-wire"}
            if not isinstance(entry, dict) or any(entry.get(key) != value for key, value in expected.items()):
                errors.append(f"{registry_path}: E_SCHEMA_REGISTRY_{number}")
        for flag in ("production_enabled", "independent_codec_verified", "independent_security_review_complete"):
            if registry.get(flag) is not False:
                errors.append(f"{registry_path}: E_CLOSURE_{flag}")
    cddl_path = schema_root / "secure-text-v1.cddl"
    if cddl_path.exists():
        definitions = _cddl_definitions(cddl_path.read_text(encoding="utf-8"))
        for name, definition in EXPECTED_CDDL.items():
            actual = definitions.get(name, [])
            if len(actual) != 1 or actual[0] != definition:
                errors.append(f"{cddl_path}: E_CDDL_{name}")
        # The full multiline rules are compared after comment/whitespace closure.
        exact_rules = {
            "recovery-offer-v1": "recovery-offer-v1 = { 0: schema-recovery-offer, 1: profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: canonical-device-role-credential-v1, 3: nonzero-b32, 4: nonzero-b32, 5: nonzero-b32, 6: expiry-bucket, 7: b64 }",
            "recovery-selection-v1": "recovery-selection-v1 = { 0: schema-recovery-selection, 1: profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: nonzero-b32, 3: [1*32 nonzero-b32], 4: nonzero-u64, 5: nonzero-u64 }",
            "recovery-transfer-chunk-v1": "recovery-transfer-chunk-v1 = { 0: schema-recovery-transfer-chunk, 1: profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: nonzero-b32, 3: 0..15, 4: 1..16, 5: 1..1000000, 6: nonzero-b32, 7: nonzero-b32, 8: nonzero-b32, 9: nonzero-b32, 10: expiry-bucket, 11: nonzero-b32, 12: bstr .size (17..65176) }",
            "recovery-payload-v1": "recovery-payload-v1 = { 0: schema-recovery-payload, 1: profile-recovery-hpke-base-x25519-hkdf-sha256-aes128gcm, 2: nonzero-b32, 3: bstr .size (1..1152), 4: canonical-identity-history-v1, 5: nonzero-b32, 6: [*32 canonical-identity-history-v1], 7: [1*96 recovery-payload-item-v1], 8: b64 }",
        }
        for name, expected in exact_rules.items():
            if definitions.get(name) != [expected]:
                errors.append(f"{cddl_path}: E_CDDL_{name}")
    vectors_root = schema_root / "vectors"
    known: dict[str, bytes] = {}
    found_recovery = False
    for filename in ("carrier-envelope-v1.txt", "positive-v1.txt", "negative-v1.txt"):
        path = vectors_root / filename
        if not path.exists():
            continue
        records: list[dict[str, str]] = []
        current: dict[str, str] | None = None
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                if current:
                    records.append(current)
                    current = None
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key == "vector":
                if current:
                    records.append(current)
                current = {key: value}
            elif current is not None:
                current[key] = value
        if current:
            records.append(current)
        for record in records:
            schema_id = SCHEMA_BY_NAME.get(record.get("schema", ""))
            segments = record.get("segments")
            if segments is None:
                continue
            try:
                data = _expand_vector_segments(segments, known)
            except ValueError:
                errors.append(f"{path}: E_VECTOR_ENCODING")
                continue
            vector_id = record.get("vector", "unknown")
            known[vector_id] = data
            if vector_id == "RECOVERY-OFFER-POSITIVE-001":
                metadata: dict[str, bytes] = {}
                for field in (
                    "target_store_writer_epoch",
                    "target_store_commitment_preimage",
                    "target_store_commitment_sha256",
                ):
                    expression = record.get(field)
                    if expression is None:
                        errors.append(f"{path}:{vector_id}: E_COMMITMENT_FIXTURE")
                        continue
                    try:
                        metadata[field] = _expand_vector_segments(expression, known)
                    except ValueError:
                        errors.append(f"{path}:{vector_id}: E_COMMITMENT_FIXTURE")
                if len(metadata) == 3:
                    try:
                        offer_node = decode_canonical(data, max_bytes=MAX_OFFER)
                        recipient = offer_node.value[3].value
                        challenge = offer_node.value[4].value
                        commitment = offer_node.value[5].value
                    except (DecodeError, AttributeError, KeyError):
                        errors.append(f"{path}:{vector_id}: E_COMMITMENT_FIXTURE")
                    else:
                        writer_epoch = metadata["target_store_writer_epoch"]
                        preimage = metadata["target_store_commitment_preimage"]
                        digest = metadata["target_store_commitment_sha256"]
                        expected_preimage = (
                            b"wobbegong.secure-v1.recovery-target-store\0"
                            + writer_epoch
                            + recipient
                            + challenge
                        )
                        if (
                            len(writer_epoch) != 16
                            or len(preimage) != 122
                            or len(digest) != 32
                            or preimage != expected_preimage
                            or hashlib.sha256(preimage).digest() != digest
                            or commitment != digest
                        ):
                            errors.append(
                                f"{path}:{vector_id}: E_COMMITMENT_FIXTURE"
                            )
            if schema_id is None:
                continue
            found_recovery = True
            expectation = record.get("expect", "")
            actual = validate_bytes(data, schema_id)
            if filename != "negative-v1.txt" and expectation == "accept" and actual:
                errors.append(f"{path}:{vector_id}: E_VECTOR_REJECTED")
            if filename == "negative-v1.txt" and expectation.startswith("reject:"):
                expected_code = expectation.split(":", 1)[1]
                if not any(
                    error == expected_code
                    or error.startswith(expected_code + ":")
                    or error.endswith(": " + expected_code)
                    for error in actual
                ):
                    errors.append(f"{path}:{vector_id}: E_VECTOR_EXPECTATION")
    return found_recovery


def _expand_vector_segments(expression: str, known: dict[str, bytes]) -> bytes:
    """Expand the bounded vector notation used by secure-v1 fixtures."""
    output = bytearray()
    pieces = re.split(r",(?=[A-Z]+\()", expression)
    for piece in pieces:
        piece = piece.strip()
        match = re.fullmatch(r"HEX\(([0-9a-f]*)\)", piece)
        if match:
            value = bytes.fromhex(match.group(1))
        else:
            match = re.fullmatch(r"REPEAT\(([0-9a-f]{2}),(0|[1-9][0-9]*)\)", piece)
            if match:
                count = int(match.group(2))
                if count > MAX_BUFFER:
                    raise ValueError("repeat limit")
                value = bytes.fromhex(match.group(1)) * count
            else:
                match = re.fullmatch(r"REF\(([A-Za-z0-9_.-]+)\)", piece)
                if not match or match.group(1) not in known:
                    raise ValueError("reference")
                value = known[match.group(1)]
        if len(output) + len(value) > MAX_BUFFER:
            raise ValueError("vector limit")
        output.extend(value)
    return bytes(output)


def validate(root: Path) -> list[str]:
    """Validate recovery registry/profile/CDDL closure and available vectors."""
    errors: list[str] = []
    resolved = Path(root)
    found_recovery = _validate_artifacts(resolved, errors)
    positive = resolved / "docs/schemas/secure-v1/vectors/positive-v1.txt"
    if positive.exists() and not found_recovery:
        errors.append(f"{positive}: E_RECOVERY_VECTORS_MISSING")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    errors = validate(args.root.resolve())
    if errors:
        for error in errors:
            print(f"secure-recovery-wire error: {error}", file=sys.stderr)
        return 1
    print(
        "Secure recovery wire structural oracle passed "
        "(signature and HPKE verification are Rust-only)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
