#!/usr/bin/env python3
"""Validate the experimental secure-client command syntax and public vectors.

This is an offline structural oracle.  Successful parsing is not admission,
authentication, authorization, a transport permit, or runtime availability.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import NoReturn


DOMAIN = b"org.wobbegong.secure-client.command"
MAX_RECORD_BYTES = 65_536
MAX_TEXT_BYTES = 8_192
MAX_QUERY_BYTES = 256
MAX_ACTION_BYTES = 2_048
MAX_INVITE_BYTES = 512
MAX_HISTORY_BYTES = 147_456
MAX_HISTORY_CHUNK_BYTES = 32_768
MAX_RECOVERY_REFERENCES = 32
MAX_VECTOR_BYTES = 2 * 1_024 * 1_024
MAX_VECTOR_LINE_BYTES = 131_150
MAX_VECTOR_ROWS = 256
MAX_VECTOR_LINES = 512
ERROR = "secure-client-wire-invalid"

COMMAND_NAMES = (
    "ListProfiles",
    "SelectProfile",
    "CreateIdentity",
    "ResumeInitialization",
    "Unlock",
    "Lock",
    "ObserveLifecycle",
    "Detach",
    "VerifyContact",
    "ConfirmContact",
    "SelectConversation",
    "ReadPage",
    "Search",
    "PrepareDraft",
    "SendDm",
    "ObserveDelivery",
    "CancelPending",
    "Retry",
    "PrepareRecovery",
    "ConfirmRecovery",
    "PrepareRevocation",
    "RevokeDevice",
    "PrepareDeletion",
    "DeleteOwned",
    "ExportDiagnostics",
    "OpenExternalAction",
    "ListConversations",
    "BeginHistoryImport",
    "AppendHistoryImport",
    "FinishHistoryImport",
    "ListContactOperations",
    "PrepareContactAbandonment",
    "AbandonContactOperation",
    "RegisterRecoveryCandidate",
    "IssueContactInvitation",
    "ReadContactInvitation",
    "ReleaseContactInvitation",
)

EXPECTED_REGISTRY = {
    "schema": "wobbegong-secure-client-wire-registry-v1",
    "status": "command-codec-evidence-only",
    "domain": DOMAIN.decode("ascii"),
    "version": 1,
    "canonical_profile": "wobbegong-deterministic-cbor/v1",
    "max_record_bytes": 65_536,
    "max_depth": 3,
    "max_decoded_items": 51,
    "max_recovery_conversations": 32,
    "reference_bytes": 17,
    "attachment_bytes": 16,
    "commands": [
        {"id": number, "name": name}
        for number, name in enumerate(COMMAND_NAMES, 1)
    ],
    "runtime_enabled": False,
    "encrypted_ipc_implemented": False,
    "response_codec_implemented": False,
    "independent_security_review_complete": False,
}

EXPECTED_CDDL = """; Experimental command syntax only. No admission, authentication or dispatcher.
; Integers/lengths are shortest, maps ordered exactly, no unknown/trailing data.
; Reference kind is the first byte, followed by a nonzero 16-byte opaque value.
; CDDL size alone does not enforce the kind tag/nonzero/order rules: see README.
secure-client-command-v1 = {
  0: 'org.wobbegong.secure-client.command',
  1: 1,
  2: bstr .size 16, ; nonzero attachment incarnation, untrusted until admission
  3: 1..18446744073709551615, ; attachment-local request number
  (
  (4 => 1, 5: {}) // ; ListProfiles
  (4 => 2, 5: {0: profile-ref}) // ; SelectProfile
  (4 => 3, 5: {}) // ; CreateIdentity
  (4 => 4, 5: {}) // ; ResumeInitialization
  (4 => 5, 5: {}) // ; Unlock
  (4 => 6, 5: {}) // ; Lock
  (4 => 7, 5: {}) // ; ObserveLifecycle
  (4 => 8, 5: {}) // ; Detach
  (4 => 9, 5: {0: bstr .size (1..512), 1: history-ref}) // ; VerifyContact
  (4 => 10, 5: {0: intent-ref}) // ; ConfirmContact
  (4 => 11, 5: {0: contact-ref}) // ; SelectConversation
  (4 => 12, 5: {0: conversation-ref, 1: 1..64, ? 2: cursor-ref}) // ; ReadPage
  (4 => 13, 5: {0: conversation-ref, 1: tstr .size (1..256), 2: 1..64, ? 3: cursor-ref}) // ; Search
  (4 => 14, 5: {0: conversation-ref, 1: tstr .size (1..8192)}) // ; PrepareDraft
  (4 => 15, 5: {0: draft-ref}) // ; SendDm
  (4 => 16, 5: {0: operation-ref}) // ; ObserveDelivery
  (4 => 17, 5: {0: request-ref}) // ; CancelPending
  (4 => 18, 5: {0: operation-ref}) // ; Retry
  (4 => 19, 5: {0: recovery-ref, 1: [1*32 conversation-ref], 2: range-ref}) // ; PrepareRecovery
  (4 => 20, 5: {0: intent-ref}) // ; ConfirmRecovery
  (4 => 21, 5: {0: device-ref}) // ; PrepareRevocation
  (4 => 22, 5: {0: intent-ref}) // ; RevokeDevice
  (4 => 23, 5: {0: owned-event-ref}) // ; PrepareDeletion
  (4 => 24, 5: {0: intent-ref}) // ; DeleteOwned
  (4 => 25, 5: {}) // ; ExportDiagnostics
  (4 => 26, 5: {0: tstr .size (1..2048)}) // ; OpenExternalAction
  (4 => 27, 5: {0: 1..32, ? 1: cursor-ref}) // ; ListConversations
  (4 => 28, 5: {0: 1..147456}) // ; BeginHistoryImport
  (4 => 29, 5: {0: history-ref, 1: 0..147455, 2: bstr .size (1..32768)}) // ; AppendHistoryImport
  (4 => 30, 5: {0: history-ref}) // ; FinishHistoryImport
  (4 => 31, 5: {? 0: cursor-ref}) // ; ListContactOperations
  (4 => 32, 5: {0: contact-operation-ref}) // ; PrepareContactAbandonment
  (4 => 33, 5: {0: intent-ref}) ; AbandonContactOperation
  (4 => 34, 5: {0: bstr .size (1..512)}) ; RegisterRecoveryCandidate
  (4 => 35, 5: {0: 1..2}) ; IssueContactInvitation (1 Offer, 2 Response)
  (4 => 36, 5: {0: contact-invitation-ref, 1: 0..147987}) ; ReadContactInvitation
  (4 => 37, 5: {0: contact-invitation-ref}) ; ReleaseContactInvitation
  )
}

profile-ref = bstr .size 17 ; kind 1
contact-ref = bstr .size 17 ; kind 2
conversation-ref = bstr .size 17 ; kind 3
cursor-ref = bstr .size 17 ; kind 4
draft-ref = bstr .size 17 ; kind 5
operation-ref = bstr .size 17 ; kind 6
request-ref = bstr .size 17 ; kind 7
intent-ref = bstr .size 17 ; kind 8
history-ref = bstr .size 17 ; kind 9
recovery-ref = bstr .size 17 ; kind 10
range-ref = bstr .size 17 ; kind 11
device-ref = bstr .size 17 ; kind 12
owned-event-ref = bstr .size 17 ; kind 13
contact-operation-ref = bstr .size 17 ; kind 14
contact-invitation-ref = bstr .size 17 ; kind 15
"""


class WireError(ValueError):
    """Closed structural rejection with no caller-controlled detail."""

    def __init__(self) -> None:
        super().__init__(ERROR)


def _invalid() -> NoReturn:
    raise WireError() from None


class _Reader:
    """Forward-only fixed-grammar reader; it never constructs a CBOR tree."""

    def __init__(self, data: bytes) -> None:
        self.data = memoryview(data).cast("B")
        self.position = 0

    def take(self, length: int) -> memoryview:
        if length < 0 or length > len(self.data) - self.position:
            _invalid()
        value = self.data[self.position : self.position + length]
        self.position += length
        return value

    def head(self, expected_major: int) -> int:
        initial = self.take(1)[0]
        if initial >> 5 != expected_major:
            _invalid()
        additional = initial & 0x1F
        if additional < 24:
            return additional
        widths = {
            24: (1, 24),
            25: (2, 256),
            26: (4, 65_536),
            27: (8, 4_294_967_296),
        }
        selected = widths.get(additional)
        if selected is None:
            _invalid()
        width, minimum = selected
        value = int.from_bytes(self.take(width), "big")
        if value < minimum:
            _invalid()
        return value

    def key(self, expected: int) -> None:
        if self.head(0) != expected:
            _invalid()

    def uint(self, minimum: int = 0, maximum: int = (1 << 64) - 1) -> int:
        value = self.head(0)
        if value < minimum or value > maximum:
            _invalid()
        return value

    def bstr(self, minimum: int, maximum: int) -> memoryview:
        length = self.head(2)
        if length < minimum or length > maximum:
            _invalid()
        return self.take(length)

    def text(self, maximum: int) -> str:
        length = self.head(3)
        if length == 0 or length > maximum:
            _invalid()
        raw = self.take(length)
        try:
            return bytes(raw).decode("utf-8", "strict")
        except UnicodeDecodeError:
            _invalid()

    def map(self, entries: int) -> None:
        if self.head(5) != entries:
            _invalid()

    def finish(self) -> None:
        if self.position != len(self.data):
            _invalid()


def _reference(reader: _Reader, kind: int) -> bytes:
    value = reader.bstr(17, 17)
    if value[0] != kind or not any(value[1:]):
        _invalid()
    return bytes(value[1:])


def _empty(reader: _Reader) -> None:
    reader.map(0)


def _one_reference(reader: _Reader, kind: int) -> None:
    reader.map(1)
    reader.key(0)
    _reference(reader, kind)


def _page(reader: _Reader, *, search: bool) -> None:
    entries = reader.head(5)
    expected = (3, 4) if search else (2, 3)
    if entries not in expected:
        _invalid()
    reader.key(0)
    _reference(reader, 3)
    reader.key(1)
    if search:
        reader.text(MAX_QUERY_BYTES)
        reader.key(2)
        reader.uint(1, 64)
        if entries == 4:
            reader.key(3)
            _reference(reader, 4)
    else:
        reader.uint(1, 64)
        if entries == 3:
            reader.key(2)
            _reference(reader, 4)


def _recovery(reader: _Reader) -> None:
    reader.map(3)
    reader.key(0)
    _reference(reader, 10)
    reader.key(1)
    count = reader.head(4)
    if count == 0 or count > MAX_RECOVERY_REFERENCES:
        _invalid()
    previous: bytes | None = None
    for _ in range(count):
        opaque = _reference(reader, 3)
        if previous is not None and opaque <= previous:
            _invalid()
        previous = opaque
    reader.key(2)
    _reference(reader, 11)


def _arguments(reader: _Reader, command: int, text_limit: int) -> None:
    if command in (1, 3, 4, 5, 6, 7, 8, 25):
        _empty(reader)
    elif command == 35:
        reader.map(1)
        reader.key(0)
        reader.uint(1, 2)
    elif command == 2:
        _one_reference(reader, 1)
    elif command == 9:
        reader.map(2)
        reader.key(0)
        reader.bstr(1, MAX_INVITE_BYTES)
        reader.key(1)
        _reference(reader, 9)
    elif command in (10, 20, 22, 24, 33):
        _one_reference(reader, 8)
    elif command == 11:
        _one_reference(reader, 2)
    elif command == 12:
        _page(reader, search=False)
    elif command == 13:
        _page(reader, search=True)
    elif command == 14:
        reader.map(2)
        reader.key(0)
        _reference(reader, 3)
        reader.key(1)
        reader.text(text_limit)
    elif command == 15:
        _one_reference(reader, 5)
    elif command in (16, 18):
        _one_reference(reader, 6)
    elif command == 17:
        _one_reference(reader, 7)
    elif command == 19:
        _recovery(reader)
    elif command == 21:
        _one_reference(reader, 12)
    elif command == 23:
        _one_reference(reader, 13)
    elif command == 26:
        reader.map(1)
        reader.key(0)
        reader.text(MAX_ACTION_BYTES)
    elif command == 27:
        size = reader.head(5)
        if size not in (1, 2):
            _invalid()
        reader.key(0)
        if not 1 <= reader.head(0) <= 32:
            _invalid()
        if size == 2:
            reader.key(1)
            _reference(reader, 4)
    elif command == 28:
        reader.map(1)
        reader.key(0)
        reader.uint(1, MAX_HISTORY_BYTES)
    elif command == 29:
        reader.map(3)
        reader.key(0)
        _reference(reader, 9)
        reader.key(1)
        offset = reader.uint(0, MAX_HISTORY_BYTES - 1)
        reader.key(2)
        chunk = reader.bstr(1, MAX_HISTORY_CHUNK_BYTES)
        if offset + len(chunk) > MAX_HISTORY_BYTES:
            _invalid()
    elif command == 30:
        _one_reference(reader, 9)
    elif command == 31:
        size = reader.head(5)
        if size not in (0, 1):
            _invalid()
        if size == 1:
            reader.key(0)
            _reference(reader, 4)
    elif command == 32:
        _one_reference(reader, 14)
    elif command == 34:
        reader.map(1)
        reader.key(0)
        reader.bstr(1, 512)
    elif command == 36:
        reader.map(2)
        reader.key(0)
        _reference(reader, 15)
        reader.key(1)
        reader.uint(0, 147_987)
    elif command == 37:
        _one_reference(reader, 15)
    else:
        _invalid()


def decode(
    data: bytes,
    max_record_bytes: int = MAX_RECORD_BYTES,
    max_text_bytes: int = MAX_TEXT_BYTES,
) -> int:
    """Return the untrusted command number after exact structural validation."""

    if (
        type(data) is not bytes
        or type(max_record_bytes) is not int
        or not 1 <= max_record_bytes <= MAX_RECORD_BYTES
        or type(max_text_bytes) is not int
        or not 1 <= max_text_bytes <= MAX_TEXT_BYTES
        or len(data) > max_record_bytes
    ):
        _invalid()
    reader = _Reader(data)
    reader.map(6)
    reader.key(0)
    if bytes(reader.bstr(len(DOMAIN), len(DOMAIN))) != DOMAIN:
        _invalid()
    reader.key(1)
    if reader.uint() != 1:
        _invalid()
    reader.key(2)
    attachment = reader.bstr(16, 16)
    if not any(attachment):
        _invalid()
    reader.key(3)
    reader.uint(1)
    reader.key(4)
    command = reader.uint(1, len(COMMAND_NAMES))
    reader.key(5)
    _arguments(reader, command, max_text_bytes)
    reader.finish()
    return command


def _duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _invalid()
        result[key] = value
    return result


def _same_typed(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return list(actual) == list(expected) and all(
            _same_typed(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _same_typed(left, right) for left, right in zip(actual, expected, strict=True)
        )
    return actual == expected


def _read_regular(path: Path, maximum: int) -> bytes:
    descriptor: int | None = None
    try:
        if type(maximum) is not int or not 1 <= maximum <= MAX_VECTOR_BYTES:
            _invalid()
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            _invalid()
        if not all(hasattr(os, name) for name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK")):
            _invalid()
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_size > maximum
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            _invalid()
        chunks: list[bytes] = []
        total = 0
        while total <= maximum:
            part = os.read(descriptor, min(8192, maximum + 1 - total))
            if not part:
                break
            chunks.append(part)
            total += len(part)
        if total > maximum:
            _invalid()
        after = os.fstat(descriptor)
        if (
            (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns, opened.st_mode)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_mode)
            or total != after.st_size
        ):
            _invalid()
        return b"".join(chunks)
    except WireError:
        raise
    except (OSError, TypeError, ValueError):
        _invalid()
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                _invalid()


def _registry(data: bytes) -> None:
    if type(data) is not bytes or len(data) > 65_536:
        _invalid()
    # Bound metadata nesting before the JSON library allocates a tree. This is
    # not the CBOR command parser, which has its own finite nonrecursive grammar.
    depth = 0
    quoted = escaped = False
    for byte in data:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 0x5c:
                escaped = True
            elif byte == 0x22:
                quoted = False
        elif byte == 0x22:
            quoted = True
        elif byte in (0x5b, 0x7b):
            depth += 1
            if depth > 8:
                _invalid()
        elif byte in (0x5d, 0x7d):
            depth -= 1
            if depth < 0:
                _invalid()
    try:
        value = json.loads(
            data.decode("utf-8", "strict"),
            object_pairs_hook=_duplicates,
            parse_constant=lambda _value: _invalid(),
        )
    except WireError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError, ValueError):
        _invalid()
    if not _same_typed(value, EXPECTED_REGISTRY):
        _invalid()


def _vector_lines(data: bytes):
    # No splitlines list or whole-file string: newline/comment floods must not
    # turn the file-byte budget into millions of separately allocated objects.
    offset = count = 0
    while offset < len(data):
        count += 1
        if count > MAX_VECTOR_LINES:
            _invalid()
        end = data.find(b"\n", offset)
        if end < 0:
            end = len(data)
        if end - offset > MAX_VECTOR_LINE_BYTES:
            _invalid()
        try:
            line = data[offset:end].decode("ascii", "strict")
        except UnicodeError:
            _invalid()
        if any(separator in line for separator in ("\r", "\v", "\f")):
            _invalid()
        yield line
        offset = end + 1


def _vectors(data: bytes) -> None:
    if type(data) is not bytes or len(data) > MAX_VECTOR_BYTES:
        _invalid()
    lines = _vector_lines(data)
    if next(lines, None) != "# wobbegong-secure-client-command-vectors-v1":
        _invalid()
    seen_names: set[str] = set()
    positive_commands: set[int] = set()
    negative_count = 0
    oversize_count = 0
    rows = 0
    pattern = re.compile(r"(ok|bad)\|([a-z0-9_-]{1,64})\|([0-9a-f]*)")
    for line in lines:
        if not line or line.startswith("#"):
            continue
        match = pattern.fullmatch(line)
        if match is None:
            _invalid()
        rows += 1
        if rows > MAX_VECTOR_ROWS:
            _invalid()
        disposition, name, encoded = match.groups()
        if (name in seen_names or len(encoded) % 2 != 0
                or len(encoded) > 2 * (MAX_RECORD_BYTES + 1)):
            _invalid()
        seen_names.add(name)
        try:
            record = bytes.fromhex(encoded)
        except ValueError:
            _invalid()
        if len(record) > MAX_RECORD_BYTES + 1:
            _invalid()
        if len(record) > MAX_RECORD_BYTES:
            oversize_count += 1
            if oversize_count > 1:
                _invalid()
        try:
            command = decode(record)
        except WireError:
            if disposition != "bad":
                _invalid()
            negative_count += 1
        else:
            if disposition != "ok":
                _invalid()
            positive_commands.add(command)
    if positive_commands != set(range(1, 38)) or negative_count == 0:
        _invalid()


def validate(root: Path) -> None:
    schema_root = root / "docs" / "schemas" / "secure-client-v1"
    _registry(_read_regular(schema_root / "registry.v1.json", 65_536))
    try:
        cddl = _read_regular(schema_root / "command-v1.cddl", 65_536).decode("utf-8", "strict")
    except UnicodeError:
        _invalid()
    if cddl != EXPECTED_CDDL:
        _invalid()
    _vectors(_read_regular(schema_root / "vectors.v1.txt", MAX_VECTOR_BYTES))


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> NoReturn:
        _invalid()


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="validate_secure_client_wire.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path(__file__).parent.parent)
    try:
        arguments = parser.parse_args(argv)
        validate(arguments.root.resolve())
    except (WireError, OSError, RuntimeError, TypeError, ValueError):
        print("secure-client-wire: invalid", file=sys.stderr)
        return 1
    print("secure-client-wire: valid command evidence; runtime unavailable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
