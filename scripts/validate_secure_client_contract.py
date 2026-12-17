#!/usr/bin/env python3
"""Validate the candidate secure-client command catalogue.

This is an offline structural governance check.  It does not expose a runtime
command surface or confer authorization on a catalogue.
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


MAX_BYTES = 32_768
MAX_DEPTH = 8
MAX_STRING_CHARS = 64
MAX_INTEGER = 4_194_304
ERROR = "secure-client-contract-invalid"

TOP_KEYS = (
    "schema",
    "status",
    "runtime_exposed",
    "wire_protocol",
    "encrypted_ipc",
    "trusted_profile_registry",
    "fresh_user_authentication",
    "limits",
    "commands",
)
TOP_VALUES = {
    "schema": "wobbegong-secure-client-command-catalogue-v1",
    "status": "candidate",
    "runtime_exposed": False,
    "wire_protocol": "command-codec-evidence-v1",
    "encrypted_ipc": "unimplemented",
    "trusted_profile_registry": "unimplemented",
    "fresh_user_authentication": "unimplemented",
}
LIMITS = {
    "max_attachments": 4,
    "max_profiles": 4,
    "max_pending_per_attachment": 8,
    "max_request_records_per_attachment": 64,
    "max_subscriptions_per_attachment": 2,
    "max_views_per_attachment": 8,
    "max_intents_per_attachment": 4,
    "max_record_bytes": 65_536,
    "max_retained_bytes_per_attachment": 1_048_576,
    "max_retained_bytes_global": 4_194_304,
    "max_page_items": 64,
    "max_text_bytes": 8_192,
    "max_query_bytes": 256,
    "max_action_bytes": 2_048,
    "max_operation_ms": 30_000,
    "max_handshake_ms": 5_000,
    "max_partial_record_ms": 5_000,
    "max_response_ms": 5_000,
    "max_confirmation_ms": 60_000,
    "max_authentication_prompt_ms": 120_000,
    "max_authentication_completion_ms": 30_000,
}
COMMAND_KEYS = (
    "name",
    "state",
    "input",
    "view",
    "confirmation",
    "effect",
    "native_support",
    "available",
)
COMMANDS = (
    ("ListProfiles", "attached", "empty", "profile-list", "none", "read", "missing", False),
    ("SelectProfile", "attached", "profile-ref", "lifecycle", "none", "attachment", "missing", False),
    ("CreateIdentity", "selected", "empty", "initialization", "fresh-authentication", "persistent", "native-lifecycle", False),
    ("ResumeInitialization", "selected", "empty", "initialization", "fresh-authentication", "persistent", "native-lifecycle", False),
    ("Unlock", "selected", "empty", "lifecycle", "fresh-authentication", "custody", "native-lifecycle", False),
    ("Lock", "attached", "empty", "lock-status", "none", "revocation", "native-lifecycle", False),
    ("ObserveLifecycle", "attached", "empty", "lifecycle-subscription", "none", "attachment", "native-lifecycle", False),
    ("Detach", "attached", "empty", "detached", "none", "revocation", "missing", False),
    ("VerifyContact", "unlocked", "contact-candidate", "contact-comparison", "none", "prepare", "native-contact", False),
    ("ConfirmContact", "unlocked", "intent-ref", "contact", "verified-comparison", "persistent", "native-contact", False),
    ("SelectConversation", "unlocked", "contact-ref", "conversation", "none", "attachment", "missing", False),
    ("ReadPage", "unlocked", "page-selection", "message-page", "none", "read", "missing", False),
    ("Search", "unlocked", "search-selection", "search-page", "none", "read", "missing", False),
    ("PrepareDraft", "unlocked", "draft-content", "draft-preview", "none", "prepare", "native-dm", False),
    ("SendDm", "unlocked", "draft-ref", "operation", "explicit-send", "persistent", "native-dm", False),
    ("ObserveDelivery", "unlocked", "operation-ref", "delivery-subscription", "none", "read", "partial-delivery", False),
    ("CancelPending", "attached", "request-ref", "cancellation", "none", "cancellation", "partial-delivery", False),
    ("Retry", "unlocked", "operation-ref", "operation", "explicit-retry", "reconcile", "partial-delivery", False),
    ("PrepareRecovery", "unlocked", "recovery-selection", "recovery-preview", "none", "prepare", "native-recovery", False),
    ("ConfirmRecovery", "unlocked", "intent-ref", "recovery-outcome", "fresh-authentication-and-confirmation", "persistent", "native-recovery", False),
    ("PrepareRevocation", "unlocked", "device-ref", "revocation-preview", "none", "prepare", "endpoint-only", False),
    ("RevokeDevice", "unlocked", "intent-ref", "revocation-outcome", "fresh-authentication-and-confirmation", "persistent", "endpoint-only", False),
    ("PrepareDeletion", "unlocked", "owned-event-ref", "deletion-preview", "none", "prepare", "endpoint-only", False),
    ("DeleteOwned", "unlocked", "intent-ref", "deletion-outcome", "target-confirmation", "persistent", "endpoint-only", False),
    ("ExportDiagnostics", "unlocked", "empty", "redacted-diagnostics", "explicit-export", "read", "missing", False),
    ("OpenExternalAction", "attached", "external-action-candidate", "inert-navigation", "none", "attachment", "missing", False),
    ("ListConversations", "unlocked", "conversation-list-query", "conversation-list", "none", "read", "native-catalogue", False),
    ("BeginHistoryImport", "unlocked", "history-length", "history-import", "none", "attachment", "core-history-ingress", False),
    ("AppendHistoryImport", "unlocked", "history-chunk", "history-import", "none", "attachment", "core-history-ingress", False),
    ("FinishHistoryImport", "unlocked", "history-ref", "history-import", "none", "attachment", "core-history-ingress", False),
    ("ListContactOperations", "unlocked", "contact-operation-list-query", "contact-operation-list", "none", "read", "native-contact", False),
    ("PrepareContactAbandonment", "unlocked", "contact-operation-ref", "contact-abandonment-preview", "none", "prepare", "native-contact", False),
    ("AbandonContactOperation", "unlocked", "intent-ref", "contact-abandonment-outcome", "fresh-authentication-and-confirmation", "persistent", "native-contact", False),
    ("RegisterRecoveryCandidate", "unlocked", "opaque-recovery-offer", "recovery-candidate", "none", "prepare", "native-recovery", False),
    ("IssueContactInvitation", "unlocked", "contact-invitation-direction", "contact-invitation", "none", "prepare", "native-contact", False),
    ("ReadContactInvitation", "unlocked", "contact-invitation-ref-and-offset", "contact-invitation", "none", "read", "native-contact", False),
    ("ReleaseContactInvitation", "unlocked", "contact-invitation-ref", "contact-invitation", "none", "attachment", "native-contact", False),
)


class ContractError(ValueError):
    """Closed, redacted contract-validation failure."""

    def __init__(self) -> None:
        super().__init__(ERROR)


def _invalid() -> NoReturn:
    raise ContractError() from None


def _prescan(data: bytes) -> None:
    if len(data) > MAX_BYTES or data.startswith(b"\xef\xbb\xbf"):
        _invalid()
    depth = 0
    in_string = False
    escaped = False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte >= 0x80:
            _invalid()
        if byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            if depth > MAX_DEPTH:
                _invalid()
        elif byte in (0x5D, 0x7D):
            depth -= 1
            if depth < 0:
                _invalid()


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _invalid()
        result[key] = value
    return result


def _integer(lexeme: str) -> int:
    if (len(lexeme) > len(str(MAX_INTEGER))
            or re.fullmatch(r"(?:0|[1-9][0-9]*)", lexeme) is None):
        _invalid()
    value = int(lexeme)
    if value > MAX_INTEGER:
        _invalid()
    return value


def _forbidden_number(_lexeme: str) -> NoReturn:
    _invalid()


def _check_strings(value: object) -> None:
    if isinstance(value, str):
        if len(value) > MAX_STRING_CHARS or any(ord(char) > 0x7F for char in value):
            _invalid()
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_strings(key)
            _check_strings(item)


def validate_bytes(data: bytes) -> None:
    """Validate exactly the fixed candidate catalogue shape."""

    if not isinstance(data, bytes):
        _invalid()
    _prescan(data)
    try:
        text = data.decode("utf-8", "strict")
        value = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_int=_integer,
            parse_float=_forbidden_number,
            parse_constant=_forbidden_number,
        )
    except ContractError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError, TypeError):
        _invalid()

    _check_strings(value)
    if not isinstance(value, dict) or set(value) != set(TOP_KEYS):
        _invalid()
    for key, expected in TOP_VALUES.items():
        actual = value[key]
        if type(actual) is not type(expected) or actual != expected:
            _invalid()

    limits = value["limits"]
    if not isinstance(limits, dict) or set(limits) != set(LIMITS):
        _invalid()
    for key, expected in LIMITS.items():
        actual = limits[key]
        if type(actual) is not int or actual != expected:
            _invalid()

    commands = value["commands"]
    if not isinstance(commands, list) or len(commands) != len(COMMANDS):
        _invalid()
    for command, expected in zip(commands, COMMANDS, strict=True):
        if not isinstance(command, dict) or set(command) != set(COMMAND_KEYS):
            _invalid()
        for index, key in enumerate(COMMAND_KEYS):
            actual = command[key]
            wanted = expected[index]
            if type(actual) is not type(wanted) or actual != wanted:
                _invalid()


def validate_file(path: Path) -> None:
    """Read and validate one local regular file through a bounded descriptor."""

    fd: int | None = None
    try:
        candidate = Path(path)
        before = candidate.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            _invalid()
        # Local POSIX source check, not a cross-platform artifact admission API.
        # Never silently lose the no-follow/nonblocking behavior on another OS.
        if not all(hasattr(os, name) for name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK")):
            _invalid()
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(candidate, flags)
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_size > MAX_BYTES
            or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
        ):
            _invalid()
        chunks: list[bytes] = []
        total = 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, min(8192, MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_BYTES:
            _invalid()
        after = os.fstat(fd)
        if (
            (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns,
             opened.st_ctime_ns, opened.st_mode)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns, after.st_mode)
            or total != after.st_size
        ):
            _invalid()
        validate_bytes(b"".join(chunks))
    except ContractError:
        raise
    except (OSError, TypeError, ValueError):
        _invalid()
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                _invalid()


class _Parser(argparse.ArgumentParser):
    def error(self, _message: str) -> NoReturn:
        _invalid()


def _default_path() -> Path:
    return Path(__file__).resolve().parent.parent / "docs" / "secure-client-command-catalogue.v1.json"


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="validate_secure_client_contract.py",
        description="Validate the candidate secure-client command catalogue.",
        allow_abbrev=False,
    )
    parser.add_argument("path", nargs="?", type=Path, default=_default_path())
    try:
        arguments = parser.parse_args(argv)
        validate_file(arguments.path)
    except ContractError:
        print("secure-client-contract: invalid", file=sys.stderr)
        return 1
    print("secure-client-contract: candidate valid; runtime unavailable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
