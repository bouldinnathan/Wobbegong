#!/usr/bin/env python3
"""Validate the candidate secure-client response catalogue.

This is a bounded documentary check. Experimental syntax allocation markers
confer no runtime surface or authority on catalogue contents.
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
MAX_STRING_CHARS = 256
MAX_INTEGER = 4_194_304
ERROR = "secure-client-response-contract-invalid"

LIMITS = {
    "max_attachments": 4, "max_profiles": 4,
    "max_pending_per_attachment": 8,
    "max_request_records_per_attachment": 64,
    "max_subscriptions_per_attachment": 2,
    "max_views_per_attachment": 8, "max_intents_per_attachment": 4,
    "max_resource_references_per_attachment": 256,
    "max_record_bytes": 65_536, "max_text_bytes": 8_192,
    "max_retained_bytes_per_attachment": 1_048_576,
    "max_retained_bytes_global": 4_194_304, "max_page_items": 64,
    "max_recovery_conversations": 32, "max_response_ms": 5_000,
    "max_draft_ms": 60_000, "max_confirmation_ms": 60_000,
    "max_operation_ms": 30_000, "max_control_records_per_attachment": 4,
    "max_control_record_bytes": 1_024,
    "max_control_retained_bytes_per_attachment": 8_192,
    "max_control_work_ms": 5_000,
    "control_invalidation_slots_reserved": 1,
}

CONTROLS = (
    ("ConsumeView", ("view-token",), "one-current-publication", False),
    ("ReleaseView", ("view-token",), "discard-view-only", False),
    ("AcknowledgeTerminal", ("request-ref", "terminal-token"),
     "retire-request-and-unconsumed-views", False),
    ("StopObservation", ("subscription-token",), "end-subscription-only", False),
    ("ReleaseResource", ("typed-resource-ref",), "retire-reference-only", False),
)

RECORDS = (
    ("RequestRejected", ("attachment", "request-number", "command", "refusal"), False),
    ("RequestAccepted", ("attachment", "request-number", "command", "request-ref"), False),
    ("TerminalNotice", ("attachment", "request-number", "command", "request-ref",
                        "terminal-token", "completion", "effect", "optional-refusal",
                        "optional-view-token"), False),
    ("ViewReady", ("attachment", "request-number", "command", "view-token", "view-kind",
                   "projection-generation"), False),
    ("ViewDelivery", ("attachment", "control-number", "view-token",
                      "projection-generation", "remaining-age-ms", "view-kind", "payload"), True),
    ("ViewUnavailable", ("attachment", "control-number", "refusal"), False),
    ("ObservationUpdate", ("attachment", "subscription-token", "sequence", "view-token",
                           "view-kind", "projection-generation"), False),
    ("ObservationEnded", ("attachment", "subscription-token", "sequence", "reason"), False),
    ("Invalidation", ("attachment", "projection-generation", "lifecycle-state", "terminal"), False),
    ("ControlReceipt", ("attachment", "control-number", "control", "disposition"), False),
)
RECORD_BUDGET_CLASSES = (
    "data", "data", "data", "data", "data", "control", "data",
    "control", "control", "control",
)

VIEWS = (
    ("profile-list", ("entries[0..4]{profile-ref,ordinal:1..4}",)),
    ("lifecycle", ("state:lifecycle-state",)),
    ("initialization", ("state:lifecycle-state", "progress:initialized|reconciled|reconciliation-required")),
    ("lock-status", ("state:lifecycle-state", "cleanup:cleanup-state")),
    ("lifecycle-subscription", ("subscription-token:nonzero-bytes16", "initial-sequence:1", "state:lifecycle-state")),
    ("detached", ("cleanup:cleanup-state",)),
    ("contact-comparison", ("intent-ref", "safety-code:bytes32", "comparison:unconfirmed")),
    ("contact", ("contact-ref", "application:application-disposition")),
    ("conversation", ("conversation-ref", "contact-ref")),
    ("message-page", ("conversation-ref", "items[0..64]{ordinal:1..64,author:self|peer,body:utf8[1..8192],optional-owned-event-ref}", "optional-cursor-ref")),
    ("search-page", ("conversation-ref", "query:utf8[1..256]", "items[0..64]{ordinal:1..64,author:self|peer,body:utf8[1..8192],optional-owned-event-ref}", "optional-cursor-ref")),
    ("draft-preview", ("draft-ref", "conversation-ref", "body:utf8[1..8192]")),
    ("operation", ("operation-ref", "application:application-disposition", "delivery:delivery-state")),
    ("delivery-subscription", ("subscription-token:nonzero-bytes16", "initial-sequence:1", "operation-ref", "delivery:delivery-state")),
    ("cancellation", ("target-request-ref", "disposition:cancelled-before-effect|cancellation-requested|already-terminal|unknown-target", "target-effect:effect-disposition")),
    ("recovery-preview", ("intent-ref", "target-device:bytes32", "conversation-refs[1..32]", "range-start:u64", "range-end:u64", "live-count:u32", "tombstone-count:u32")),
    ("recovery-outcome", ("operation-ref", "application:application-disposition", "propagation:propagation-state")),
    ("revocation-preview", ("intent-ref", "device-ref", "target-device:bytes32", "target-is-current-device:bool")),
    ("revocation-outcome", ("operation-ref", "application:application-disposition", "propagation:propagation-state")),
    ("deletion-preview", ("intent-ref", "owned-event-ref", "conversation-ref", "preview:utf8[0..256]", "remote-erasure:not-guaranteed")),
    ("deletion-outcome", ("operation-ref", "application:application-disposition", "propagation:propagation-state", "remote-erasure:not-guaranteed")),
    ("redacted-diagnostics", ("profiles:0..4", "pending:0..8", "retained-requests:0..64", "views:0..8", "subscriptions:0..2", "resource-references:0..256", "lifecycle:lifecycle-state")),
    ("inert-navigation", ("action:profile|conversation|settings|dismiss", "optional-profile-ref", "optional-conversation-ref")),
    ("lifecycle-observation", ("state:lifecycle-state", "terminal:bool")),
    ("delivery-observation", ("operation-ref", "delivery:delivery-state")),
    ("conversation-list", ("entries[0..32]{conversation-ref,ordinal:1..32,peer-identity:bytes32}", "optional-cursor-ref")),
    ("history-import", ("history-candidate-ref", "received-bytes:0..147456", "total-bytes:1..147456", "complete:bool")),
    ("contact-operation-list", ("entries[0..32]{contact-operation-ref,ordinal:1..32,peer-identity:bytes32,phase:contact-operation-phase}", "optional-cursor-ref")),
    ("contact-abandonment-preview", ("intent-ref", "contact-operation-ref", "peer-identity:bytes32")),
    ("contact-abandonment-outcome", ("contact-operation-ref",)),
    ("recovery-candidate", ("recovery-candidate-ref", "target-device:bytes32", "expiry-bucket:u64")),
    ("contact-invitation", ("contact-invitation-ref", "offset:0..147988", "total-bytes:1..147988", "bytes:1..32768", "complete:bool")),
)

CONTACT_OPERATION_PHASES = ("prepared", "applied", "already-applied", "abandoned")

RESOURCE_KINDS = (
    ("Profile", 1, 4, "trusted-registry-generation"),
    ("Contact", 2, 32, "profile-authorization-and-history"),
    ("Conversation", 3, 32, "profile-authorization-and-contact"),
    ("Cursor", 4, 8, "exact-query-and-snapshot"),
    ("Draft", 5, 8, "immutable-draft-and-conversation"),
    ("Operation", 6, 64, "authorized-durable-operation-lookup"),
    ("Request", 7, 64, "attachment-request-record"),
    ("Intent", 8, 4, "immutable-confirmation-target"),
    ("HistoryCandidate", 9, 4, "admitted-core-history-resource"),
    ("RecoveryCandidate", 10, 4, "admitted-core-recovery-resource"),
    ("Range", 11, 4, "core-recovery-range-selection"),
    ("Device", 12, 64, "current-authenticated-device-history"),
    ("OwnedEvent", 13, 64, "authorized-current-owned-event"),
    ("ContactOperation", 14, 32, "authenticated-contact-journal-snapshot"),
    ("ContactInvitation", 15, 4, "parent-owned-bounded-invitation-file"),
)

ENUMERATIONS = (
    ("ListContacts", "optional-cursor-and-count-1..64", "bounded-current-contact-refs", False),
    ("ListDevices", "optional-cursor-and-count-1..64", "bounded-current-device-refs-and-bytes32-identifiers", False),
    ("ListOperations", "conversation-ref-optional-cursor-and-count-1..64", "bounded-authorized-durable-operation-refs", False),
)

INVARIANTS = {
    "no_native_rust_object_serialization": True,
    "request_numbers_never_reused": True, "acceptance_precedes_effects": True,
    "rejection_never_applies_effects": True, "terminal_ack_is_not_message_ack": True,
    "terminal_ack_never_deletes_durable_operation": True,
    "release_never_cancels_or_deletes": True,
    "subscription_installation_is_terminal": True,
    "observation_does_not_renew_idle": True, "cancel_pending_is_not_unsubscribe": True,
    "lifecycle_observation_requires_selected_controller": True,
    "lifecycle_observation_survives_same_profile_lock": True,
    "delivery_observation_ends_on_authorization_loss": True,
    "view_consume_reauthorizes": True, "view_deadline_never_restarts": True,
    "every_lifecycle_notification_invalidates": True,
    "resource_identity_never_retargets": True,
    "unpublished_references_not_resolvable": True,
    "discarded_unpublished_view_releases_reservations": True,
    "issued_references_publish_atomically_with_consume": True,
    "reserved_resources_count_toward_limits": True,
    "reference_budgets_include_candidates": True,
    "byte_budgets_include_backing_and_queued_copies": True,
    "control_reserve_never_authorizes_work": True,
    "interrupted_may_have_committed": True,
    "cleanup_state_is_not_inferred_from_locked": True,
    "recipient_ack_requires_endpoint_evidence": True,
    "local_durable_claim_enabled": False, "physical_separation_claim_enabled": False,
    "view_payload_is_not_control_budget": True,
    "urgent_slot_never_lent_to_data": True,
}

COMMANDS = (
    ("ListProfiles", 1, "profile-list", "not-applicable", False),
    ("SelectProfile", 2, "lifecycle", "not-applicable", False),
    ("CreateIdentity", 3, "initialization", "persistent", False),
    ("ResumeInitialization", 4, "initialization", "persistent", False),
    ("Unlock", 5, "lifecycle", "not-applicable", False),
    ("Lock", 6, "lock-status", "not-applicable", False),
    ("ObserveLifecycle", 7, "lifecycle-subscription", "not-applicable", False),
    ("Detach", 8, "detached", "not-applicable", False),
    ("VerifyContact", 9, "contact-comparison", "not-applicable", False),
    ("ConfirmContact", 10, "contact", "persistent", False),
    ("SelectConversation", 11, "conversation", "not-applicable", False),
    ("ReadPage", 12, "message-page", "not-applicable", False),
    ("Search", 13, "search-page", "not-applicable", False),
    ("PrepareDraft", 14, "draft-preview", "not-applicable", False),
    ("SendDm", 15, "operation", "persistent", False),
    ("ObserveDelivery", 16, "delivery-subscription", "not-applicable", False),
    ("CancelPending", 17, "cancellation", "not-applicable", False),
    ("Retry", 18, "operation", "persistent", False),
    ("PrepareRecovery", 19, "recovery-preview", "not-applicable", False),
    ("ConfirmRecovery", 20, "recovery-outcome", "persistent", False),
    ("PrepareRevocation", 21, "revocation-preview", "not-applicable", False),
    ("RevokeDevice", 22, "revocation-outcome", "persistent", False),
    ("PrepareDeletion", 23, "deletion-preview", "not-applicable", False),
    ("DeleteOwned", 24, "deletion-outcome", "persistent", False),
    ("ExportDiagnostics", 25, "redacted-diagnostics", "not-applicable", False),
    ("OpenExternalAction", 26, "inert-navigation", "not-applicable", False),
    ("ListConversations", 27, "conversation-list", "not-applicable", False),
    ("BeginHistoryImport", 28, "history-import", "not-applicable", False),
    ("AppendHistoryImport", 29, "history-import", "not-applicable", False),
    ("FinishHistoryImport", 30, "history-import", "not-applicable", False),
    ("ListContactOperations", 31, "contact-operation-list", "not-applicable", False),
    ("PrepareContactAbandonment", 32, "contact-abandonment-preview", "not-applicable", False),
    ("AbandonContactOperation", 33, "contact-abandonment-outcome", "persistent", False),
    ("RegisterRecoveryCandidate", 34, "recovery-candidate", "prepare", False),
    ("IssueContactInvitation", 35, "contact-invitation", "prepare", False),
    ("ReadContactInvitation", 36, "contact-invitation", "read", False),
    ("ReleaseContactInvitation", 37, "contact-invitation", "attachment", False),
)

FIXED = {
    "schema": "wobbegong-secure-client-response-catalogue-v1",
    "status": "candidate", "wire_protocol": "experimental-response-control-codec-v1",
    "runtime_exposed": False, "native_join_implemented": False,
    "resource_owner_implemented": False,
    "command_domain": "org.wobbegong.secure-client.command", "command_version": 1,
    "limits": LIMITS,
    "lifecycle_states": ("Locked", "Unlocking", "Unlocked", "Unavailable", "Fenced"),
    "refusals": ("Unsupported", "Invalid", "Limit", "Busy", "Stale", "Closed", "Locked",
                 "Unavailable", "Fenced", "NotAuthorized", "Expired", "Cancelled", "Indeterminate"),
    "effect_dispositions": ("NotApplicable", "NotApplied", "Committed", "Indeterminate"),
    "application_dispositions": ("Applied", "AlreadyApplied"),
    "propagation_states": ("NotStarted", "Pending", "Partial", "DeclaredTargetsSatisfied", "Indeterminate"),
    "cleanup_states": ("Unacknowledged", "Quiesced"),
    "controls": tuple(dict(zip(("name", "input", "effect", "available"), row, strict=True)) for row in CONTROLS),
    "records": tuple(
        dict(zip(("name", "fields", "contains_user_payload", "loggable"),
                 (*row, False), strict=True), budget_class=budget)
        for row, budget in zip(RECORDS, RECORD_BUDGET_CLASSES, strict=True)
    ),
    "views": tuple(dict(zip(("name", "fields"), row, strict=True)) for row in VIEWS),
    "delivery_states": ("LocalQueued", "SubmissionIndeterminate", "CarrierAccepted", "CarrierStored", "CarrierPartial", "RecipientAcknowledged", "CancellationIndeterminate", "CancellationTooLate", "Cancelled", "Expired", "BlockedByPolicy", "Unavailable"),
    "resource_kinds": tuple(dict(zip(("name", "kind", "max_live", "owner"), row, strict=True)) for row in RESOURCE_KINDS),
    "proposed_enumerations": tuple(dict(zip(("name", "input", "output", "available"), row, strict=True)) for row in ENUMERATIONS),
    "invariants": INVARIANTS,
    "response_wire_allocation_enabled": True,
    "control_wire_allocation_enabled": True,
    "allocation_scope": "experimental-syntax-only",
    "independent_security_review_complete": False,
    "completion_states": ("Succeeded", "Refused"),
    "control_dispositions": ("Applied", "NoCurrentTarget", "Refused"),
    "observation_end_reasons": ("Stopped", "AuthorizationLost", "ProfileChanged",
                                "Unavailable", "Fenced", "Expired", "SequenceExhausted"),
    "contact_operation_phases": CONTACT_OPERATION_PHASES,
    "commands": tuple(dict(zip(("name", "request_opcode", "view", "effect", "available"), row, strict=True)) for row in COMMANDS),
}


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
    if in_string or escaped or depth != 0:
        _invalid()


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            _invalid()
        value[key] = item
    return value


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
        if len(value) > MAX_STRING_CHARS or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            _invalid()
    elif isinstance(value, list):
        for item in value:
            _check_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_strings(key)
            _check_strings(item)


def _matches(actual: object, expected: object) -> bool:
    if isinstance(expected, dict):
        return (isinstance(actual, dict) and set(actual) == set(expected)
                and all(_matches(actual[key], value) for key, value in expected.items()))
    if isinstance(expected, tuple):
        return (isinstance(actual, list) and len(actual) == len(expected)
                and all(_matches(item, wanted) for item, wanted in zip(actual, expected, strict=True)))
    return type(actual) is type(expected) and actual == expected


def validate_bytes(data: bytes) -> None:
    """Validate exactly the fixed candidate response catalogue."""

    if type(data) is not bytes:
        _invalid()
    _prescan(data)
    try:
        value = json.loads(
            data.decode("utf-8", "strict"), object_pairs_hook=_pairs,
            parse_int=_integer, parse_float=_forbidden_number,
            parse_constant=_forbidden_number,
        )
    except ContractError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError, ValueError, TypeError):
        _invalid()
    _check_strings(value)
    if not _matches(value, FIXED):
        _invalid()


def validate_file(path: Path) -> None:
    """Read and validate one local regular source through a bounded descriptor."""

    fd: int | None = None
    try:
        candidate = Path(path)
        before = candidate.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            _invalid()
        if not all(hasattr(os, name) for name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK")):
            _invalid()
        fd = os.open(candidate, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_size > MAX_BYTES
                or (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)):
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
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
        if (tuple(getattr(opened, field) for field in fields)
                != tuple(getattr(after, field) for field in fields)
                or total != after.st_size):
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
    try:
        return Path(__file__).resolve().parent.parent / "docs" / "secure-client-response-catalogue.v1.json"
    except (OSError, RuntimeError):
        _invalid()


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="validate_secure_client_response_contract.py",
                     description="Validate the candidate secure-client response catalogue.",
                     allow_abbrev=False)
    parser.add_argument("path", nargs="?", type=Path)
    try:
        arguments = parser.parse_args(argv)
        validate_file(arguments.path if arguments.path is not None else _default_path())
    except ContractError:
        print("secure-client-response-contract: invalid", file=sys.stderr)
        return 1
    print("secure-client-response-contract: candidate valid; runtime unavailable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
