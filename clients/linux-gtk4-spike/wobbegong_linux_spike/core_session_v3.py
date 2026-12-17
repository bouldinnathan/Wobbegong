"""Isolated strict protocol-v3 adapter for the synthetic GTK comparison shell.

The frozen protocol-v2 adapter remains in :mod:`core_session`.  This module
reuses only its bounded pipe primitives and its already-frozen v2 projection
decoders; protocol selection and every v3 envelope/lifecycle decoder live here.
"""

from __future__ import annotations

import math
import os
import selectors
import subprocess
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from functools import wraps
from typing import Any, BinaryIO, Final

from . import core_session as _v2
from .model import RoomSelector, SelectedRoomView
from .model_v3 import (
    AsyncFailureCode,
    AttachmentMediaType,
    AttachmentStateView,
    AttachmentStatus,
    AttachmentView,
    ComposerTemplate,
    ComposerView,
    SyntheticAttachmentKind,
    SyntheticCompletion,
)


DEFAULT_CORE_HOST = _v2.DEFAULT_CORE_HOST
CoreSessionError = _v2.CoreSessionError
validate_core_host_override = _v2.validate_core_host_override

PROTOCOL_V3_ID: Final = "org.wobbegong.client-core-stdio/v3"
PROTOCOL_V3_MAJOR: Final = 3
PROTOCOL_V3_MINOR: Final = 0
MAX_COMPOSER_ATTACHMENTS: Final = 4
_PROGRESS_STEPS: Final = (2_500, 5_000, 7_500)

_ATTACHMENT_METADATA: Final = {
    SyntheticAttachmentKind.IMAGE_METADATA: (
        "synthetic-image-metadata.bin",
        AttachmentMediaType.IMAGE,
        32_768,
    ),
    SyntheticAttachmentKind.DOCUMENT_METADATA: (
        "synthetic-document-metadata.bin",
        AttachmentMediaType.DOCUMENT,
        65_536,
    ),
}

_SAFE_V3_ERROR_MESSAGES: Final = {
    **_v2._SAFE_ERROR_MESSAGES,
    "AttachmentRequestPending": "The synthetic attachment request is still pending.",
    "AttachmentRequestRequired": "Start one fixed synthetic attachment request first.",
    "DuplicateTerminalResult": "The synthetic attachment request is already terminal.",
    "RequestNotRetryable": "The synthetic attachment request cannot be retried.",
}

_V3_OPERATION_ERROR_CODES: Final = {
    **_v2._OPERATION_ERROR_CODES,
    "composer_preview": frozenset({"ProfileLocked", "RoomSelectionRequired"}),
    "start_attachment": frozenset(
        {
            "AttachmentRequestPending",
            "CapacityExceeded",
            "ProfileLocked",
            "RoomSelectionRequired",
        }
    ),
    "get_attachment": frozenset(
        {"AttachmentRequestRequired", "ProfileLocked", "RoomSelectionRequired"}
    ),
    "advance_attachment": frozenset(
        {
            "AttachmentRequestRequired",
            "DuplicateTerminalResult",
            "ProfileLocked",
            "RoomSelectionRequired",
        }
    ),
    "cancel_attachment": frozenset(
        {
            "AttachmentRequestRequired",
            "DuplicateTerminalResult",
            "ProfileLocked",
            "RoomSelectionRequired",
        }
    ),
    "retry_attachment": frozenset(
        {
            "AttachmentRequestRequired",
            "CapacityExceeded",
            "ProfileLocked",
            "RequestNotRetryable",
            "RoomSelectionRequired",
        }
    ),
}

_AFTER_SELECTED_ACCESS_ERRORS: Final = frozenset(
    {
        "AttachmentRequestPending",
        "AttachmentRequestRequired",
        "CapacityExceeded",
        "DuplicateTerminalResult",
        "RequestNotRetryable",
    }
)

_V3_ATTACHMENT_OPERATIONS: Final = frozenset(
    {
        "advance_attachment",
        "cancel_attachment",
        "get_attachment",
        "retry_attachment",
        "start_attachment",
    }
)

_V3_CAPACITY_OPERATIONS: Final = frozenset(
    {"retry_attachment", "start_attachment"}
)


@dataclass(frozen=True, slots=True)
class _RetainedV3State:
    """Small immutable cache, not a capability or a secure-erasure boundary."""

    profile_locked: bool | None = None
    selected_room: RoomSelector | None = None
    unread_counts: tuple[int, int, int] = _v2.ROOM_UNREAD_COUNTS
    active_attachment: AttachmentView | None = None
    active_completion: SyntheticCompletion | None = None
    capacity_exhausted: bool = False


def _retained_field(name: str) -> property:
    """Fixed internal bindings keep inherited v2 decoders on one stable draft."""

    def read(self):
        draft = getattr(self._v3_operation_state, "draft", None)
        if draft is not None:
            return getattr(draft, name)
        with self._v3_state_guard:
            return getattr(self._v3_retained, name)

    def write(self, value):
        draft = getattr(self._v3_operation_state, "draft", None)
        if draft is not None:
            self._v3_operation_state.draft = replace(draft, **{name: value})
            return
        with self._v3_state_guard:
            if self._v3_terminal:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
            self._v3_retained = replace(self._v3_retained, **{name: value})

    return property(read, write)


def _v3_operation(method):
    """Own the complete RPC, including validation and terminal-safe publication.

    The pipe lock alone ends before most validators run. Close never takes this
    operation lock: it revokes committed state while the worker finishes using
    a private immutable draft. Already-returned values cannot be recalled.
    """

    @wraps(method)
    def call(self, *args, **kwargs):
        # Closed takes precedence even when an old operation is still draining.
        with self._v3_state_guard:
            if self._v3_terminal:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
        if not self._v3_operation_lock.acquire(blocking=False):
            raise CoreSessionError("SessionBusy", "A local core call is already active.")
        try:
            with self._v3_state_guard:
                if self._v3_terminal:
                    raise CoreSessionError("SessionClosed", "The local core session is closed.")
                self._v3_operation_state.draft = self._v3_retained
            try:
                result = method(self, *args, **kwargs)
            except CoreSessionError:
                # Modeled denials may advance cached precedence/capacity state.
                # Preserve their safe code, but never republish after close.
                with self._v3_state_guard:
                    if not self._v3_terminal:
                        self._v3_retained = self._v3_operation_state.draft
                raise
            with self._v3_state_guard:
                if self._v3_terminal:
                    raise CoreSessionError("SessionClosed", "The local core session is closed.")
                self._v3_retained = self._v3_operation_state.draft
                return result
        except CoreSessionError:
            raise
        except BaseException:
            # Cover interruption of decoding AND publication, including a
            # modeled-error commit. The state guard has exited before cleanup.
            # Host effects are uncertain; never retain a resumable stale cache.
            self.close()
            raise
        finally:
            if hasattr(self._v3_operation_state, "draft"):
                del self._v3_operation_state.draft
            self._v3_operation_lock.release()

    return call


def _exact_v3_version(value: Any) -> None:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _v2._exact_keys(value, {"major", "minor"})
    if (
        type(value["major"]) is not int
        or type(value["minor"]) is not int
        or value["major"] != PROTOCOL_V3_MAJOR
        or value["minor"] != PROTOCOL_V3_MINOR
    ):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")


def _closed_enum(enum_type: type[Any], value: Any) -> Any:
    if not isinstance(value, str):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    try:
        return enum_type(value)
    except ValueError:
        raise CoreSessionError(
            "ProtocolViolation", "The core response was malformed."
        ) from None


def _decode_attachment_state(value: Any) -> AttachmentStateView:
    if not isinstance(value, dict) or not isinstance(value.get("status"), str):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    status = _closed_enum(AttachmentStatus, value["status"])
    if status is AttachmentStatus.QUEUED:
        _v2._exact_keys(value, {"status"})
        return AttachmentStateView(status)
    if status is AttachmentStatus.IN_PROGRESS:
        _v2._exact_keys(value, {"progress_basis_points", "status"})
        progress = value["progress_basis_points"]
        if type(progress) is not int or progress not in _PROGRESS_STEPS:
            raise CoreSessionError(
                "ProtocolViolation", "The core response was malformed."
            )
        return AttachmentStateView(status, progress_basis_points=progress)
    if status is AttachmentStatus.READY:
        _v2._exact_keys(value, {"status"})
        return AttachmentStateView(status)
    if status is AttachmentStatus.CANCELLED:
        _v2._exact_keys(value, {"reason", "status"})
        _v2._require_exact_string(value["reason"], "user")
        return AttachmentStateView(status, cancellation_reason="user")
    _v2._exact_keys(value, {"code", "retryable", "status"})
    code = _closed_enum(AsyncFailureCode, value["code"])
    retryable = _v2._require_bool(value["retryable"])
    return AttachmentStateView(status, failure_code=code, retryable=retryable)


def _decode_attachment(
    value: Any,
    *,
    expected_kind: SyntheticAttachmentKind | None = None,
) -> AttachmentView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _v2._exact_keys(
        value,
        {
            "declared_size_bytes",
            "display_name",
            "kind",
            "media_type",
            "state",
        },
    )
    kind = _closed_enum(SyntheticAttachmentKind, value["kind"])
    if expected_kind is not None and kind is not expected_kind:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    display_name, media_type, size = _ATTACHMENT_METADATA[kind]
    _v2._require_exact_string(value["display_name"], display_name)
    _v2._require_exact_string(value["media_type"], media_type.value)
    declared_size = _v2._require_int(value["declared_size_bytes"], 65_536)
    if declared_size != size:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return AttachmentView(
        kind=kind,
        display_name=display_name,
        media_type=media_type,
        declared_size_bytes=size,
        state=_decode_attachment_state(value["state"]),
    )


def _decode_attachment_result(
    value: Any,
    *,
    expected_kind: SyntheticAttachmentKind | None = None,
) -> AttachmentView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _v2._exact_keys(value, {"attachment"})
    return _decode_attachment(value["attachment"], expected_kind=expected_kind)


def _decode_composer(
    value: Any,
    *,
    expected_room: RoomSelector,
    expected_template: ComposerTemplate,
    expected_attachments: tuple[SyntheticAttachmentKind, ...],
) -> ComposerView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _v2._exact_keys(value, {"composer"})
    raw = value["composer"]
    if not isinstance(raw, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _v2._exact_keys(raw, {"attachments", "room", "template"})
    _v2._require_exact_string(raw["room"], expected_room.value)
    _v2._require_exact_string(raw["template"], expected_template.value)
    attachments = raw["attachments"]
    if not isinstance(attachments, list) or len(attachments) != len(
        expected_attachments
    ):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    decoded = tuple(
        _decode_attachment(item, expected_kind=kind)
        for item, kind in zip(attachments, expected_attachments, strict=True)
    )
    if any(item.state.status is not AttachmentStatus.QUEUED for item in decoded):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return ComposerView(expected_room, expected_template, decoded)


class V3StdioCoreSession(_v2.StdioCoreSession):
    """Strict single-child v3 session with one closed active attachment view."""

    _profile_locked = _retained_field("profile_locked")
    _selected_room = _retained_field("selected_room")
    _unread_counts = _retained_field("unread_counts")
    _active_attachment = _retained_field("active_attachment")
    _active_completion = _retained_field("active_completion")
    _capacity_exhausted = _retained_field("capacity_exhausted")

    # Fixed method bindings, not caller-selected dispatch. The v2 implementation
    # and wire decoders remain frozen; their private state accesses use the draft.
    service_status = _v3_operation(_v2.StdioCoreSession.service_status)
    create_profile = _v3_operation(_v2.StdioCoreSession.create_profile)
    approve_second_device = _v3_operation(_v2.StdioCoreSession.approve_second_device)
    unlock_profile = _v3_operation(_v2.StdioCoreSession.unlock_profile)
    lock_profile = _v3_operation(_v2.StdioCoreSession.lock_profile)
    timeline_page = _v3_operation(_v2.StdioCoreSession.timeline_page)
    search_room = _v3_operation(_v2.StdioCoreSession.search_room)
    mark_room_read = _v3_operation(_v2.StdioCoreSession.mark_room_read)
    verify_contribution_disabled = _v3_operation(
        _v2.StdioCoreSession.verify_contribution_disabled
    )

    def __init__(
        self,
        core_host: str = DEFAULT_CORE_HOST,
        *,
        call_timeout_seconds: float = _v2.DEFAULT_CALL_TIMEOUT_SECONDS,
        _popen_factory: _v2.PopenFactory = subprocess.Popen,
    ):
        if (
            not isinstance(core_host, str)
            or "\x00" in core_host
            or not os.path.isabs(core_host)
            or len(os.fsencode(core_host)) > 4_096
        ):
            raise CoreSessionError(
                "InvalidCoreHost", "The core-host path must be an explicit absolute path."
            )
        try:
            timeout = float(call_timeout_seconds)
        except (OverflowError, TypeError, ValueError):
            timeout = math.nan
        if (
            isinstance(call_timeout_seconds, bool)
            or not math.isfinite(timeout)
            or not _v2.MIN_CALL_TIMEOUT_SECONDS
            <= timeout
            <= _v2.MAX_CALL_TIMEOUT_SECONDS
        ):
            raise CoreSessionError("InvalidTimeout", "The core-call timeout is invalid.")

        self._call_timeout_seconds = timeout
        self._call_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._closed = False
        self._request_id = 0
        self._v3_state_guard = threading.Lock()
        self._v3_operation_lock = threading.Lock()
        self._v3_operation_state = threading.local()
        self._v3_terminal = False
        self._v3_retained = _RetainedV3State()
        try:
            process = _popen_factory(
                [core_host, self._stdio_argument()],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                bufsize=0,
                close_fds=True,
                cwd="/",
                env={"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                shell=False,
                start_new_session=True,
            )
        except (OSError, ValueError):
            raise CoreSessionError(
                "CoreUnavailable", "The local synthetic core host could not start."
            ) from None
        if process.stdin is None or process.stdout is None:
            try:
                process.kill()
            except OSError:
                pass
            raise CoreSessionError(
                "CoreUnavailable", "The local synthetic core host could not start."
            )
        self._process = process
        self._stdin: BinaryIO = process.stdin
        self._stdout: BinaryIO = process.stdout
        try:
            os.set_blocking(self._stdin.fileno(), False)
            os.set_blocking(self._stdout.fileno(), False)
        except OSError:
            self.close()
            raise CoreSessionError(
                "CoreUnavailable", "The local synthetic core host could not start."
            ) from None

    @staticmethod
    def _stdio_argument() -> str:
        return "--stdio-protocol-v3"

    def _request_envelope(
        self, operation: str, arguments: Mapping[str, Any], request_id: int
    ) -> dict[str, Any]:
        return {
            "arguments": dict(arguments),
            "operation": operation,
            "protocol": PROTOCOL_V3_ID,
            "request_id": request_id,
            "version": {"major": PROTOCOL_V3_MAJOR, "minor": PROTOCOL_V3_MINOR},
        }

    def _call_deadline(self) -> float:
        return time.monotonic() + self._call_timeout_seconds

    @staticmethod
    def _validate_envelope(
        response: Mapping[str, Any], request_id: int
    ) -> tuple[bool, Any]:
        if response.get("protocol") != PROTOCOL_V3_ID:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        _exact_v3_version(response.get("version"))
        if (
            type(response.get("request_id")) is not int
            or response["request_id"] != request_id
        ):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        ok = response.get("ok")
        if type(ok) is not bool:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        if ok:
            _v2._exact_keys(
                response, {"ok", "protocol", "request_id", "result", "version"}
            )
            return True, response["result"]
        _v2._exact_keys(response, {"error", "ok", "protocol", "request_id", "version"})
        return False, response["error"]

    @staticmethod
    def _host_error(value: Any, operation: str) -> CoreSessionError:
        if not isinstance(value, dict) or not isinstance(value.get("code"), str):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        code = value["code"]
        if code == "MoratoriumActive":
            _v2._exact_keys(value, {"code", "moratorium"})
            _v2._require_exact_string(value["moratorium"], "both")
        else:
            _v2._exact_keys(value, {"code"})
        allowed = _V3_OPERATION_ERROR_CODES.get(operation)
        if code not in _SAFE_V3_ERROR_MESSAGES or allowed is None or code not in allowed:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        return CoreSessionError(code, _SAFE_V3_ERROR_MESSAGES[code])

    @staticmethod
    def _require_output_quiet(output_fd: int) -> None:
        """Reject bytes or EOF already queued outside one response frame."""

        selector = selectors.DefaultSelector()
        try:
            try:
                selector.register(output_fd, selectors.EVENT_READ)
                ready = selector.select(0)
            except (KeyError, OSError, ValueError):
                raise CoreSessionError(
                    "ProtocolViolation", "The core response stream was out of order."
                ) from None
        finally:
            selector.close()
        if ready:
            raise CoreSessionError(
                "ProtocolViolation", "The core response stream was out of order."
            )

    def _call(self, operation: str, arguments: Mapping[str, Any]) -> Any:
        if not self._call_lock.acquire(blocking=False):
            raise CoreSessionError("SessionBusy", "A local core call is already active.")
        input_fd: int | None = None
        output_fd: int | None = None
        try:
            if self._closed or self._v3_terminal:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
            request_id = self._next_request_id()
            request = self._request_envelope(operation, arguments, request_id)
            frame = self._encode_request(request)
            deadline = self._call_deadline()
            try:
                input_fd, output_fd = self._duplicate_call_fds()
                self._require_output_quiet(output_fd)
                self._write_all(input_fd, frame, deadline)
                response = self._read_frame(output_fd, deadline)
                self._require_output_quiet(output_fd)
                ok, value = self._validate_envelope(response, request_id)
            except CoreSessionError:
                self.close()
                raise
            if not ok:
                try:
                    raise self._host_error(value, operation)
                except CoreSessionError as error:
                    if (
                        operation in _V3_ATTACHMENT_OPERATIONS
                        and error.code in _AFTER_SELECTED_ACCESS_ERRORS
                        and (
                            self._profile_locked is not False
                            or self._selected_room is None
                        )
                    ):
                        self.close()
                        raise CoreSessionError(
                            "ProtocolViolation",
                            "The core contradicted selected-access precedence.",
                        ) from None
                    if error.code == "ProfileLocked":
                        if self._profile_locked is False:
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained profile lock state.",
                            ) from None
                        self._profile_locked = True
                        self._selected_room = None
                        self._active_attachment = None
                        self._active_completion = None
                        self._capacity_exhausted = False
                    elif error.code == "RoomSelectionRequired":
                        if (
                            self._profile_locked is not False
                            or self._selected_room is not None
                        ):
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained room selection.",
                            ) from None
                        self._selected_room = None
                    elif error.code == "AttachmentRequestRequired":
                        if self._active_attachment is not None:
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained attachment request.",
                            ) from None
                    elif error.code == "AttachmentRequestPending":
                        if (
                            self._active_attachment is None
                            or not self._active_attachment.state.pending
                        ):
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained attachment state.",
                            ) from None
                    elif error.code == "DuplicateTerminalResult":
                        if (
                            self._active_attachment is None
                            or self._active_attachment.state.pending
                        ):
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained attachment state.",
                            ) from None
                    elif error.code == "RequestNotRetryable":
                        state = (
                            None
                            if self._active_attachment is None
                            else self._active_attachment.state
                        )
                        if (
                            state is None
                            or self._capacity_exhausted
                            or (
                                state.status is AttachmentStatus.FAILED
                                and state.retryable is True
                            )
                        ):
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained retry authority.",
                            ) from None
                    elif (
                        error.code == "CapacityExceeded"
                        and operation in _V3_CAPACITY_OPERATIONS
                    ):
                        if (
                            operation == "start_attachment"
                            and self._active_attachment is not None
                            and self._active_attachment.state.pending
                        ) or (
                            operation == "retry_attachment"
                            and self._active_attachment is None
                        ):
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted allocation-error precedence.",
                            ) from None
                        self._capacity_exhausted = True
                    if error.code == "ProtocolViolation":
                        self.close()
                    raise
            return value
        finally:
            for descriptor in (input_fd, output_fd):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass
            self._call_lock.release()

    def _snapshot_call(
        self,
        operation: str,
        *,
        expected_lock_state: str,
        expected_approval: str,
    ) -> _v2.CoreSnapshot:
        snapshot = super()._snapshot_call(
            operation,
            expected_lock_state=expected_lock_state,
            expected_approval=expected_approval,
        )
        if operation in {"create_profile", "unlock_profile", "lock_profile"}:
            self._active_attachment = None
            self._active_completion = None
        if operation == "lock_profile":
            self._selected_room = None
            self._capacity_exhausted = False
        return snapshot

    @_v3_operation
    def select_room(self, selector: RoomSelector) -> SelectedRoomView:
        selected = super().select_room(selector)
        self._active_attachment = None
        self._active_completion = None
        return selected

    @staticmethod
    def _require_template(template: ComposerTemplate) -> ComposerTemplate:
        if type(template) is not ComposerTemplate:
            raise CoreSessionError(
                "InvalidArgument", "The composer template is outside the closed set."
            )
        return template

    @staticmethod
    def _require_attachment_kind(
        attachment: SyntheticAttachmentKind,
    ) -> SyntheticAttachmentKind:
        if type(attachment) is not SyntheticAttachmentKind:
            raise CoreSessionError(
                "InvalidArgument", "The attachment kind is outside the closed set."
            )
        return attachment

    def _require_selected_room(self) -> RoomSelector:
        if self._profile_locked is False and self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        if self._selected_room is None:
            # Let the host produce the authoritative locked-state denial.
            return RoomSelector.GENERAL
        return self._selected_room

    @_v3_operation
    def composer_preview(
        self,
        template: ComposerTemplate,
        attachments: tuple[SyntheticAttachmentKind, ...],
    ) -> ComposerView:
        template = self._require_template(template)
        if (
            type(attachments) is not tuple
            or len(attachments) > MAX_COMPOSER_ATTACHMENTS
            or any(type(item) is not SyntheticAttachmentKind for item in attachments)
        ):
            raise CoreSessionError(
                "InvalidArgument", "The composer attachments are outside the closed set."
            )
        room = self._require_selected_room()
        result = self._call(
            "composer_preview",
            {
                "attachments": [item.value for item in attachments],
                "template": template.value,
            },
        )
        try:
            if self._profile_locked is not False or self._selected_room is None:
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned composer content in invalid state."
                )
            return _decode_composer(
                result,
                expected_room=room,
                expected_template=template,
                expected_attachments=attachments,
            )
        except CoreSessionError:
            self.close()
            raise

    @_v3_operation
    def start_attachment(
        self,
        attachment: SyntheticAttachmentKind,
        completion: SyntheticCompletion,
    ) -> AttachmentView:
        attachment = self._require_attachment_kind(attachment)
        if type(completion) is not SyntheticCompletion:
            raise CoreSessionError(
                "InvalidArgument", "The completion behavior is outside the closed set."
            )
        self._require_selected_room()
        pending_before = (
            self._active_attachment is not None
            and self._active_attachment.state.pending
        )
        capacity_exhausted_before = self._capacity_exhausted
        result = self._call(
            "start_attachment",
            {"attachment": attachment.value, "completion": completion.value},
        )
        try:
            if pending_before:
                raise CoreSessionError(
                    "ProtocolViolation",
                    "The core replaced a pending synthetic attachment request.",
                )
            if capacity_exhausted_before:
                raise CoreSessionError(
                    "ProtocolViolation",
                    "The core allocated after reporting exhausted synthetic capacity.",
                )
            if self._profile_locked is not False or self._selected_room is None:
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned attachment content in invalid state."
                )
            view = _decode_attachment_result(result, expected_kind=attachment)
            if view.state.status is not AttachmentStatus.QUEUED:
                raise CoreSessionError(
                    "ProtocolViolation", "The core response was malformed."
                )
            self._active_attachment = view
            self._active_completion = completion
            return view
        except CoreSessionError:
            self.close()
            raise

    def _attachment_result(self, operation: str) -> AttachmentView:
        prior = self._active_attachment
        result = self._call(operation, {})
        try:
            if (
                self._profile_locked is not False
                or self._selected_room is None
                or prior is None
            ):
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned attachment content in invalid state."
                )
            return _decode_attachment_result(result, expected_kind=prior.kind)
        except CoreSessionError:
            self.close()
            raise

    @_v3_operation
    def get_attachment(self) -> AttachmentView:
        view = self._attachment_result("get_attachment")
        if view != self._active_attachment:
            self.close()
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        return view

    @_v3_operation
    def advance_attachment(self) -> AttachmentView:
        prior = self._active_attachment
        completion = self._active_completion
        view = self._attachment_result("advance_attachment")
        if prior is None or completion is None:
            self.close()
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        expected: AttachmentStateView
        if prior.state.status is AttachmentStatus.QUEUED:
            expected = AttachmentStateView(
                AttachmentStatus.IN_PROGRESS, progress_basis_points=2_500
            )
        elif prior.state.status is AttachmentStatus.IN_PROGRESS:
            progress = prior.state.progress_basis_points
            if progress == 2_500:
                expected = AttachmentStateView(
                    AttachmentStatus.IN_PROGRESS, progress_basis_points=5_000
                )
            elif progress == 5_000:
                expected = AttachmentStateView(
                    AttachmentStatus.IN_PROGRESS, progress_basis_points=7_500
                )
            elif progress == 7_500 and completion is SyntheticCompletion.SUCCEED:
                expected = AttachmentStateView(AttachmentStatus.READY)
            elif (
                progress == 7_500
                and completion is SyntheticCompletion.RETRYABLE_FAILURE
            ):
                expected = AttachmentStateView(
                    AttachmentStatus.FAILED,
                    failure_code=AsyncFailureCode.SYNTHETIC_TRANSIENT,
                    retryable=True,
                )
            else:
                self.close()
                raise CoreSessionError(
                    "ProtocolViolation", "The retained attachment state was malformed."
                )
        else:
            self.close()
            raise CoreSessionError(
                "ProtocolViolation", "The core unexpectedly advanced a terminal request."
            )
        if view.state != expected:
            self.close()
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        self._active_attachment = view
        return view

    @_v3_operation
    def cancel_attachment(self) -> AttachmentView:
        prior = self._active_attachment
        view = self._attachment_result("cancel_attachment")
        if prior is None or not prior.state.pending or view.state != AttachmentStateView(
            AttachmentStatus.CANCELLED, cancellation_reason="user"
        ):
            self.close()
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        self._active_attachment = view
        return view

    @_v3_operation
    def retry_attachment(self) -> AttachmentView:
        prior = self._active_attachment
        capacity_exhausted_before = self._capacity_exhausted
        view = self._attachment_result("retry_attachment")
        if (
            prior is None
            or prior.state.status is not AttachmentStatus.FAILED
            or prior.state.retryable is not True
            or view.state != AttachmentStateView(AttachmentStatus.QUEUED)
        ):
            self.close()
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        if capacity_exhausted_before:
            self.close()
            raise CoreSessionError(
                "ProtocolViolation",
                "The core allocated after reporting exhausted synthetic capacity.",
            )
        self._active_attachment = view
        self._active_completion = SyntheticCompletion.SUCCEED
        return view

    def close(self) -> None:
        """Revoke committed v3 state before bounded owned-child cleanup.

        An executing worker keeps its private draft until it unwinds, but cannot
        republish it. This is neither erasure of all references nor a core lock
        acknowledgement. Cleanup uses the existing v2 process-lifetime owner.
        """

        with self._v3_state_guard:
            self._v3_terminal = True
            self._v3_retained = _RetainedV3State(profile_locked=True)
        super().close()
