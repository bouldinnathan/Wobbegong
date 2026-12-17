"""Source-only synthetic v4 adapter. Not secure IPC or production authority.

Request IDs are the fixture clock, not elapsed milliseconds. Leases are local
provenance objects, never transferable credentials. The normal GTK session and
launcher remain strict v3; only the explicit testing launcher imports this file.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import wraps
import subprocess
import threading
import time
from typing import Any

from wobbegong_linux_spike import core_session as _v2
from wobbegong_linux_spike import core_session_v3 as _v3
from wobbegong_linux_spike.controller_v3 import SpikeControllerV3
from wobbegong_linux_spike.model_v3 import (
    AsyncFailureCode, AttachmentStateView, AttachmentStatus, AttachmentView,
)

CoreSessionError = _v3.CoreSessionError
PROTOCOL_V4_ID = "org.wobbegong.client-core-stdio/v4"
_INVALIDATES = frozenset({
    "unlock_profile", "lock_profile", "select_room", "start_attachment",
    "advance_attachment", "cancel_attachment", "retry_attachment", "invalidate_views",
})
_VIEW_ERRORS = {
    "capture_attachment_view": frozenset({"ProfileLocked", "RoomSelectionRequired",
        "AttachmentRequestRequired", "ViewCapacityExceeded", "ViewExpired"}),
    "consume_attachment_view": frozenset({"StaleView", "ViewExpired"}),
    "release_attachment_view": frozenset({"StaleView"}),
    "invalidate_views": frozenset(),
    "export_diagnostics": frozenset({"ProfileLocked"}),
}
_SAFE_VIEW_ERRORS = {
    **_v3._SAFE_V3_ERROR_MESSAGES,
    "StaleView": "The synthetic response view is no longer current.",
    "ViewExpired": "The synthetic response view has expired.",
    "ViewCapacityExceeded": "The synthetic response-view table is full.",
}


def _serialized(method):
    """Keep validation, all frames and local publication in one bounded call."""
    @wraps(method)
    def call(self, *args, **kwargs):
        if not self._operation_lock.acquire(blocking=False):
            raise CoreSessionError("SessionBusy", "A local core call is already active.")
        try:
            if self._closed or self._v3_terminal:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
            if self._operation_depth == 0:
                self._operation_deadline = time.monotonic() + self._call_timeout_seconds
            self._operation_depth += 1
            try:
                result = method(self, *args, **kwargs)
                if self._closed or self._v3_terminal:
                    self.close()
                    raise CoreSessionError("SessionClosed", "The local core session is closed.")
                return result
            except CoreSessionError:
                raise
            except Exception:
                # Legacy validators can observe close() between two retained
                # state reads. Do not block revocation or relax those validators:
                # normalize only unexpected failures after terminal closure.
                if self._closed or self._v3_terminal:
                    self.close()
                    raise CoreSessionError(
                        "SessionClosed", "The local core session is closed."
                    ) from None
                raise
            finally:
                self._operation_depth -= 1
                if self._operation_depth == 0:
                    self._operation_deadline = None
        finally:
            self._operation_lock.release()
    return call


@dataclass(frozen=True, slots=True, repr=False)
class AttachmentViewLease:
    """Opaque, session-local one-use view provenance; not authentication."""
    _owner: object
    _number: int
    _generation: int

    def __repr__(self) -> str:
        return "<AttachmentViewLease>"


@dataclass(frozen=True, slots=True, repr=False)
class _Captured:
    lease: AttachmentViewLease
    attachment: AttachmentView
    room: Any
    expiry: int


@dataclass(frozen=True, slots=True, repr=False)
class SyntheticDiagnostics:
    """Authorized-profile aggregate snapshot, not a durable or current-state claim."""
    active_profiles: int
    active_sessions: int
    pending_actions: int
    pending_requests: int
    terminal_requests: int

    def __repr__(self):
        return "<SyntheticDiagnostics>"


_DIAGNOSTIC_HEADER = (
    "wobbegong-client-core-api-diagnostics-v1", "api=1.0",
    "fixture=synthetic-linux-boundary", "network=absent", "stable_projection=false",
    "platform_support=false", "crypto_economic_moratorium=active",
    "workload_safety_moratorium=active", "scope=authorized-profile",
)
_DIAGNOSTIC_COUNTS = (
    "active_profiles=", "active_sessions=", "pending_actions=",
    "pending_requests=", "terminal_requests=",
)


def _decode_diagnostics(result):
    if type(result) is not dict or set(result) != {"diagnostics"}:
        raise ValueError("invalid synthetic diagnostics")
    value = result["diagnostics"]
    if type(value) is not dict or set(value) != {"format_version", "text"}:
        raise ValueError("invalid synthetic diagnostics")
    version, text = value["format_version"], value["text"]
    if (type(version) is not dict or set(version) != {"major", "minor"}
            or type(version["major"]) is not int or version["major"] != 1
            or type(version["minor"]) is not int or version["minor"] != 0
            or type(text) is not str or not text.isascii() or len(text) > 1024
            or not text.endswith("\n")):
        raise ValueError("invalid synthetic diagnostics")
    lines = text.split("\n")
    if len(lines) != 15 or tuple(lines[:9]) != _DIAGNOSTIC_HEADER or lines[-1] != "":
        raise ValueError("invalid synthetic diagnostics")
    counts = []
    for line, prefix in zip(lines[9:14], _DIAGNOSTIC_COUNTS):
        if not line.startswith(prefix):
            raise ValueError("invalid synthetic diagnostics")
        number = line[len(prefix):]
        if (not 1 <= len(number) <= 2 or not number.isascii() or not number.isdecimal()
                or (len(number) > 1 and number.startswith("0"))):
            raise ValueError("invalid synthetic diagnostics")
        counts.append(int(number))
    if counts[:3] != [1, 1, 0] or counts[3] + counts[4] > 64:
        raise ValueError("invalid synthetic diagnostics")
    return SyntheticDiagnostics(*counts)


class V4StdioCoreSession(_v3.V3StdioCoreSession):
    """Strict opt-in v4 adapter using the existing bounded pipe primitives."""

    def __init__(self, core_host=_v3.DEFAULT_CORE_HOST, *,
                 call_timeout_seconds=_v2.DEFAULT_CALL_TIMEOUT_SECONDS,
                 _popen_factory=subprocess.Popen):
        self._view_generation = 1
        self._view_owner = object()
        self._views: dict[int, _Captured] = {}
        self._attachment_deadline: int | None = None
        self._allocation_count = 0
        self._operation_lock = threading.RLock()
        self._operation_depth = 0
        self._operation_deadline: float | None = None
        super().__init__(core_host, call_timeout_seconds=call_timeout_seconds,
                         _popen_factory=_popen_factory)

    @property
    def view_generation(self) -> int:
        return self._view_generation

    @staticmethod
    def _stdio_argument() -> str:
        return "--stdio-protocol-v4"

    def _violation(self):
        self.close()
        raise CoreSessionError("ProtocolViolation", "The core response was inconsistent.")

    def _request_envelope(self, operation, arguments, request_id):
        if operation in _INVALIDATES:
            self._views.clear()
            if self._view_generation >= _v2.MAX_REQUEST_ID:
                self._violation()
            self._view_generation += 1
        return {"arguments": dict(arguments), "operation": operation,
                "protocol": PROTOCOL_V4_ID, "request_id": request_id,
                "version": {"major": 4, "minor": 0}}

    def _call_deadline(self):
        deadline = super()._call_deadline()
        return (deadline if self._operation_deadline is None
                else min(deadline, self._operation_deadline))

    def _validate_envelope(self, response, request_id):
        ok = response.get("ok")
        if type(ok) is not bool:
            self._violation()
        _v2._exact_keys(response, {"ok", "protocol", "request_id", "version",
                                  "view_generation", "result" if ok else "error"})
        version = response.get("version")
        if not isinstance(version, dict):
            self._violation()
        _v2._exact_keys(version, {"major", "minor"})
        if (response["protocol"] != PROTOCOL_V4_ID
                or type(version["major"]) is not int or version["major"] != 4
                or type(version["minor"]) is not int or version["minor"] != 0
                or type(response["request_id"]) is not int
                or response["request_id"] != request_id
                or type(response["view_generation"]) is not int
                or response["view_generation"] != self._view_generation):
            self._violation()
        return ok, response["result" if ok else "error"]

    def _host_error(self, value, operation):
        if operation not in _VIEW_ERRORS:
            error = super()._host_error(value, operation)
            if operation in {"start_attachment", "retry_attachment"} and (
                (error.code == "CapacityExceeded" and self._allocation_count != 64)
                or (error.code == "RequestNotRetryable" and self._allocation_count == 64)
            ):
                self._violation()
            return error
        if not isinstance(value, dict):
            self._violation()
        _v2._exact_keys(value, {"code"})
        code = value["code"]
        if type(code) is not str or code not in _VIEW_ERRORS[operation]:
            self._violation()
        return CoreSessionError(code, _SAFE_VIEW_ERRORS[code])

    def _expect_call(self, operation, arguments, expected_error=None):
        try:
            result = self._call(operation, arguments)
        except CoreSessionError as error:
            # Preserve transport/terminal errors; only modeled host outcomes are
            # checked against the retained fixed synthetic state.
            if error.code in _VIEW_ERRORS[operation] and error.code != expected_error:
                self._violation()
            raise
        if expected_error is not None:
            self._violation()
        return result

    # Fixed, audited method bindings; never dispatch caller-selected method names.
    service_status = _serialized(_v3.V3StdioCoreSession.service_status)
    create_profile = _serialized(_v3.V3StdioCoreSession.create_profile)
    approve_second_device = _serialized(_v3.V3StdioCoreSession.approve_second_device)
    unlock_profile = _serialized(_v3.V3StdioCoreSession.unlock_profile)
    lock_profile = _serialized(_v3.V3StdioCoreSession.lock_profile)
    timeline_page = _serialized(_v3.V3StdioCoreSession.timeline_page)
    search_room = _serialized(_v3.V3StdioCoreSession.search_room)
    mark_room_read = _serialized(_v3.V3StdioCoreSession.mark_room_read)
    composer_preview = _serialized(_v3.V3StdioCoreSession.composer_preview)
    verify_contribution_disabled = _serialized(_v3.V3StdioCoreSession.verify_contribution_disabled)
    get_attachment = _serialized(_v3.V3StdioCoreSession.get_attachment)

    def _snapshot_call(self, operation, **kwargs):
        result = super()._snapshot_call(operation, **kwargs)
        if operation in {"create_profile", "unlock_profile", "lock_profile"}:
            self._attachment_deadline = None
        if operation == "lock_profile":
            self._allocation_count = 0
        return result

    @_serialized
    def select_room(self, selector):
        result = super().select_room(selector)
        self._attachment_deadline = None
        return result

    def _allocated(self, view):
        if self._allocation_count >= 64:
            self._violation()
        self._allocation_count += 1
        self._attachment_deadline = self._request_id + 100
        return view

    @_serialized
    def start_attachment(self, attachment, completion):
        return self._allocated(super().start_attachment(attachment, completion))

    @_serialized
    def retry_attachment(self):
        return self._allocated(super().retry_attachment())

    def _expired_pending(self, request_id):
        attachment = self._active_attachment
        deadline = self._attachment_deadline
        return (attachment is not None
                and attachment.state.pending
                and deadline is not None
                and request_id >= deadline)

    def _deadline_transition(self, operation, ordinary):
        if not self._expired_pending(self._request_id + 1):
            return ordinary()
        view = self._attachment_result(operation)
        if view.state != AttachmentStateView(AttachmentStatus.FAILED,
                failure_code=AsyncFailureCode.DEADLINE_EXPIRED, retryable=True):
            self._violation()
        self._active_attachment = view
        return view

    @_serialized
    def advance_attachment(self):
        return self._deadline_transition("advance_attachment", super().advance_attachment)

    @_serialized
    def cancel_attachment(self):
        return self._deadline_transition("cancel_attachment", super().cancel_attachment)

    @_serialized
    def capture_attachment_view(self) -> AttachmentViewLease:
        # close() may revoke local state while this operation owns the pipe.
        # Immutable locals avoid dereferencing cleared fields after the reply;
        # the outer operation also refuses publication after concurrent close.
        attachment = self._active_attachment
        room = self._selected_room
        deadline = self._attachment_deadline
        expected = None
        if self._profile_locked is not False:
            expected = "ProfileLocked"
        elif self._selected_room is None:
            expected = "RoomSelectionRequired"
        elif self._active_attachment is None:
            expected = "AttachmentRequestRequired"
        elif len(self._views) >= 8:
            expected = "ViewCapacityExceeded"
        elif self._expired_pending(self._request_id + 1):
            expected = "ViewExpired"
        result = self._expect_call("capture_attachment_view", {}, expected)
        if self._closed:
            raise CoreSessionError("SessionClosed", "The local core session is closed.")
        try:
            if not isinstance(result, dict) or not isinstance(result.get("view"), dict):
                self._violation()
            _v2._exact_keys(result, {"view"})
            _v2._exact_keys(result["view"], {"view_id"})
            number = result["view"]["view_id"]
            if type(number) is not int or number != self._request_id:
                self._violation()
            lease = AttachmentViewLease(self._view_owner, number, self._view_generation)
            expiry = number + 5_000
            if attachment is None or room is None:
                self._violation()
            if attachment.state.pending:
                if deadline is None:
                    self._violation()
                expiry = min(expiry, deadline)
            self._views[number] = _Captured(lease, attachment, room, expiry)
            return lease
        except CoreSessionError:
            self.close()
            raise

    def _admit_lease(self, lease):
        if type(lease) is not AttachmentViewLease:
            raise CoreSessionError("InvalidArgument", "A local response-view lease is required.")
        if (lease._owner is not self._view_owner
                or type(lease._number) is not int
                or not 1 <= lease._number <= self._request_id
                or type(lease._generation) is not int
                or not 1 <= lease._generation <= self._view_generation):
            raise CoreSessionError("StaleView", _SAFE_VIEW_ERRORS["StaleView"])
        captured = self._views.get(lease._number)
        if captured is not None and captured.lease is not lease:
            raise CoreSessionError("StaleView", _SAFE_VIEW_ERRORS["StaleView"])
        return self._views.pop(lease._number, None)

    @_serialized
    def consume_attachment_view(self, lease: AttachmentViewLease) -> AttachmentView:
        captured = self._admit_lease(lease)
        expected = ("StaleView" if captured is None else
                    "ViewExpired" if self._request_id + 1 >= captured.expiry else None)
        result = self._expect_call("consume_attachment_view", {"view_id": lease._number}, expected)
        try:
            view = _v3._decode_attachment_result(result)
            if (captured is None or view != captured.attachment
                    or view != self._active_attachment
                    or captured.room != self._selected_room
                    or self._profile_locked is not False):
                self._violation()
            return view
        except CoreSessionError:
            self.close()
            raise

    @_serialized
    def release_attachment_view(self, lease: AttachmentViewLease) -> None:
        captured = self._admit_lease(lease)
        result = self._expect_call("release_attachment_view", {"view_id": lease._number},
                                   "StaleView" if captured is None else None)
        self._exact_true(result, "released")

    def _exact_true(self, value, field):
        if not isinstance(value, dict) or set(value) != {field} or value[field] is not True:
            self._violation()

    @_serialized
    def invalidate_views(self) -> None:
        self._exact_true(self._expect_call("invalidate_views", {}), "invalidated")

    @_serialized
    def read_owned_attachment(self) -> AttachmentView:
        return self.consume_attachment_view(self.capture_attachment_view())

    @_serialized
    def export_diagnostics(self) -> SyntheticDiagnostics:
        # Snapshot expectations before the pipe call; close must not turn a
        # late response into a raw mutable-cache error. No diagnostics are cached.
        expected_error = "ProfileLocked" if self._profile_locked is not False else None
        allocated = self._allocation_count
        result = self._expect_call("export_diagnostics", {}, expected_error)
        try:
            view = _decode_diagnostics(result)
            if view.pending_requests + view.terminal_requests != allocated:
                self._violation()
            return view
        except (ValueError, TypeError):
            self._violation()

    def close(self) -> None:
        try:
            super().close()
        finally:
            self._views.clear()
            self._attachment_deadline = None
            self._allocation_count = 0


class GtkResponseController(SpikeControllerV3):
    """Synthetic v4 refresh; all GTK results retain the existing callback owner."""

    def refresh_attachment(self):
        return self._replace_attachment(
            self._session.read_owned_attachment,
            "Refreshed the fixed synthetic attachment state through a one-use view.",
        )
