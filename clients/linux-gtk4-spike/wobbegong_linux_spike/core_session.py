"""Testable core interface and strict anonymous-pipe production projection."""

from __future__ import annotations

import abc
import json
import math
import os
import re
import selectors
import signal
import struct
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO, Final

from .model import (
    ContributionResource,
    ContributionSettingView,
    CoreSnapshot,
    ProfileView,
    RoomSelector,
    RoomView,
    SearchResultsView,
    SearchTerm,
    SelectedRoomView,
    ServiceStatus,
    TimelineItemView,
    TimelinePageView,
    UnreadStateView,
)


DEFAULT_CORE_HOST: Final = "/usr/lib/wobbegong/wobbegong-client-core-host"
PROTOCOL_ID: Final = "org.wobbegong.client-core-stdio/v2"
PROTOCOL_MAJOR: Final = 2
PROTOCOL_MINOR: Final = 0
MAX_FRAME_BYTES: Final = 64 * 1024
MAX_JSON_DEPTH: Final = 8
MAX_STRING_BYTES: Final = 4 * 1024
MAX_COLLECTION_ITEMS: Final = 128
MAX_OBJECT_KEYS: Final = 32
MAX_KEY_BYTES: Final = 64
MAX_TIMELINE_ITEMS: Final = 64
MAX_SEARCH_RESULTS: Final = 20
TIMELINE_TOTAL: Final = 10_000
MAX_INTEGER: Final = (1 << 63) - 1
MAX_REQUEST_ID: Final = (1 << 63) - 1
DEFAULT_CALL_TIMEOUT_SECONDS: Final = 3.0
MIN_CALL_TIMEOUT_SECONDS: Final = 0.01
MAX_CALL_TIMEOUT_SECONDS: Final = 30.0

RECOVERY_WARNING: Final = (
    "Synthetic fixture only: no recovery secret exists or is accepted."
)
COMMUNITY_TITLE: Final = "Synthetic local community"
ROOM_TITLES: Final = (
    "Synthetic general",
    "Synthetic accessibility",
    "Synthetic diagnostics",
)
ROOM_SELECTORS: Final = tuple(RoomSelector)
ROOM_UNREAD_COUNTS: Final = (5, 2, 0)
TIMELINE_LABELS: Final = {
    "status": "Synthetic local status row",
    "attachment": "Synthetic attachment metadata row",
    "retry_notice": "Synthetic retry-path announcement row",
}
TIMELINE_KINDS: Final = ("status", "attachment", "retry_notice")
CONTRIBUTION_EXPLANATIONS: Final = {
    ContributionResource.STORAGE: (
        "Storage contribution is explanatory only; no offer is created."
    ),
    ContributionResource.BANDWIDTH: (
        "Bandwidth contribution is explanatory only; no relay is opened."
    ),
    ContributionResource.COMPUTE: (
        "Compute contribution is explanatory only; no work is accepted."
    ),
}

_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SAFE_ERROR_MESSAGES: Final = {
    "AlreadyLocked": "The synthetic profile is already locked.",
    "AlreadyUnlocked": "The synthetic profile is already unlocked.",
    "ApprovalRequired": "Synthetic second-device approval is required.",
    "CapacityExceeded": "The fixed synthetic capacity was reached.",
    "LimitExceeded": "A fixed protocol bound was exceeded.",
    "MoratoriumActive": "Both independent moratoria remain active.",
    "ProfileLocked": "The synthetic profile is locked.",
    "RoomSelectionRequired": "Select one fixed synthetic room first.",
    "VersionMismatch": "The core host requires a different API version.",
}
_OPERATION_ERROR_CODES: Final = {
    "get_status": frozenset(),
    "create_profile": frozenset({"CapacityExceeded"}),
    "approve_second_device": frozenset({"AlreadyUnlocked", "ApprovalRequired"}),
    "unlock_profile": frozenset({"AlreadyUnlocked", "ApprovalRequired"}),
    "lock_profile": frozenset({"AlreadyLocked"}),
    "verify_contribution_disabled": frozenset(
        {"MoratoriumActive", "ProfileLocked"}
    ),
    "select_room": frozenset({"ProfileLocked"}),
    "timeline_page": frozenset({"ProfileLocked", "RoomSelectionRequired"}),
    "search_room": frozenset({"ProfileLocked", "RoomSelectionRequired"}),
    "mark_room_read": frozenset({"ProfileLocked", "RoomSelectionRequired"}),
}


class CoreSessionError(RuntimeError):
    """Privacy-safe structured shell/core failure."""

    def __init__(self, code: str, safe_message: str):
        super().__init__(safe_message)
        self.code = code
        self.safe_message = safe_message


class CoreSession(abc.ABC):
    """High-level interface consumed by the controller and fake tests."""

    @abc.abstractmethod
    def service_status(self) -> ServiceStatus:
        """Return literal local-only/non-support status."""

    @abc.abstractmethod
    def create_profile(self) -> CoreSnapshot:
        """Create one locked synthetic profile."""

    @abc.abstractmethod
    def approve_second_device(self) -> CoreSnapshot:
        """Complete the fixed synthetic approval step."""

    @abc.abstractmethod
    def unlock_profile(self) -> CoreSnapshot:
        """Unlock and return bounded synthetic content."""

    @abc.abstractmethod
    def lock_profile(self) -> CoreSnapshot:
        """Lock and return a content-free snapshot."""

    @abc.abstractmethod
    def select_room(self, selector: RoomSelector) -> SelectedRoomView:
        """Select one member of the closed synthetic room set."""

    @abc.abstractmethod
    def timeline_page(self, start: int, count: int = 64) -> TimelinePageView:
        """Return one bounded page for the selected synthetic room."""

    @abc.abstractmethod
    def search_room(
        self, term: SearchTerm, maximum_results: int = 20
    ) -> SearchResultsView:
        """Search the selected room using one closed synthetic term."""

    @abc.abstractmethod
    def mark_room_read(self) -> UnreadStateView:
        """Mark the selected synthetic room read and return all unread counts."""

    @abc.abstractmethod
    def verify_contribution_disabled(
        self, resource: ContributionResource
    ) -> None:
        """Ask the host to activate a resource; success is forbidden."""

    @abc.abstractmethod
    def close(self) -> None:
        """Terminally close the session."""


class _StrictJsonError(ValueError):
    pass


def _strict_pairs(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _StrictJsonError("duplicate object key")
        result[key] = value
    return result


def _reject_number(_: str) -> Any:
    raise _StrictJsonError("non-integer JSON number")


def _parse_integer(encoded: str) -> int:
    if encoded.startswith("-") or len(encoded) > 19:
        raise _StrictJsonError("integer is outside the protocol bound")
    value = int(encoded, 10)
    if not 0 <= value <= MAX_INTEGER:
        raise _StrictJsonError("integer is outside the protocol bound")
    return value


def _validate_json_shape(value: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise _StrictJsonError("JSON nesting exceeds the protocol bound")
    if type(value) is bool:
        return
    if type(value) is int:
        if not 0 <= value <= MAX_INTEGER:
            raise _StrictJsonError("integer is outside the protocol bound")
        return
    if isinstance(value, str):
        if "\x00" in value or len(value.encode("utf-8")) > MAX_STRING_BYTES:
            raise _StrictJsonError("string exceeds the protocol bound")
        return
    if isinstance(value, list):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise _StrictJsonError("array exceeds the protocol bound")
        for item in value:
            _validate_json_shape(item, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > MAX_OBJECT_KEYS:
            raise _StrictJsonError("object exceeds the protocol bound")
        for key, item in value.items():
            if (
                not isinstance(key, str)
                or len(key.encode("ascii", "ignore")) != len(key)
                or len(key) > MAX_KEY_BYTES
                or _KEY_RE.fullmatch(key) is None
            ):
                raise _StrictJsonError("invalid protocol object key")
            _validate_json_shape(item, depth + 1)
        return
    raise _StrictJsonError("unsupported JSON value type")


def _strict_loads(payload: bytes) -> dict[str, Any]:
    if not payload or len(payload) > MAX_FRAME_BYTES:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    try:
        text = payload.decode("utf-8", "strict")
        decoded = json.loads(
            text,
            object_pairs_hook=_strict_pairs,
            parse_constant=_reject_number,
            parse_float=_reject_number,
            parse_int=_parse_integer,
        )
        _validate_json_shape(decoded)
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        _StrictJsonError,
        RecursionError,
        ValueError,
    ):
        raise CoreSessionError(
            "ProtocolViolation", "The core response was malformed."
        ) from None
    if not isinstance(decoded, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return decoded


def _exact_keys(value: Mapping[str, Any], expected: set[str]) -> None:
    if set(value) != expected:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")


def _exact_version(value: Any) -> None:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(value, {"major", "minor"})
    if (
        type(value["major"]) is not int
        or type(value["minor"]) is not int
        or value["major"] != PROTOCOL_MAJOR
        or value["minor"] != PROTOCOL_MINOR
    ):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")


def _require_bool(value: Any) -> bool:
    if type(value) is not bool:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return value


def _require_int(value: Any, maximum: int = MAX_INTEGER) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return value


def _require_exact_string(value: Any, expected: str) -> str:
    if value != expected:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return expected


def _decode_status(value: Any) -> ServiceStatus:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(
        value,
        {
            "experimental_linux_spike",
            "local_only",
            "network_io_available",
            "platform_supported",
            "stable_projection",
        },
    )
    status = ServiceStatus(
        experimental_linux_spike=_require_bool(value["experimental_linux_spike"]),
        local_only=_require_bool(value["local_only"]),
        network_io_available=_require_bool(value["network_io_available"]),
        stable_projection=_require_bool(value["stable_projection"]),
        platform_supported=_require_bool(value["platform_supported"]),
    )
    if status != ServiceStatus(True, True, False, False, False):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return status


def _decode_profile(value: Any) -> ProfileView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(value, {"approval", "lock_state", "recovery_warning"})
    lock_state = value["lock_state"]
    approval = value["approval"]
    if (
        not isinstance(lock_state, str)
        or not isinstance(approval, str)
        or lock_state not in {"locked", "unlocked"}
        or approval not in {"pending", "approved"}
    ):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    warning = _require_exact_string(value["recovery_warning"], RECOVERY_WARNING)
    return ProfileView(lock_state, approval, warning)


def _decode_rooms(
    value: Any,
    expected_unread: tuple[int, int, int] = ROOM_UNREAD_COUNTS,
) -> tuple[RoomView, ...]:
    if not isinstance(value, list) or len(value) != len(ROOM_TITLES):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    rooms: list[RoomView] = []
    for selector, expected_title, expected_count, raw in zip(
        ROOM_SELECTORS, ROOM_TITLES, expected_unread, value, strict=True
    ):
        if not isinstance(raw, dict):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        _exact_keys(raw, {"title", "unread_count"})
        unread_count = _require_int(raw["unread_count"], 10_000)
        if unread_count != expected_count:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        rooms.append(
            RoomView(
                selector,
                _require_exact_string(raw["title"], expected_title),
                unread_count,
            )
        )
    return tuple(rooms)


def _decode_timeline(
    value: Any, expected_ordinals: Sequence[int] | None = None
) -> tuple[TimelineItemView, ...]:
    if not isinstance(value, list) or len(value) > MAX_TIMELINE_ITEMS:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    if expected_ordinals is not None and len(value) != len(expected_ordinals):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    items: list[TimelineItemView] = []
    previous = -1
    for index, raw in enumerate(value):
        if not isinstance(raw, dict):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        _exact_keys(raw, {"accessible_label", "kind", "ordinal"})
        ordinal = _require_int(raw["ordinal"], 9_999)
        if expected_ordinals is not None and ordinal != expected_ordinals[index]:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        kind = raw["kind"]
        if (
            ordinal <= previous
            or not isinstance(kind, str)
            or kind not in TIMELINE_LABELS
            or kind != TIMELINE_KINDS[ordinal % len(TIMELINE_KINDS)]
        ):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        label = _require_exact_string(raw["accessible_label"], TIMELINE_LABELS[kind])
        items.append(TimelineItemView(ordinal, kind, label))
        previous = ordinal
    return tuple(items)


def _decode_contributions(value: Any) -> tuple[ContributionSettingView, ...]:
    resources = tuple(ContributionResource)
    if not isinstance(value, list) or len(value) != len(resources):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    settings: list[ContributionSettingView] = []
    for expected, raw in zip(resources, value, strict=True):
        if not isinstance(raw, dict):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        _exact_keys(raw, {"enabled", "explanation", "resource"})
        _require_exact_string(raw["resource"], expected.value)
        if _require_bool(raw["enabled"]):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        explanation = _require_exact_string(
            raw["explanation"], CONTRIBUTION_EXPLANATIONS[expected]
        )
        settings.append(ContributionSettingView(expected, False, explanation))
    return tuple(settings)


def _decode_snapshot(
    value: Any,
    expected_unread: tuple[int, int, int] = ROOM_UNREAD_COUNTS,
) -> CoreSnapshot:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    if set(value) == {"profile", "status"}:
        profile = _decode_profile(value["profile"])
        if not profile.locked:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        return CoreSnapshot(profile=profile, status=_decode_status(value["status"]))
    _exact_keys(
        value,
        {
            "community_title",
            "contributions",
            "profile",
            "rooms",
            "status",
            "timeline",
            "timeline_total",
        },
    )
    profile = _decode_profile(value["profile"])
    if profile.locked:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    timeline_total = _require_int(value["timeline_total"], 10_000)
    if timeline_total != 10_000:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return CoreSnapshot(
        profile=profile,
        status=_decode_status(value["status"]),
        community_title=_require_exact_string(value["community_title"], COMMUNITY_TITLE),
        rooms=_decode_rooms(value["rooms"], expected_unread),
        timeline=_decode_timeline(value["timeline"], (0, 1, 2)),
        timeline_total=timeline_total,
        contributions=_decode_contributions(value["contributions"]),
    )


def _decode_selected_room(
    value: Any,
    expected_selector: RoomSelector,
    expected_unread: tuple[int, int, int],
) -> SelectedRoomView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(value, {"selected_room"})
    raw = value["selected_room"]
    if not isinstance(raw, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(raw, {"selector", "title", "unread_count"})
    index = ROOM_SELECTORS.index(expected_selector)
    _require_exact_string(raw["selector"], expected_selector.value)
    title = _require_exact_string(raw["title"], ROOM_TITLES[index])
    unread_count = _require_int(raw["unread_count"], ROOM_UNREAD_COUNTS[index])
    if unread_count != expected_unread[index]:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return SelectedRoomView(expected_selector, title, unread_count)


def _decode_timeline_page(value: Any, start: int, count: int) -> TimelinePageView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(value, {"page"})
    raw = value["page"]
    if not isinstance(raw, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(raw, {"has_more", "items", "next_start", "total_items"})
    expected_next = min(start + count, TIMELINE_TOTAL)
    expected_ordinals = tuple(range(start, expected_next))
    has_more = _require_bool(raw["has_more"])
    next_start = _require_int(raw["next_start"], TIMELINE_TOTAL)
    total_items = _require_int(raw["total_items"], TIMELINE_TOTAL)
    if (
        has_more != (expected_next < TIMELINE_TOTAL)
        or next_start != expected_next
        or total_items != TIMELINE_TOTAL
    ):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return TimelinePageView(
        has_more=has_more,
        items=_decode_timeline(raw["items"], expected_ordinals),
        next_start=next_start,
        total_items=total_items,
    )


def _decode_search_results(
    value: Any, term: SearchTerm, maximum_results: int
) -> SearchResultsView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(value, {"search"})
    raw = value["search"]
    if not isinstance(raw, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(raw, {"items", "truncated"})
    first = tuple(SearchTerm).index(term)
    expected_ordinals = tuple(first + (3 * index) for index in range(maximum_results))
    truncated = _require_bool(raw["truncated"])
    if not truncated:
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return SearchResultsView(
        items=_decode_timeline(raw["items"], expected_ordinals),
        truncated=True,
    )


def _decode_unread_state(
    value: Any, expected_unread: tuple[int, int, int]
) -> UnreadStateView:
    if not isinstance(value, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(value, {"unread"})
    raw_unread = value["unread"]
    if not isinstance(raw_unread, dict):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    _exact_keys(raw_unread, {"rooms", "total_unread"})
    raw_rooms = raw_unread["rooms"]
    if not isinstance(raw_rooms, list) or len(raw_rooms) != len(ROOM_SELECTORS):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    rooms: list[RoomView] = []
    for selector, title, expected_count, raw in zip(
        ROOM_SELECTORS, ROOM_TITLES, expected_unread, raw_rooms, strict=True
    ):
        if not isinstance(raw, dict):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        _exact_keys(raw, {"selector", "unread_count"})
        _require_exact_string(raw["selector"], selector.value)
        unread_count = _require_int(
            raw["unread_count"],
            ROOM_UNREAD_COUNTS[ROOM_SELECTORS.index(selector)],
        )
        if unread_count != expected_count:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        rooms.append(RoomView(selector, title, unread_count))
    total_unread = _require_int(raw_unread["total_unread"], sum(ROOM_UNREAD_COUNTS))
    if total_unread != sum(expected_unread):
        raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
    return UnreadStateView(tuple(rooms), total_unread)


PopenFactory = Callable[..., subprocess.Popen[bytes]]


class StdioCoreSession(CoreSession):
    """Strict one-child local protocol over direct anonymous standard-I/O pipes."""

    def __init__(
        self,
        core_host: str = DEFAULT_CORE_HOST,
        *,
        call_timeout_seconds: float = DEFAULT_CALL_TIMEOUT_SECONDS,
        _popen_factory: PopenFactory = subprocess.Popen,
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
            or not MIN_CALL_TIMEOUT_SECONDS <= timeout <= MAX_CALL_TIMEOUT_SECONDS
        ):
            raise CoreSessionError("InvalidTimeout", "The core-call timeout is invalid.")

        self._call_timeout_seconds = timeout
        self._call_lock = threading.Lock()
        self._lifecycle_lock = threading.Lock()
        self._closed = False
        self._request_id = 0
        self._profile_locked: bool | None = None
        self._selected_room: RoomSelector | None = None
        self._unread_counts = ROOM_UNREAD_COUNTS
        try:
            process = _popen_factory(
                [core_host, "--stdio-protocol-v2"],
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
    def _remaining(deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CoreSessionError("CoreTimeout", "The local core call timed out.")
        return remaining

    @classmethod
    def _wait_fd(cls, fd: int, event: int, deadline: float) -> None:
        selector = selectors.DefaultSelector()
        try:
            try:
                selector.register(fd, event)
                if not selector.select(cls._remaining(deadline)):
                    raise CoreSessionError(
                        "CoreTimeout", "The local core call timed out."
                    )
            except CoreSessionError:
                raise
            except (KeyError, OSError, ValueError):
                raise CoreSessionError(
                    "CoreUnavailable", "The local synthetic core host stopped."
                ) from None
        finally:
            selector.close()

    @classmethod
    def _write_all(cls, fd: int, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        while view:
            cls._wait_fd(fd, selectors.EVENT_WRITE, deadline)
            try:
                written = os.write(fd, view)
            except BlockingIOError:
                continue
            except OSError:
                raise CoreSessionError(
                    "CoreUnavailable", "The local synthetic core host stopped."
                ) from None
            if written <= 0:
                raise CoreSessionError(
                    "CoreUnavailable", "The local synthetic core host stopped."
                )
            view = view[written:]

    @classmethod
    def _read_exact(cls, fd: int, size: int, deadline: float) -> bytes:
        result = bytearray()
        while len(result) < size:
            cls._wait_fd(fd, selectors.EVENT_READ, deadline)
            try:
                chunk = os.read(fd, size - len(result))
            except BlockingIOError:
                continue
            except OSError:
                raise CoreSessionError(
                    "CoreUnavailable", "The local synthetic core host stopped."
                ) from None
            if not chunk:
                raise CoreSessionError(
                    "CoreUnavailable", "The local synthetic core host stopped."
                )
            result.extend(chunk)
        return bytes(result)

    @staticmethod
    def _encode_request(request: Mapping[str, Any]) -> bytes:
        try:
            _validate_json_shape(request)
            payload = json.dumps(
                request,
                allow_nan=False,
                ensure_ascii=True,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("ascii")
        except (RecursionError, TypeError, ValueError, _StrictJsonError):
            raise CoreSessionError(
                "ProtocolViolation", "The shell request was not representable."
            ) from None
        if not payload or len(payload) > MAX_FRAME_BYTES:
            raise CoreSessionError(
                "ProtocolViolation", "The shell request exceeded its fixed bound."
            )
        return struct.pack(">I", len(payload)) + payload

    def _next_request_id(self) -> int:
        if self._request_id >= MAX_REQUEST_ID:
            self.close()
            raise CoreSessionError(
                "RequestIdExhausted", "The local core session must be restarted."
            )
        self._request_id += 1
        return self._request_id

    def _duplicate_call_fds(self) -> tuple[int, int]:
        """Pin both pipe descriptions while allowing close to kill the child.

        Duplicating under the lifecycle lock prevents close/reuse of a numeric
        descriptor between lookup and I/O. The duplicates are private to the
        one bounded call and are always closed by its ``finally`` block.
        """

        with self._lifecycle_lock:
            if self._closed:
                raise CoreSessionError(
                    "SessionClosed", "The local core session is closed."
                )
            input_fd: int | None = None
            try:
                input_fd = os.dup(self._stdin.fileno())
                output_fd = os.dup(self._stdout.fileno())
                return input_fd, output_fd
            except (OSError, ValueError):
                if input_fd is not None:
                    try:
                        os.close(input_fd)
                    except OSError:
                        pass
                raise CoreSessionError(
                    "CoreUnavailable", "The local synthetic core host stopped."
                ) from None

    def _read_frame(self, output_fd: int, deadline: float) -> dict[str, Any]:
        header = self._read_exact(output_fd, 4, deadline)
        (length,) = struct.unpack(">I", header)
        if length == 0 or length > MAX_FRAME_BYTES:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        return _strict_loads(self._read_exact(output_fd, length, deadline))

    @staticmethod
    def _host_error(value: Any, operation: str) -> CoreSessionError:
        if not isinstance(value, dict) or "code" not in value:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        code = value["code"]
        if not isinstance(code, str):
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        if code == "MoratoriumActive":
            _exact_keys(value, {"code", "moratorium"})
            _require_exact_string(value["moratorium"], "both")
        else:
            _exact_keys(value, {"code"})
        allowed_codes = _OPERATION_ERROR_CODES.get(operation)
        if code not in _SAFE_ERROR_MESSAGES or allowed_codes is None or code not in allowed_codes:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        return CoreSessionError(code, _SAFE_ERROR_MESSAGES[code])

    @staticmethod
    def _validate_envelope(
        response: Mapping[str, Any], request_id: int
    ) -> tuple[bool, Any]:
        if response.get("protocol") != PROTOCOL_ID:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        _exact_version(response.get("version"))
        if type(response.get("request_id")) is not int or response["request_id"] != request_id:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        ok = response.get("ok")
        if type(ok) is not bool:
            raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
        if ok:
            _exact_keys(
                response, {"ok", "protocol", "request_id", "result", "version"}
            )
            return True, response["result"]
        _exact_keys(response, {"error", "ok", "protocol", "request_id", "version"})
        return False, response["error"]

    def _call(self, operation: str, arguments: Mapping[str, Any]) -> Any:
        if not self._call_lock.acquire(blocking=False):
            raise CoreSessionError("SessionBusy", "A local core call is already active.")
        input_fd: int | None = None
        output_fd: int | None = None
        try:
            if self._closed:
                raise CoreSessionError("SessionClosed", "The local core session is closed.")
            request_id = self._next_request_id()
            request = {
                "arguments": dict(arguments),
                "operation": operation,
                "protocol": PROTOCOL_ID,
                "request_id": request_id,
                "version": {"major": PROTOCOL_MAJOR, "minor": PROTOCOL_MINOR},
            }
            frame = self._encode_request(request)
            deadline = time.monotonic() + self._call_timeout_seconds
            try:
                input_fd, output_fd = self._duplicate_call_fds()
                self._write_all(input_fd, frame, deadline)
                response = self._read_frame(output_fd, deadline)
                ok, value = self._validate_envelope(response, request_id)
            except CoreSessionError:
                self.close()
                raise
            if not ok:
                try:
                    raise self._host_error(value, operation)
                except CoreSessionError as error:
                    if error.code == "ProfileLocked":
                        self._profile_locked = True
                    elif error.code == "RoomSelectionRequired":
                        if self._selected_room is not None:
                            self.close()
                            raise CoreSessionError(
                                "ProtocolViolation",
                                "The core contradicted the retained room selection.",
                            ) from None
                        self._selected_room = None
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

    def service_status(self) -> ServiceStatus:
        result = self._call("get_status", {})
        try:
            if not isinstance(result, dict):
                raise CoreSessionError("ProtocolViolation", "The core response was malformed.")
            _exact_keys(result, {"status"})
            return _decode_status(result["status"])
        except CoreSessionError:
            self.close()
            raise

    def _snapshot_call(
        self,
        operation: str,
        *,
        expected_lock_state: str,
        expected_approval: str,
    ) -> CoreSnapshot:
        result = self._call(operation, {})
        try:
            snapshot = _decode_snapshot(result, self._unread_counts)
            if (
                snapshot.profile.lock_state != expected_lock_state
                or snapshot.profile.approval != expected_approval
            ):
                raise CoreSessionError(
                    "ProtocolViolation", "The core response was malformed."
                )
            self._profile_locked = snapshot.profile.locked
            if operation in {"create_profile", "unlock_profile"}:
                self._selected_room = None
            return snapshot
        except CoreSessionError:
            self.close()
            raise

    def create_profile(self) -> CoreSnapshot:
        return self._snapshot_call(
            "create_profile",
            expected_lock_state="locked",
            expected_approval="pending",
        )

    def approve_second_device(self) -> CoreSnapshot:
        return self._snapshot_call(
            "approve_second_device",
            expected_lock_state="locked",
            expected_approval="approved",
        )

    def unlock_profile(self) -> CoreSnapshot:
        return self._snapshot_call(
            "unlock_profile",
            expected_lock_state="unlocked",
            expected_approval="approved",
        )

    def lock_profile(self) -> CoreSnapshot:
        return self._snapshot_call(
            "lock_profile",
            expected_lock_state="locked",
            expected_approval="approved",
        )

    @staticmethod
    def _require_room_selector(selector: RoomSelector) -> RoomSelector:
        if type(selector) is not RoomSelector:
            raise CoreSessionError(
                "InvalidArgument", "The room selector is outside the closed set."
            )
        return selector

    @staticmethod
    def _require_search_term(term: SearchTerm) -> SearchTerm:
        if type(term) is not SearchTerm:
            raise CoreSessionError(
                "InvalidArgument", "The search term is outside the closed set."
            )
        return term

    @staticmethod
    def _require_bounded_integer(value: int, minimum: int, maximum: int) -> int:
        if type(value) is not int or not minimum <= value <= maximum:
            raise CoreSessionError(
                "InvalidArgument", "The local core argument is outside its fixed bound."
            )
        return value

    def select_room(self, selector: RoomSelector) -> SelectedRoomView:
        selector = self._require_room_selector(selector)
        result = self._call("select_room", {"room": selector.value})
        try:
            selected = _decode_selected_room(
                result, selector, self._unread_counts
            )
            if self._profile_locked is not False:
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned room content while locked."
                )
            self._selected_room = selector
            return selected
        except CoreSessionError:
            self.close()
            raise

    def timeline_page(self, start: int, count: int = 64) -> TimelinePageView:
        start = self._require_bounded_integer(start, 0, TIMELINE_TOTAL - 1)
        count = self._require_bounded_integer(count, 1, MAX_TIMELINE_ITEMS)
        if self._profile_locked is False and self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        result = self._call("timeline_page", {"start": start, "count": count})
        try:
            if self._profile_locked is not False or self._selected_room is None:
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned timeline content in invalid state."
                )
            return _decode_timeline_page(result, start, count)
        except CoreSessionError:
            self.close()
            raise

    def search_room(
        self, term: SearchTerm, maximum_results: int = 20
    ) -> SearchResultsView:
        term = self._require_search_term(term)
        maximum_results = self._require_bounded_integer(
            maximum_results, 1, MAX_SEARCH_RESULTS
        )
        if self._profile_locked is False and self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        result = self._call(
            "search_room",
            {"term": term.value, "maximum_results": maximum_results},
        )
        try:
            if self._profile_locked is not False or self._selected_room is None:
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned search content in invalid state."
                )
            return _decode_search_results(result, term, maximum_results)
        except CoreSessionError:
            self.close()
            raise

    def mark_room_read(self) -> UnreadStateView:
        if self._profile_locked is False and self._selected_room is None:
            raise CoreSessionError(
                "RoomSelectionRequired", "Select one fixed synthetic room first."
            )
        result = self._call("mark_room_read", {})
        try:
            if self._profile_locked is not False or self._selected_room is None:
                raise CoreSessionError(
                    "ProtocolViolation", "The core returned unread content in invalid state."
                )
            expected = list(self._unread_counts)
            expected[ROOM_SELECTORS.index(self._selected_room)] = 0
            expected_tuple = tuple(expected)
            if len(expected_tuple) != 3:
                raise CoreSessionError(
                    "ProtocolViolation", "The core response was malformed."
                )
            unread = _decode_unread_state(result, expected_tuple)
            self._unread_counts = expected_tuple
            return unread
        except CoreSessionError:
            self.close()
            raise

    def verify_contribution_disabled(
        self, resource: ContributionResource
    ) -> None:
        if type(resource) is not ContributionResource:
            raise CoreSessionError(
                "InvalidArgument", "The contribution resource is outside the closed set."
            )
        try:
            self._call(
                "verify_contribution_disabled", {"resource": resource.value}
            )
        except CoreSessionError as error:
            if error.code == "MoratoriumActive":
                raise
            self.close()
            raise CoreSessionError(
                "ProtocolViolation",
                "The core host violated the mandatory contribution moratoria.",
            ) from None
        self.close()
        raise CoreSessionError(
            "ProtocolViolation",
            "The core host violated the mandatory contribution moratoria.",
        )

    def close(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                return
            self._closed = True
            for stream in (getattr(self, "_stdin", None), getattr(self, "_stdout", None)):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            process = getattr(self, "_process", None)
            if process is None or process.poll() is not None:
                return
            try:
                self._signal_process(process, signal.SIGTERM)
                process.wait(timeout=0.25)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    self._signal_process(process, signal.SIGKILL)
                    process.wait(timeout=0.25)
                except (OSError, subprocess.TimeoutExpired):
                    threading.Thread(
                        target=self._reap_process,
                        args=(process,),
                        name="wobbegong-core-reaper",
                        daemon=True,
                    ).start()

    @staticmethod
    def _signal_process(process: subprocess.Popen[bytes], signal_number: int) -> None:
        pid = getattr(process, "pid", None)
        if type(pid) is int and pid > 0:
            try:
                os.killpg(pid, signal_number)
                return
            except OSError:
                pass
        if signal_number == signal.SIGTERM:
            process.terminate()
        else:
            process.kill()

    @staticmethod
    def _reap_process(process: subprocess.Popen[bytes]) -> None:
        try:
            process.wait()
        except OSError:
            pass

    def __enter__(self) -> StdioCoreSession:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def validate_core_host_override(path: str) -> str:
    """Validate a CLI override without spawning or resolving through `PATH`."""

    if not isinstance(path, str) or "\x00" in path or not Path(path).is_absolute():
        raise CoreSessionError(
            "InvalidCoreHost", "The core-host path must be an explicit absolute path."
        )
    return path
